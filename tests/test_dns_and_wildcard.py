"""Tests for multi-resolver DNS verification, error resilience, wildcard detection, and DNSX."""

from __future__ import annotations

from endpointgalaxy.dns_engine import (
    MultiResolver,
    WildcardDetector,
    bruteforce_subdomains,
    permutation_scan,
    verify_domains_dns,
    verify_with_dnsx,
)
from endpointgalaxy.models import DnsStatus


def test_multiresolver_falls_back_when_one_resolver_fails():
    calls = []

    def mock_query(hostname, rdtype, ns, timeout):
        calls.append((hostname, rdtype, ns))
        if ns is None:  # System resolver fails with SERVFAIL/timeout
            return DnsStatus.DNS_ERROR, []
        if ns == "1.1.1.1" and rdtype == "A":
            return DnsStatus.RESOLVED, ["93.184.216.34"]
        return DnsStatus.NO_DATA, []

    res = MultiResolver(resolvers=["1.1.1.1", "8.8.8.8"], use_system_first=True, query_fn=mock_query)
    result = res.resolve("api.example.com")
    assert result.status == DnsStatus.RESOLVED
    assert result.ips == ["93.184.216.34"]
    assert result.resolver_used == "1.1.1.1"


def test_multiresolver_all_fail_returns_dns_error_not_nxdomain():
    def mock_query(hostname, rdtype, ns, timeout):
        return DnsStatus.DNS_ERROR, []

    res = MultiResolver(resolvers=["1.1.1.1", "8.8.8.8"], use_system_first=False, query_fn=mock_query)
    result = res.resolve("api.example.com")
    assert result.status == DnsStatus.DNS_ERROR


def test_multiresolver_distinguishes_nxdomain_and_no_data():
    def mock_query(hostname, rdtype, ns, timeout):
        if hostname == "dead.example.com":
            return DnsStatus.NXDOMAIN, []
        if hostname == "mxonly.example.com":
            return DnsStatus.NO_DATA, []
        return DnsStatus.RESOLVED, ["1.2.3.4"]

    res = MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=mock_query)
    assert res.resolve("dead.example.com").status == DnsStatus.NXDOMAIN
    assert res.resolve("mxonly.example.com").status == DnsStatus.NO_DATA


def test_wildcard_detector_catches_rotating_ips_and_subzones():
    probe_ips = ["10.0.0.1", "10.0.0.2"]
    counter = {"i": 0}

    def mock_query(hostname, rdtype, ns, timeout):
        if rdtype != "A":
            return DnsStatus.NO_DATA, []
        if hostname.startswith("egwc-"):
            if hostname.endswith(".dev.example.com"):
                return DnsStatus.RESOLVED, ["10.0.1.99"]
            if hostname.endswith(".example.com"):
                ip = probe_ips[counter["i"] % 2]
                counter["i"] += 1
                return DnsStatus.RESOLVED, [ip]
        if hostname == "fake.example.com":
            return DnsStatus.RESOLVED, ["10.0.0.2"]
        if hostname == "real.example.com":
            return DnsStatus.RESOLVED, ["203.0.113.10"]
        if hostname == "random.dev.example.com":
            return DnsStatus.RESOLVED, ["10.0.1.99"]
        return DnsStatus.NXDOMAIN, []

    res = MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=mock_query)
    det = WildcardDetector(res, probe_count=3)

    batch = verify_domains_dns(
        ["fake.example.com", "real.example.com", "random.dev.example.com"],
        "example.com",
        res,
        det,
    )
    assert batch["fake.example.com"][1] is True
    assert batch["real.example.com"][1] is False
    assert batch["random.dev.example.com"][1] is True


def test_bruteforce_and_permutations_python_fallback_filter_wildcards():
    def mock_query(hostname, rdtype, ns, timeout):
        if rdtype != "A":
            return DnsStatus.NO_DATA, []
        if hostname.startswith("egwc-"):
            return DnsStatus.RESOLVED, ["198.51.100.1"]
        if hostname in ("api.example.com", "api-staging.example.com"):
            return DnsStatus.RESOLVED, ["203.0.113.50"]
        if hostname == "wildcardnoise.example.com":
            return DnsStatus.RESOLVED, ["198.51.100.1"]
        return DnsStatus.NXDOMAIN, []

    res = MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=mock_query)
    bf = bruteforce_subdomains(
        "example.com",
        ["api", "wildcardnoise", "nonexistent"],
        resolver=res,
        allow_external_tools=False,
    )
    assert bf == ["api.example.com"]

    perms = permutation_scan(
        "example.com",
        ["api.example.com"],
        resolver=res,
        allow_external_tools=False,
    )
    assert "api-staging.example.com" in perms
    assert "wildcardnoise.example.com" not in perms


def test_verify_with_dnsx_does_not_return_unverified_on_empty_result(monkeypatch):
    monkeypatch.setattr("endpointgalaxy.dns_engine.find_executable", lambda names: "/usr/bin/dnsx")
    monkeypatch.setattr("endpointgalaxy.dns_engine.run_subprocess_capture", lambda *a, **kw: "")
    assert verify_with_dnsx(["dead.example.com"], root_domain="example.com") == []

    monkeypatch.setattr(
        "endpointgalaxy.dns_engine.run_subprocess_capture",
        lambda *a, **kw: "api.example.com [A] [1.2.3.4]\nevil.org [A] [5.6.7.8]\nnot_valid!!",
    )
    assert verify_with_dnsx(["api.example.com", "dead.example.com"], root_domain="example.com") == ["api.example.com"]
