"""Tests for non-destructive subdomain takeover detection and false-positive guards."""

from __future__ import annotations

from endpointgalaxy.dns_engine import MultiResolver
from endpointgalaxy.models import DnsStatus, DomainRecord
from endpointgalaxy.takeover import check_subdomain_takeover


def test_provider_cname_plus_unclaimed_http_fingerprint_is_high():
    rec = DomainRecord(
        domain="docs.example.com",
        dns_status=DnsStatus.RESOLVED,
        resolved_ips=["185.199.108.153"],
        cname_targets=["acme-docs.github.io"],
    )
    res = MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=lambda h, r, ns, t: (DnsStatus.RESOLVED, ["185.199.108.153"]))
    finding = check_subdomain_takeover(
        rec,
        "example.com",
        resolver=res,
        http_fetch_fn=lambda h, t: (404, "There isn't a GitHub Pages site here."),
    )
    assert finding is not None
    assert finding.provider == "GitHub Pages"
    assert finding.confidence == "high"
    assert finding.cname_target == "acme-docs.github.io"


def test_dangling_provider_cname_nxdomain_is_medium():
    rec = DomainRecord(
        domain="shop.example.com",
        dns_status=DnsStatus.NO_DATA,
        cname_targets=["oldshop.myshopify.com"],
    )
    res = MultiResolver(
        resolvers=["1.1.1.1"],
        use_system_first=False,
        query_fn=lambda h, r, ns, t: (DnsStatus.NXDOMAIN, []) if "myshopify.com" in h else (DnsStatus.NO_DATA, []),
    )
    finding = check_subdomain_takeover(
        rec,
        "example.com",
        resolver=res,
        http_fetch_fn=lambda h, t: (None, ""),
    )
    assert finding is not None
    assert finding.provider == "Shopify"
    assert finding.confidence == "medium"


def test_generic_404_403_nxdomain_without_dangling_cname_are_not_flagged():
    res = MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=lambda h, r, ns, t: (DnsStatus.RESOLVED, ["203.0.113.5"]))

    for status_code, body in (
        (404, "<html><body>404 Not Found - nginx</body></html>"),
        (403, "<html><body>403 Forbidden</body></html>"),
        (500, "<html><body>Internal Server Error</body></html>"),
    ):
        rec = DomainRecord(domain="web.example.com", dns_status=DnsStatus.RESOLVED, resolved_ips=["203.0.113.5"])
        assert check_subdomain_takeover(rec, "example.com", resolver=res, http_fetch_fn=lambda h, t, sc=status_code, b=body: (sc, b)) is None

    nx_rec = DomainRecord(domain="old.example.com", dns_status=DnsStatus.NXDOMAIN)
    assert check_subdomain_takeover(nx_rec, "example.com", resolver=res, http_fetch_fn=lambda h, t: (None, "")) is None
