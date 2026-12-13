"""Tests for Gau, Common Crawl, Hakrawler, Waybackurls, and --check-tools health checker."""

from __future__ import annotations

import json

from endpointgalaxy import cli_tools, endpoints, tool_health
from endpointgalaxy.utils import SubprocessOutcome


class _FakeResp:
    def __init__(self, status_code=200, text="", json_data=None):
        self.status_code = status_code
        self.text = text
        self._json = json_data

    def json(self):
        return self._json


def test_gau_integration_flag_detection_validation_dedup_and_errors(monkeypatch):
    calls = []
    monkeypatch.setattr(cli_tools, "find_executable", lambda names: "/usr/bin/gau")

    def fake_run(cmd, input_text=None, timeout=60, logger=None):
        calls.append((cmd, input_text, timeout))
        if "--help" in cmd:
            return SubprocessOutcome(0, "Usage:\n  gau [options]\n  --subs  include subdomains", "")
        return SubprocessOutcome(
            0,
            "\n".join([
                "https://api.example.com/v1/users",
                "https://API.EXAMPLE.COM:443/v1/users",  # duplicate after normalization
                "http://invalid_host!/path",  # invalid host rejected
                "not-a-url-noise",
            ]),
            "",
        )

    monkeypatch.setattr(cli_tools, "run_subprocess_detailed", fake_run)
    res = cli_tools.fetch_gau_detailed("example.com")
    assert res.ok is True
    assert res.items == ["https://api.example.com/v1/users"]
    assert any("--subs" in c[0] and "example.com" in c[0] for c in calls)

    # Error / non-zero exit must NOT report ok=True
    def fake_fail(cmd, input_text=None, timeout=60, logger=None):
        if "--help" in cmd:
            return SubprocessOutcome(0, "--subs", "")
        return SubprocessOutcome(1, "", "provider error")

    monkeypatch.setattr(cli_tools, "run_subprocess_detailed", fake_fail)
    err_res = cli_tools.fetch_gau_detailed("example.com")
    assert err_res.ok is False
    assert "provider error" in err_res.error

    # Timeout handling
    def fake_timeout(cmd, input_text=None, timeout=60, logger=None):
        if "--help" in cmd:
            return SubprocessOutcome(0, "--subs", "")
        return SubprocessOutcome(124, "", "", timed_out=True, error="gau timed out after 90s")

    monkeypatch.setattr(cli_tools, "run_subprocess_detailed", fake_timeout)
    to_res = cli_tools.fetch_gau_detailed("example.com")
    assert to_res.timed_out is True
    assert to_res.ok is False


def test_hakrawler_integration_parses_tagged_and_relative_js_links(monkeypatch):
    monkeypatch.setattr(cli_tools, "find_executable", lambda names: "/usr/bin/hakrawler")

    def fake_run(cmd, input_text=None, timeout=60, logger=None):
        if "-h" in cmd:
            return SubprocessOutcome(0, "Usage:\n  -d int\n  -subs\n  -insecure\n  -u", "")
        return SubprocessOutcome(
            0,
            "\n".join([
                "[href] https://app.example.com/dashboard",
                "[script] /static/bundle.js",
                "[linkfinder] https://app.example.com/api/v2/items",
                "libpostal noise message",
                "[href] https://app.example.com/dashboard",
            ]),
            "",
        )

    monkeypatch.setattr(cli_tools, "run_subprocess_detailed", fake_run)
    res = cli_tools.fetch_hakrawler_detailed("app.example.com")
    assert res.ok is True
    assert res.items == [
        "https://app.example.com/dashboard",
        "https://app.example.com/static/bundle.js",
        "https://app.example.com/api/v2/items",
    ]


def test_waybackurls_integration_and_timeout(monkeypatch):
    monkeypatch.setattr(cli_tools, "find_executable", lambda names: "/usr/bin/waybackurls")

    def fake_run(cmd, input_text=None, timeout=120, logger=None):
        assert input_text == "example.com\n"
        return SubprocessOutcome(
            0,
            "https://example.com/a\nhttps://example.com/a\nhttps://sub.example.com/login\n",
            "",
        )

    monkeypatch.setattr(cli_tools, "run_subprocess_detailed", fake_run)
    res = cli_tools.fetch_waybackurls_detailed("example.com")
    assert res.ok is True
    assert res.items == ["https://example.com/a", "https://sub.example.com/login"]


def test_commoncrawl_uses_cdx_api_endpoint_pagination_and_errors(monkeypatch):
    monkeypatch.setattr(endpoints, "_COMMONCRAWL_CACHE", None)
    requested = []

    def fake_http(method, url, **kw):
        requested.append((url, kw.get("params")))
        if "collinfo.json" in url:
            return _FakeResp(
                200,
                json_data=[{"id": "CC-MAIN-2026-47", "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-47-index"}],
            )
        if url == "https://index.commoncrawl.org/CC-MAIN-2026-47-index":
            page = (kw.get("params") or {}).get("page")
            if page is None:
                return _FakeResp(
                    200,
                    text='{"url": "https://example.com/page0"}\n{"url": "https://EXAMPLE.COM/page0"}\n',
                )
            if page == "1":
                return _FakeResp(200, text='{"url": "https://example.com/page1"}\n')
        return _FakeResp(404)

    monkeypatch.setattr(endpoints, "http_request_with_retry", fake_http)
    res = endpoints.fetch_commoncrawl_detailed("example.com", max_pages=2)
    assert res.ok is True
    assert res.items == ["https://example.com/page0", "https://example.com/page1"]
    assert any(r[0].endswith("-index") for r in requested)

    # All endpoints fail -> ok must be False with clear error
    monkeypatch.setattr(endpoints, "_COMMONCRAWL_CACHE", None)
    monkeypatch.setattr(endpoints, "http_request_with_retry", lambda *a, **kw: _FakeResp(503))
    fail_res = endpoints.fetch_commoncrawl_detailed("example.com", indices=["CC-MAIN-2026-47"])
    assert fail_res.ok is False
    assert "HTTP 503" in fail_res.error


def test_tool_health_check_classifications(monkeypatch, capsys):
    def fake_find(names):
        if "gau" in names:
            return "/usr/bin/gau"
        if "hakrawler" in names:
            return "/usr/bin/hakrawler"
        if "waybackurls" in names:
            return "/usr/bin/waybackurls"
        return None

    def fake_sub(cmd, **kw):
        exe = cmd[0]
        if "gau" in exe:
            if "--version" in cmd:
                return SubprocessOutcome(0, "gau version 2.1.0", "")
            return SubprocessOutcome(0, "Usage: --subs", "")
        if "hakrawler" in exe:
            # Incompatible CLI missing expected flags
            return SubprocessOutcome(0, "totally incompatible help output", "")
        if "waybackurls" in exe:
            return SubprocessOutcome(124, "", "", timed_out=True, error="timed out")
        return SubprocessOutcome(1, "", "")

    monkeypatch.setattr(tool_health, "find_executable", fake_find)
    monkeypatch.setattr(tool_health, "run_subprocess_detailed", fake_sub)

    code, results = tool_health.run_tool_health_check(
        offline=True,
        upstream_lookup_fn=lambda repo: "2.2.3" if repo == "lc/gau" else "",
    )
    assert code == 0
    by_name = {r.name: r for r in results}
    assert by_name["gau"].status == "Working"  # offline skips upstream outdated unless online
    assert by_name["hakrawler"].status == "Incompatible"
    assert by_name["waybackurls"].status == "Not responding"
    assert by_name["subfinder"].status == "Missing"

    # When online and upstream is newer, status becomes Outdated
    gau_spec = next(s for s in tool_health.TOOL_SPECS if s.name == "gau")
    online_gau = tool_health.check_single_tool(gau_spec, offline=False, upstream_lookup_fn=lambda repo: "2.2.3")
    assert online_gau.status == "Outdated"
    assert online_gau.latest_version == "2.2.3"


def test_commoncrawl_connection_refused_circuit_breaker_and_params(monkeypatch):
    monkeypatch.setattr(endpoints, "_COMMONCRAWL_CACHE", None)
    calls = []

    def fake_refuse(method, url, **kw):
        calls.append((url, kw.get("params") or {}))
        raise OSError("[Errno 111] Connection refused")

    monkeypatch.setattr(endpoints, "http_request_with_retry", fake_refuse)
    res = endpoints.fetch_commoncrawl_detailed(
        "example.com",
        indices=["CC-MAIN-2026-47", "CC-MAIN-2026-43", "CC-MAIN-2026-39", "CC-MAIN-2026-33"],
        retries=1,
    )
    assert res.ok is False
    # Must stop after 2 consecutive connection refusals instead of hammering indices 3 & 4
    assert len(calls) == 2
    assert all(p.get("fl") == "url" and p.get("limit") == "1000" for _, p in calls)
    assert "Connection refused" in res.error

    # Verify per-scan aggregator skips redundant sub-calls once cc_unavailable_error is set
    agg = endpoints.EndpointAggregator("example.com")
    cc_invocations = {"n": 0}

    def counting_cc(*a, **kw):
        cc_invocations["n"] += 1
        return endpoints.SourceFetchResult("CommonCrawl", False, items=[], error="[Errno 111] Connection refused")

    monkeypatch.setattr(endpoints, "fetch_commoncrawl_detailed", counting_cc)
    monkeypatch.setattr(endpoints, "fetch_wayback_cdx_detailed", lambda *a, **kw: endpoints.SourceFetchResult("wayback_cdx", True, items=[]))
    monkeypatch.setattr(endpoints, "fetch_otx_full", lambda *a, **kw: [])
    monkeypatch.setattr(endpoints, "fetch_urlscan", lambda *a, **kw: [])

    class Args:
        timeout = 5.0
        retries = 1
        no_external_tools = True
        no_wayback = True
        no_commoncrawl = False
        no_robots = True
        otx_limit = 10
        urlscan_limit = 10
        cc_index = ""

    endpoints.collect_for_subdomain("example.com", Args(), None, None, scope_root="example.com", aggregator=agg)
    endpoints.collect_for_subdomain("api.example.com", Args(), None, None, scope_root="example.com", aggregator=agg)
    assert cc_invocations["n"] == 1
