"""Tests for passive/company/CLI discovery sources, malformed responses, timeouts, and rate limits."""

from __future__ import annotations

import json
import subprocess

import httpx
import pytest

from endpointgalaxy import cli_tools, company_discovery, passive_sources
from endpointgalaxy.utils import http_request_with_retry, run_subprocess_capture


class _FakeResponse:
    def __init__(self, status_code=200, text="", json_data=None, headers=None, raise_json=False):
        self.status_code = status_code
        self.text = text
        self._json = json_data
        self.headers = headers or {}
        self._raise_json = raise_json
        self.content = text.encode("utf-8")

    def json(self):
        if self._raise_json:
            raise ValueError("invalid json")
        return self._json


def test_crtsh_filters_garbage_and_out_of_scope_and_captures_first_seen(monkeypatch):
    payload = [
        {
            "name_value": "*.api.example.com\nhttps://bad.example.com/path\nsni.cloudflaressl.com\nnotexample.com\n*.*.example.com",
            "not_before": "2024-01-15T00:00:00",
        },
        {
            "name_value": "portal.example.com.\nadmin@example.com\n192.168.1.5",
            "entry_timestamp": "2023-06-01T12:00:00",
        },
    ]
    monkeypatch.setattr(
        passive_sources,
        "http_request_with_retry",
        lambda *a, **kw: _FakeResponse(200, json_data=payload),
    )
    first_seen = {}
    out = passive_sources.fetch_crtsh("example.com", first_seen_out=first_seen)
    assert out == ["api.example.com", "portal.example.com"]
    assert first_seen["api.example.com"] == "2024-01-15T00:00:00"
    assert first_seen["portal.example.com"] == "2023-06-01T12:00:00"


@pytest.mark.parametrize("bad_resp", [
    _FakeResponse(502, text="Bad Gateway", raise_json=True),
    _FakeResponse(200, text="<html>oops</html>", raise_json=True),
    _FakeResponse(200, json_data={"unexpected": "dict"}),
    None,
])
def test_passive_sources_handle_malformed_responses_gracefully(monkeypatch, bad_resp):
    monkeypatch.setattr(passive_sources, "http_request_with_retry", lambda *a, **kw: bad_resp)
    assert passive_sources.fetch_crtsh("example.com") == []
    assert passive_sources.fetch_certspotter("example.com") == []
    assert passive_sources.fetch_bufferover("example.com") == []
    assert passive_sources.fetch_threatminer("example.com") == []
    assert passive_sources.fetch_threatcrowd("example.com") == []
    assert passive_sources.fetch_alienvault_subdomains("example.com") == []
    assert passive_sources.fetch_leakix("example.com") == []
    assert passive_sources.fetch_virustotal("example.com", "dummy") == []
    assert passive_sources.fetch_securitytrails("example.com", "dummy") == []


def test_api_key_sources_reject_invalid_and_out_of_scope(monkeypatch):
    def fake_http(method, url, **kw):
        if "shodan.io" in url:
            return _FakeResponse(200, json_data={"subdomains": ["", "@", "dev", "bad/sub", "*.wc"]})
        if "securitytrails.com" in url:
            return _FakeResponse(200, json_data={"subdomains": ["app", "bad_sub", "sub.example.com"]})
        if "virustotal.com" in url:
            params = kw.get("params") or {}
            if params.get("limit"):
                return _FakeResponse(200, json_data={
                    "data": [{"id": "vt1.example.com"}, {"id": "evil.com"}],
                    "links": {"next": "https://www.virustotal.com/api/v3/domains/example.com/subdomains?cursor=2"},
                })
            return _FakeResponse(200, json_data={"data": [{"id": "vt2.example.com"}], "links": {}})
        if "fullhunt.io" in url:
            return _FakeResponse(200, json_data={"hosts": ["fh.example.com", "10.0.0.1"]})
        if "binaryedge.io" in url:
            return _FakeResponse(200, json_data={"events": ["be.example.com", "notexample.com"]})
        if "censys.io" in url:
            return _FakeResponse(200, json_data={"result": {"hits": [{"names": ["*.cs.example.com", "example.com.bad.org"]}]}})
        if "projectdiscovery.io" in url:
            return _FakeResponse(200, json_data={"subdomains": ["ch", "ch2.example.com"]})
        if "zoomeye.ai/v2/search" in url:
            return _FakeResponse(200, json_data={
                "code": 60000,
                "data": [
                    {"domain": "ze.example.com"},
                    {"domain": "other.net"},
                    {"ssl": {"cert": {"subject": {"cn": "*.sslze.example.com"}}}},
                ],
            })
        return _FakeResponse(404)

    monkeypatch.setattr(passive_sources, "http_request_with_retry", fake_http)
    assert passive_sources.fetch_shodan_subdomains("example.com", "k") == ["dev.example.com", "example.com"]
    assert passive_sources.fetch_securitytrails("example.com", "k") == ["app.example.com", "sub.example.com"]
    assert passive_sources.fetch_virustotal("example.com", "k") == ["vt1.example.com", "vt2.example.com"]
    assert passive_sources.fetch_fullhunt("example.com", "k") == ["fh.example.com"]
    assert passive_sources.fetch_binaryedge("example.com", "k") == ["be.example.com"]
    assert passive_sources.fetch_censys_subdomains("example.com", "id", "sec") == ["cs.example.com"]
    assert passive_sources.fetch_chaos("example.com", "k") == ["ch.example.com", "ch2.example.com"]
    assert passive_sources.fetch_zoomeye("example.com", "k") == ["sslze.example.com", "ze.example.com"]


def test_api_error_hints_printed_for_shodan_censys_and_chaos(monkeypatch, capsys):
    def fake_err(method, url, **kw):
        if "shodan.io" in url:
            return _FakeResponse(403, json_data={"error": "Requires membership or higher"})
        if "api.platform.censys.io" in url:
            return _FakeResponse(403, json_data={"error": "Organization required"})
        if "dns.projectdiscovery.io" in url:
            return _FakeResponse(401, json_data={"message": "Unauthorized"})
        return _FakeResponse(404)

    monkeypatch.setattr(passive_sources, "http_request_with_retry", fake_err)
    assert passive_sources.fetch_shodan_subdomains("example.com", "k") == []
    assert passive_sources.fetch_censys_subdomains("example.com", api_token="tok") == []
    assert passive_sources.fetch_chaos("example.com", "k") == []
    out = capsys.readouterr().out
    assert "Requires membership or higher" in out
    assert "InternetDB" in out
    assert "Organization required" in out
    assert "PDCP API key" in out


def test_censys_v3_pat_subdomains_and_org_search(monkeypatch):
    fake_pat = "censys_" + "UnitTestPatToken99999"
    fake_org = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    calls = []

    def fake_v3(method, url, headers=None, params=None, json_body=None, **kw):
        calls.append((method, url, dict(headers or {}), params, json_body))
        return _FakeResponse(
            200,
            json_data={
                "result": {
                    "hits": [
                        {"webproperty_v1": {"resource": {"webproperty_id": "app.example.com:443", "hostname": "app.example.com"}}},
                        {"certificate_v1": {"resource": {"names": ["*.api.example.com", "evil.org"]}}},
                        {"host_v1": {"resource": {"dns": {"names": ["portal.example.com"]}}}},
                    ]
                }
            },
        )

    monkeypatch.setattr(passive_sources, "http_request_with_retry", fake_v3)
    monkeypatch.setattr(company_discovery, "http_request_with_retry", fake_v3)
    subs = passive_sources.fetch_censys_subdomains("example.com", api_token=fake_pat, org_id=fake_org)
    assert subs == ["api.example.com", "app.example.com", "portal.example.com"]
    assert calls[0][1] == "https://api.platform.censys.io/v3/global/search/query"
    assert calls[0][2]["Authorization"] == f"Bearer {fake_pat}"
    assert calls[0][2]["X-Organization-ID"] == fake_org
    assert calls[0][3] == {"organization_id": fake_org}

    org_domains = company_discovery.fetch_censys_org("Acme Corp", api_token=fake_pat, org_id=fake_org)
    assert "app.example.com" in org_domains
    assert "api.example.com" in org_domains
    assert "web.cert.parsed.subject.organization" in calls[-1][4]["query"]


def test_company_discovery_filters_filenames_and_parses_harvester(monkeypatch, tmp_path):
    html = "<table><tr><td>acme-corp.net</td><td>readme.md</td><td>viewdns.info</td><td>bad/path</td></tr></table>"
    monkeypatch.setattr(
        company_discovery,
        "http_request_with_retry",
        lambda *a, **kw: _FakeResponse(200, text=html),
    )
    assert company_discovery.fetch_reversewhois_viewdns("Acme Corp") == ["acme-corp.net"]

    # Mock theHarvester writing JSON file
    monkeypatch.setattr(company_discovery, "find_executable", lambda names: "/usr/bin/theHarvester")

    def fake_run(cmd, **kw):
        out_prefix = cmd[cmd.index("-f") + 1]
        with open(out_prefix + ".json", "w", encoding="utf-8") as fh:
            json.dump({"hosts": ["sub.example.com:1.2.3.4", "evil.com", "bad host"]}, fh)
        return ""

    monkeypatch.setattr(company_discovery, "run_subprocess_capture", fake_run)
    assert company_discovery.fetch_theharvester("example.com", "") == ["sub.example.com"]


def test_missing_external_tools_and_subprocess_timeouts(monkeypatch):
    monkeypatch.setattr(cli_tools, "find_executable", lambda names: None)
    assert cli_tools.fetch_amass_passive("example.com") == []
    assert cli_tools.fetch_amass_active("example.com") == []
    assert cli_tools.fetch_assetfinder("example.com") == []
    assert cli_tools.fetch_subfinder("example.com") == []
    assert cli_tools.fetch_findomain("example.com") == []
    assert cli_tools.fetch_waybackurls("example.com") == []
    assert cli_tools.fetch_gau("example.com") == []
    assert cli_tools.fetch_gospider("example.com") == []
    assert cli_tools.fetch_hakrawler("example.com") == []
    assert cli_tools.fetch_katana("example.com") == []

    # Timeout handling in run_subprocess_capture
    def raise_timeout(*a, **kw):
        raise subprocess.TimeoutExpired(cmd="subfinder", timeout=1, output="api.example.com\n")

    monkeypatch.setattr(subprocess, "run", raise_timeout)
    out = run_subprocess_capture(["subfinder", "-d", "example.com"], timeout=1, suppress_stderr=True)
    assert "api.example.com" in out


def test_http_retry_handles_rate_limit_429(monkeypatch):
    attempts = {"n": 0}

    class _MockClient:
        def __init__(self, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def request(self, method, url, **kw):
            attempts["n"] += 1
            if attempts["n"] == 1:
                return _FakeResponse(429, headers={"Retry-After": "0.01"})
            return _FakeResponse(200, json_data={"ok": True})

    monkeypatch.setattr(httpx, "Client", _MockClient)
    resp = http_request_with_retry("GET", "https://api.example.org/test", retries=2)
    assert resp.status_code == 200
    assert attempts["n"] == 2
