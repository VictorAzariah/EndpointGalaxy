"""Tests for newly integrated passive red-team enum CLI tools and free passive APIs."""

from __future__ import annotations

import json
from pathlib import Path

from endpointgalaxy import cli_tools, endpoints, passive_sources
from endpointgalaxy.doctor import EXTERNAL_TOOLS
from endpointgalaxy.reporting import _tone_for_value
from endpointgalaxy.tool_health import TOOL_SPECS
from endpointgalaxy.utils import SubprocessOutcome


class _FakeResp:
    def __init__(self, status_code=200, json_data=None):
        self.status_code = status_code
        self._json = json_data

    def json(self):
        return self._json


def test_all_10_new_passive_tools_registered():
    expected = {
        "chaos",
        "github-subdomains",
        "gitlab-subdomains",
        "sublist3r",
        "tlsx",
        "cero",
        "asnmap",
        "uncover",
        "dnsrecon",
        "urlfinder",
    }
    assert expected.issubset({s.name for s in TOOL_SPECS})
    assert expected.issubset({name for name, _, _ in EXTERNAL_TOOLS})
    assert _tone_for_value("Missing") == "warn"


def test_passive_cli_wrappers_parse_scope_and_use_safe_env(monkeypatch):
    seen_calls = []

    def fake_find(names):
        return f"/tools/{names[0]}"

    def fake_run(cmd, input_text=None, timeout=60, logger=None, env=None):
        seen_calls.append((list(cmd), env))
        exe = Path(cmd[0]).name
        if exe == "chaos":
            return SubprocessOutcome(0, "chaos.example.com\nevil.org\n", "")
        if exe == "github-subdomains":
            out_path = cmd[cmd.index("-o") + 1]
            Path(out_path).write_text("gh.example.com\nother.net\n", encoding="utf-8")
            return SubprocessOutcome(0, "", "")
        if exe == "gitlab-subdomains":
            return SubprocessOutcome(0, "gl.example.com\n", "")
        if exe == "sublist3r":
            out_path = cmd[cmd.index("-o") + 1]
            Path(out_path).write_text("subl.example.com\n", encoding="utf-8")
            return SubprocessOutcome(0, "", "")
        if exe == "tlsx":
            return SubprocessOutcome(0, "*.san.example.com\ncn.example.com\nthirdparty.org\n", "")
        if exe == "cero":
            return SubprocessOutcome(0, "cero.example.com\n*.wild.example.com\n", "")
        if exe == "uncover":
            return SubprocessOutcome(0, "unc.example.com:443\n203.0.113.10:80\n", "")
        if exe == "dnsrecon":
            out_path = cmd[cmd.index("-j") + 1]
            Path(out_path).write_text(
                json.dumps([
                    {"type": "A", "name": "rec.example.com"},
                    {"type": "MX", "exchange": "mail.example.com"},
                    {"type": "NS", "target": "ns.external.org"},
                ]),
                encoding="utf-8",
            )
            return SubprocessOutcome(0, "", "")
        if exe == "asnmap":
            return SubprocessOutcome(0, "203.0.113.0/24\nnot-a-cidr\n198.51.100.0/24\n", "")
        if exe == "urlfinder":
            return SubprocessOutcome(0, "https://api.example.com/v2\nhttps://evil.org/x\n", "")
        return SubprocessOutcome(1, "", "")

    monkeypatch.setattr(cli_tools, "find_executable", fake_find)
    monkeypatch.setattr(cli_tools, "run_subprocess_detailed", fake_run)

    fake_chaos = "pdcp_" + "FakeChaosKey12345"
    fake_gh = "ghp_" + "FakeGithubToken12345"
    fake_gl = "glpat-" + "FakeGitlabToken12345"

    assert cli_tools.fetch_chaos_cli("example.com", api_key=fake_chaos) == ["chaos.example.com"]
    assert cli_tools.fetch_github_subdomains("example.com", github_token=fake_gh) == ["gh.example.com"]
    assert cli_tools.fetch_gitlab_subdomains("example.com", gitlab_token=fake_gl) == ["gl.example.com"]
    assert cli_tools.fetch_sublist3r("example.com") == ["subl.example.com"]
    assert cli_tools.fetch_tlsx_san("example.com") == ["cn.example.com", "san.example.com"]
    assert cli_tools.fetch_cero("example.com") == ["cero.example.com", "wild.example.com"]
    assert cli_tools.fetch_uncover("example.com") == ["unc.example.com"]
    assert cli_tools.fetch_dnsrecon("example.com") == ["mail.example.com", "rec.example.com"]
    assert cli_tools.fetch_asnmap_cidrs("example.com") == ["198.51.100.0/24", "203.0.113.0/24"]
    uf = cli_tools.fetch_urlfinder_detailed("example.com")
    assert uf.ok is True
    assert uf.items == ["https://api.example.com/v2"]

    # Secrets passed via subprocess env (not CLI args) for chaos & github-subdomains
    chaos_cmd, chaos_env = next(c for c in seen_calls if Path(c[0][0]).name == "chaos")
    assert fake_chaos not in " ".join(chaos_cmd)
    assert chaos_env["PDCP_API_KEY"] == fake_chaos
    gh_cmd, gh_env = next(c for c in seen_calls if Path(c[0][0]).name == "github-subdomains")
    assert fake_gh not in " ".join(gh_cmd)
    assert gh_env["GITHUB_TOKEN"] == fake_gh


def test_passive_cli_token_tools_skip_without_tokens(monkeypatch):
    monkeypatch.setattr(cli_tools, "find_executable", lambda names: f"/tools/{names[0]}")
    monkeypatch.delenv("CHAOS_API_KEY", raising=False)
    monkeypatch.delenv("PDCP_API_KEY", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITLAB_TOKEN", raising=False)
    called = {"n": 0}
    monkeypatch.setattr(cli_tools, "run_subprocess_detailed", lambda *a, **kw: called.__setitem__("n", called["n"] + 1))

    assert cli_tools.fetch_chaos_cli("example.com", api_key="") == []
    assert cli_tools.fetch_github_subdomains("example.com", github_token="") == []
    assert cli_tools.fetch_gitlab_subdomains("example.com", gitlab_token="") == []
    assert called["n"] == 0


def test_new_free_passive_apis_anubis_urlscan_wayback(monkeypatch):
    def fake_http(method, url, **kw):
        if "jldc.me/anubis" in url:
            return _FakeResp(200, ["anubis.example.com", "*.wild.example.com", "evil.org"])
        if "urlscan.io/api/v1/search" in url:
            return _FakeResp(200, {
                "results": [
                    {"page": {"domain": "scan.example.com"}, "task": {"domain": "task.example.com"}},
                    {"page": {"domain": "unrelated.net"}},
                ],
            })
        if "web.archive.org/cdx" in url:
            return _FakeResp(200, [
                ["original"],
                ["https://hist.example.com/old/page"],
                ["https://other.org/ignored"],
            ])
        return _FakeResp(404)

    monkeypatch.setattr(passive_sources, "http_request_with_retry", fake_http)
    assert passive_sources.fetch_anubis_db("example.com") == ["anubis.example.com", "wild.example.com"]
    assert passive_sources.fetch_urlscan_subdomains("example.com") == ["scan.example.com", "task.example.com"]
    assert passive_sources.fetch_wayback_subdomains("example.com") == ["hist.example.com"]


def test_urlfinder_integrated_in_collect_for_subdomain(monkeypatch):
    monkeypatch.setattr(endpoints, "fetch_waybackurls_detailed", lambda *a, **kw: endpoints.SourceFetchResult("waybackurls", True, items=[]))
    monkeypatch.setattr(endpoints, "fetch_gau_detailed", lambda *a, **kw: endpoints.SourceFetchResult("gau", True, items=[]))
    monkeypatch.setattr(endpoints, "fetch_urlfinder_detailed", lambda *a, **kw: endpoints.SourceFetchResult("urlfinder", True, items=["https://example.com/uf-path"]))
    monkeypatch.setattr(endpoints, "fetch_hakrawler_detailed", lambda *a, **kw: endpoints.SourceFetchResult("hakrawler", True, items=[]))
    monkeypatch.setattr(endpoints, "fetch_gospider", lambda *a, **kw: [])
    monkeypatch.setattr(endpoints, "fetch_katana", lambda *a, **kw: [])
    monkeypatch.setattr(endpoints, "fetch_otx_full", lambda *a, **kw: [])
    monkeypatch.setattr(endpoints, "fetch_urlscan", lambda *a, **kw: [])

    class Args:
        timeout = 5.0
        retries = 1
        no_external_tools = False
        no_wayback = True
        no_commoncrawl = True
        no_robots = True
        otx_limit = 10
        urlscan_limit = 10
        cc_index = ""

    agg = endpoints.EndpointAggregator("example.com")
    urls, _, counts = endpoints.collect_for_subdomain("example.com", Args(), None, None, scope_root="example.com", aggregator=agg)
    assert "https://example.com/uf-path" in urls
    assert counts["urlfinder"] == 1
    assert "urlfinder" in agg.records["https://example.com/uf-path"].sources
