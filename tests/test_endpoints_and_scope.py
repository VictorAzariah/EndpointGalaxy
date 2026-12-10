"""Tests for endpoint collection, scope enforcement, sitemaps/robots, and local HTTP probing."""

from __future__ import annotations

import asyncio
import http.server
import threading

from endpointgalaxy import endpoints


class _FakeResponse:
    def __init__(self, status_code=200, text="", json_data=None):
        self.status_code = status_code
        self.text = text
        self._json = json_data
        self.content = text.encode("utf-8")

    def json(self):
        return self._json


def test_otx_and_urlscan_prioritize_in_scope_urls_before_limit(monkeypatch):
    def fake_http(method, url, **kw):
        if "otx.alienvault.com" in url:
            return _FakeResponse(
                200,
                json_data={
                    "external_ref": ["https://alienvault.com/pulse/1", "https://twitter.com/x"],
                    "url_list": [{"url": "https://api.example.com/v1/users"}],
                },
            )
        if "urlscan.io" in url:
            return _FakeResponse(
                200,
                json_data={
                    "results": [
                        {
                            "page": {"url": "https://app.example.com/login"},
                            "task": {"url": "https://app.example.com/"},
                            "result": "https://urlscan.io/api/v1/result/123",
                        }
                    ]
                },
            )
        return _FakeResponse(404)

    monkeypatch.setattr(endpoints, "http_request_with_retry", fake_http)
    otx = endpoints.fetch_otx_full("example.com", None, limit=1)
    assert otx == ["https://api.example.com/v1/users"]

    us = endpoints.fetch_urlscan("example.com", None, limit=2)
    assert all("example.com" in u for u in us)
    assert not any("urlscan.io" in u for u in us)


def test_robots_never_queries_out_of_scope_hosts_and_parses_sitemapindex(monkeypatch):
    requested_urls = []

    def fake_http(method, url, **kw):
        requested_urls.append(url)
        if url == "https://sub.example.com/robots.txt":
            return _FakeResponse(
                200,
                text="User-agent: *\nDisallow: /admin # internal\nDisallow: /tmp/*\nSitemap: https://sub.example.com/sitemap_index.xml\n",
            )
        if url == "https://sub.example.com/sitemap_index.xml":
            return _FakeResponse(
                200,
                text='<?xml version="1.0"?><sitemapindex><sitemap><loc>https://sub.example.com/sitemap1.xml</loc></sitemap></sitemapindex>',
            )
        if url == "https://sub.example.com/sitemap1.xml":
            return _FakeResponse(
                200,
                text='<?xml version="1.0"?><urlset><url><loc>https://sub.example.com/docs/api</loc></url></urlset>',
            )
        return _FakeResponse(404)

    monkeypatch.setattr(endpoints, "http_request_with_retry", fake_http)
    out = endpoints.fetch_robots_and_sitemaps(
        ["sub.example.com", "evil-third-party.org", "notexample.com"],
        scope_root="example.com",
    )
    assert not any("evil-third-party.org" in u or "notexample.com" in u for u in requested_urls)
    assert "https://sub.example.com/admin" in out
    assert "https://sub.example.com/docs/api" in out
    assert "https://sub.example.com/robots.txt" in out


def test_commoncrawl_and_wayback_parsing(monkeypatch):
    def fake_http(method, url, **kw):
        if "collinfo.json" in url:
            return _FakeResponse(200, json_data=[{"id": "CC-MAIN-2025-08-index"}])
        if "index.commoncrawl.org" in url:
            return _FakeResponse(200, text='{"url": "https://example.com/a"}\nbadjson\n')
        if "web.archive.org" in url:
            return _FakeResponse(200, json_data=[["original"], ["https://example.com/.env"]])
        return _FakeResponse(404)

    monkeypatch.setattr(endpoints, "_COMMONCRAWL_CACHE", None)
    monkeypatch.setattr(endpoints, "http_request_with_retry", fake_http)
    cc = endpoints.fetch_commoncrawl("example.com")
    wb = endpoints.fetch_wayback_cdx("example.com")
    assert cc == ["https://example.com/a"]
    assert wb == ["https://example.com/.env"]


def test_local_http_server_probing_head_and_get_fallback():
    """Safe localhost integration test for HTTP probing without touching public domains."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_HEAD(self):
            if self.path == "/head-405":
                self.send_response(405)
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()

        def do_GET(self):
            if self.path == "/secret.env":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"OK")
            elif self.path == "/head-405":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"GET_OK")
            else:
                self.send_response(204)
                self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        urls = [
            f"http://127.0.0.1:{port}/secret.env",
            f"http://127.0.0.1:{port}/head-405",
        ]
        alive = asyncio.run(endpoints.gather_alive(urls, concurrency=4, timeout=3.0))
        alive_map = dict(alive)
        assert alive_map[urls[0]] == 200
        assert alive_map[urls[1]] == 200

        probed = endpoints.probe_sensitive_urls([(urls[0], "keyword:.env"), (urls[1], "test")], threads=2, timeout=3.0, quiet=True)
        assert probed[urls[0]] == 200
        assert probed[urls[1]] == 200
    finally:
        server.shutdown()
        server.server_close()


def test_sensitive_and_media_helpers():
    assert endpoints.has_media_extension("https://example.com/logo.png")
    assert not endpoints.has_media_extension("https://example.com/.env")
    ok, reason = endpoints.looks_sensitive("https://example.com/api/.env")
    assert ok and ".env" in reason
