"""Tests for PathPlunderer-style queue-based live crawler and right-page filtering."""

from __future__ import annotations

import http.server
import threading

from endpointgalaxy import crawler, js_secrets
from endpointgalaxy.models import EndpointRecord


def test_extract_link_references_covers_html_js_css_robots_and_sitemaps():
    html_body = """
    <html>
      <head>
        <meta http-equiv="refresh" content="0; url=/redirected/start">
        <script src="/static/main.js"></script>
      </head>
      <body>
        <a href="/portal/login">Login</a>
        <a href="./profile?tab=keys#frag">Profile</a>
        <a href="https://external-site.org/out">Out of scope</a>
        <a href="mailto:sec@example.com">Mail</a>
        <img srcset="/img/a.png 1x, /api/preview 2x" data-url="/api/v1/items">
        <div style="background:url('/assets/theme.json')"></div>
      </body>
    </html>
    """
    links = crawler.extract_link_references("https://app.example.com/sub/page", html_body, same_origin_only=True)
    assert "https://app.example.com/redirected/start" in links
    assert "https://app.example.com/static/main.js" in links
    assert "https://app.example.com/portal/login" in links
    assert "https://app.example.com/sub/profile?tab=keys" in links
    assert "https://app.example.com/api/preview" in links
    assert "https://app.example.com/api/v1/items" in links
    assert "https://app.example.com/assets/theme.json" in links
    assert not any("external-site.org" in u or "mailto:" in u or "#" in u for u in links)

    js_body = """
    import cfg from "/static/config.js";
    fetch("/api/v2/users");
    axios.post('/graphql', data);
    const routes = { endpoint: "/admin/audit" };
    """
    js_links = crawler.extract_link_references("https://app.example.com/static/main.js", js_body, content_type="application/javascript")
    assert "https://app.example.com/static/config.js" in js_links
    assert "https://app.example.com/api/v2/users" in js_links
    assert "https://app.example.com/graphql" in js_links
    assert "https://app.example.com/admin/audit" in js_links


def test_crawler_skips_junk_smart_skips_dirs_breaks_cycles_and_parses_dir_listing():
    requested = []

    pages = {
        "https://app.example.com/": (
            200,
            {"content-type": "text/html"},
            '<a href="/portal/">Portal</a><a href="/images/banner/">Images</a><img src="/logo.png"><a href="/backup.sql">SQL</a><a href="/loop-a">Loop</a><a href="/secret">Forbidden</a>',
        ),
        "https://app.example.com/portal/": (
            200,
            {"content-type": "text/html"},
            "<html><title>Index of /portal/</title><body><a href='../'>Parent Directory</a><a href='?C=N;O=D'>Sort</a><a href='users.json'>users.json</a><a href='nested/'>nested/</a></body></html>",
        ),
        "https://app.example.com/backup.sql": (200, {"content-type": "application/sql"}, "SHOULD_NOT_DOWNLOAD_GET"),
        "https://app.example.com/loop-a": (302, {"location": "/loop-b"}, ""),
        "https://app.example.com/loop-b": (302, {"location": "/loop-a"}, ""),
        "https://app.example.com/secret": (403, {"content-type": "text/html"}, "Forbidden"),
    }

    def fake_fetch(method, url, timeout):
        requested.append((method, url))
        return pages.get(url, (404, {"content-type": "text/html"}, ""))

    c = crawler.LivePageCrawler(
        base_url="https://app.example.com/",
        max_depth=3,
        max_pages=40,
        threads=2,
        fetch_fn=fake_fetch,
    )
    res = c.crawl()

    # Media asset .png skipped completely; images/ dir not HTML-crawled; backup.sql checked via HEAD only
    assert not any(url.endswith(".png") for _, url in requested)
    assert not any("/images/banner/" == url and m == "GET" for m, url in requested)
    assert ("HEAD", "https://app.example.com/backup.sql") in requested
    assert ("GET", "https://app.example.com/backup.sql") not in requested

    # Directory listing entries found without parent/sort noise
    assert "https://app.example.com/portal/users.json" in res.items
    assert "https://app.example.com/portal/nested/" in res.items
    assert not any("?C=N;O=D" in u for u in res.items)

    # No forced-browsing/403-bypass attempts issued against /secret
    secret_reqs = [item for item in requested if "secret" in item[1]]
    assert secret_reqs == [("GET", "https://app.example.com/secret")]

    # Redirect loop stopped cleanly after single cycle edge
    assert requested.count(("GET", "https://app.example.com/loop-a")) == 1
    assert requested.count(("GET", "https://app.example.com/loop-b")) == 1


def test_crawler_collapses_duplicate_spa_fallback_bodies():
    calls = {"links_checked": 0}
    identical_spa_html = "<html><body><div id='root'></div><a href='/next-a'>a</a><a href='/next-b'>b</a><a href='/next-c'>c</a><a href='/next-d'>d</a></body></html>"

    def fake_fetch(method, url, timeout):
        if url == "https://spa.example.com/":
            return 200, {"content-type": "text/html"}, "<a href='/r1'>1</a><a href='/r2'>2</a><a href='/r3'>3</a><a href='/r4'>4</a>"
        calls["links_checked"] += 1
        return 200, {"content-type": "text/html"}, identical_spa_html

    c = crawler.LivePageCrawler(base_url="https://spa.example.com/", max_depth=4, max_pages=50, threads=1, fetch_fn=fake_fetch)
    res = c.crawl()
    # Root (4 links) + first duplicate extract (4 links) = 8 child fetches max instead of depth-4 runaway
    assert res.ok is True
    assert calls["links_checked"] <= 8


def test_localhost_live_crawler_discovers_nested_endpoints_and_feeds_js_secrets():
    """Live localhost server integration test proving right-page crawling + JS secret handoff."""
    sample_gh = "ghp_" + "M9n8B7v6C5x4Z3a2S1d0F9g8H7j6K5l4P3o2"

    class AppHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_HEAD(self):
            self.send_response(200)
            self.end_headers()

        def do_GET(self):
            routes = {
                "/": (
                    200,
                    "text/html",
                    '<html><script src="/static/app.js"></script><a href="/portal/home">Portal</a><a href="/images/hero.png">Hero</a></html>',
                ),
                "/portal/home": (
                    200,
                    "text/html",
                    '<html><form action="/portal/submit"></form><a href="https://evil-external.example/leak">External</a></html>',
                ),
                "/static/app.js": (
                    200,
                    "application/javascript",
                    f'const token="{sample_gh}"; fetch("/api/v2/private-report");',
                ),
                "/api/v2/private-report": (200, "application/json", '{"status":"ok"}'),
                "/portal/submit": (200, "application/json", '{"submitted":true}'),
            }
            if self.path in routes:
                sc, ctype, body = routes[self.path]
                raw = body.encode("utf-8")
                self.send_response(sc)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            else:
                self.send_response(404)
                self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), AppHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        origin = f"http://127.0.0.1:{port}"
        res = crawler.crawl_live_host(
            f"{origin}/",
            scope_root="127.0.0.1",
            max_depth=3,
            max_pages=20,
            threads=4,
            timeout=3.0,
        )
        assert f"{origin}/portal/home" in res.items
        assert f"{origin}/portal/submit" in res.items
        assert f"{origin}/static/app.js" in res.items
        assert f"{origin}/api/v2/private-report" in res.items
        assert not any("evil-external" in u or "hero.png" in u for u in res.items)

        js_cache = res.metadata["fetched_js_bodies"]
        assert f"{origin}/static/app.js" in js_cache

        # Pass prefetched JS directly into scan_js_secrets (no duplicate fetch needed!)
        fetched_calls = {"n": 0}
        findings = js_secrets.scan_js_secrets(
            [EndpointRecord(url=f"{origin}/static/app.js", host="127.0.0.1", is_js=True, scope_class="in_scope", http_status=200)],
            fetch_js_fn=lambda *a, **kw: fetched_calls.__setitem__("n", fetched_calls["n"] + 1) or (404, "", ""),
            prefetched_js=js_cache,
            quiet=True,
        )
        assert fetched_calls["n"] == 0
        assert len(findings) == 1
        assert findings[0].secret_type == "GitHub Token"
        assert sample_gh not in findings[0].masked_value
        assert sample_gh not in findings[0].context_snippet
    finally:
        server.shutdown()
        server.server_close()
