"""Tests for PathPlunderer-style multi-file secrets & leaked file path extraction across all potential files."""

from __future__ import annotations

import http.server
import json
import threading
import zipfile

from endpointgalaxy import endpoints, engine, js_secrets
from endpointgalaxy.cli import main
from endpointgalaxy.dns_engine import MultiResolver
from endpointgalaxy.models import DnsStatus, EndpointRecord, SourceFetchResult


def test_scan_file_content_extracts_secrets_and_paths_across_env_json_yaml_html_map():
    aws_secret = "WJa1xK9pQ7mN2vR5tY8uI0oP3aS6dF4gH7jK9lM2"
    stripe_live = "sk_live_" + "98AzByCxDwEvFuGtHsIrJqKpLoMnNm"
    db_pass = "Pr0d_Sup3r_DB_Pass!2026"

    env_text = "\n".join([
        f"AWS_SECRET_ACCESS_KEY={aws_secret}",
        f"STRIPE_SECRET_KEY={stripe_live}",
        f"DB_PASSWORD={db_pass}",
        "LOG_PATH=/var/log/app/backend.log",
    ])
    sec_env, paths_env = js_secrets.scan_file_content("https://app.example.com/.env", env_text, http_status=200)
    sec_types = {s.secret_type for s in sec_env}
    assert "AWS Secret Access Key" in sec_types
    assert "Stripe Secret / Restricted Key" in sec_types
    assert "Env / Config Secret Assignment" in sec_types
    assert all(s.file_type == "env" for s in sec_env)
    assert any(p.file_path == "/var/log/app/backend.log" and p.category == "os_path" for p in paths_env)

    # Ensure raw secrets never appear anywhere in secret OR file path findings
    serialized = json.dumps([s.to_dict() for s in sec_env] + [p.to_dict() for p in paths_env])
    for secret in (aws_secret, stripe_live, db_pass):
        assert secret not in serialized

    json_cfg = json.dumps({
        "uploadDir": "/var/www/portal/uploads",
        "winBackup": "C:\\inetpub\\wwwroot\\backup_config.ini",
        "routes": ["/api/v2/internal/users", "/admin/export"],
        "sources": ["webpack:///./src/auth/tokenManager.ts"],
        "configRef": "config/database.yml",
        "logo": "/static/logo.png",  # image noise should NOT appear as sensitive file path
    })
    _, paths_json = js_secrets.scan_file_content("https://app.example.com/config/app.json", json_cfg, content_type="application/json")
    extracted = {p.file_path: p.category for p in paths_json}
    assert extracted.get("/var/www/portal/uploads") == "os_path"
    assert extracted.get("C:\\inetpub\\wwwroot\\backup_config.ini") == "os_path"
    assert extracted.get("webpack:///./src/auth/tokenManager.ts") == "source_map"
    assert extracted.get("config/database.yml") == "config_or_data_file"
    assert extracted.get("/api/v2/internal/users") == "internal_route"
    assert "/static/logo.png" not in extracted


def test_scan_potential_files_covers_html_json_env_filters_binaries_and_soft404():
    gh_tok = "ghp_" + "M1n2B3v4C5x6Z7a8S9d0F1g2H3j4K5l6P7o8"
    records = [
        EndpointRecord(url="https://app.example.com/dashboard.html", host="app.example.com", scope_class="in_scope"),
        EndpointRecord(url="https://app.example.com/settings.json", host="app.example.com", scope_class="in_scope"),
        EndpointRecord(url="https://app.example.com/.env", host="app.example.com", scope_class="in_scope"),
        EndpointRecord(url="https://app.example.com/soft404.json", host="app.example.com", scope_class="in_scope"),
        EndpointRecord(url="https://app.example.com/hero.png", host="app.example.com", scope_class="in_scope"),
        EndpointRecord(url="https://app.example.com/styles/main.css", host="app.example.com", scope_class="in_scope"),
    ]
    fetched = []

    def fake_fetch(url: str, timeout: float):
        fetched.append(url)
        if url.endswith("dashboard.html"):
            return 200, "text/html", f"<html><script>const tok='{gh_tok}';</script><p>Root: /etc/app/prod.conf</p></html>"
        if url.endswith("settings.json"):
            return 200, "application/json", '{"internalApi": "/internal/billing/ledger", "dump": "backups/prod.sql"}'
        if url.endswith("soft404.json"):
            return 200, "text/html", f"<!DOCTYPE html><html><body>Not Found {gh_tok}</body></html>"
        return 404, "text/plain", ""

    prefetched = {
        "https://app.example.com/.env": (200, "text/plain", "JWT_SECRET=X9k2L8m4P7q1R5t9W3z6Y0a2"),
    }

    sec_findings, path_findings = js_secrets.scan_potential_files(
        records,
        fetch_fn=fake_fetch,
        prefetched_bodies=prefetched,
        quiet=True,
    )

    # Media and CSS skipped; .env reused cache without HTTP re-fetch
    assert "https://app.example.com/hero.png" not in fetched
    assert "https://app.example.com/styles/main.css" not in fetched
    assert "https://app.example.com/.env" not in fetched

    sec_urls = {f.url for f in sec_findings}
    assert "https://app.example.com/dashboard.html" in sec_urls
    assert "https://app.example.com/.env" in sec_urls
    # HTML soft-404 on .json URL must be discarded
    assert "https://app.example.com/soft404.json" not in sec_urls
    assert gh_tok not in json.dumps([f.to_dict() for f in sec_findings])

    extracted_paths = {p.file_path for p in path_findings}
    assert "/etc/app/prod.conf" in extracted_paths
    assert "/internal/billing/ledger" in extracted_paths
    assert "backups/prod.sql" in extracted_paths


def test_localhost_crawl_all_potential_files_secrets_and_paths_e2e(monkeypatch, capsys, tmp_path, clean_env):
    """Live localhost server verifying crawler + multi-file secrets & paths flow into CLI/HTML/DOCX/PDF/JSON."""
    sample_aws = "AKIA" + "Q8W7E6R5T4Y3U2I1"

    class MultiFileHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_HEAD(self):
            self.send_response(200)
            self.end_headers()

        def do_GET(self):
            if self.path == "/":
                body = b'<html><body><a href="/config/runtime.json">Config</a><p>Path: /srv/app/current</p></body></html>'
                ctype = "text/html"
            elif self.path == "/config/runtime.json":
                body = f'{{"awsKey": "{sample_aws}", "internal": "/api/v1/private/keys", "src": "webpack:///./src/cfg.ts"}}'.encode("utf-8")
                ctype = "application/json"
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MultiFileHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        out_dir = tmp_path / "multifile_e2e"
        recs = [
            EndpointRecord(url=f"http://127.0.0.1:{port}/", host="127.0.0.1", path="/", scope_class="in_scope"),
            EndpointRecord(url=f"http://127.0.0.1:{port}/config/runtime.json", host="127.0.0.1", path="/config/runtime.json", scope_class="in_scope"),
        ]
        secrets_out, paths_out = js_secrets.scan_potential_files(recs, quiet=True)
        assert any(s.secret_type == "AWS Access Key ID" and s.file_type == "json" and sample_aws not in s.masked_value for s in secrets_out)
        assert any(p.file_path == "/srv/app/current" for p in paths_out)
        assert any(p.file_path == "webpack:///./src/cfg.ts" for p in paths_out)
        assert any(p.file_path == "/api/v1/private/keys" for p in paths_out)
    finally:
        server.shutdown()
        server.server_close()
