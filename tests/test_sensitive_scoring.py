"""Regression tests for context-aware sensitive URL scoring and false-positive prevention."""

from __future__ import annotations

import pytest

from endpointgalaxy.sensitive import analyze_sensitive_url, looks_sensitive


@pytest.mark.parametrize("url", [
    "https://example.com/random/abcdbxyz",
    "https://example.com/static/user-dashboard",
    "https://example.com/assets/compass/about",
    "https://example.com/happiness/faq",
    "https://example.com/static/js/user-profile.js",
    "https://example.com/blog/database-design-overview",
    "https://example.com/images/backup-logo.png",
    "https://example.com/api/v1/users",
])
def test_ordinary_and_substring_urls_are_not_falsely_flagged(url):
    finding = analyze_sensitive_url(url)
    assert finding is None, f"Unexpected sensitive flag on {url}: {finding}"
    ok, _ = looks_sensitive(url)
    assert ok is False


def test_genuine_database_backup_scores_strongly():
    finding = analyze_sensitive_url(
        "https://example.com/backup/database_backup.sql",
        sources=["wayback_cdx"],
        http_status=200,
    )
    assert finding is not None
    assert finding.category == "backups_and_database"
    assert finding.confidence in ("medium", "high")
    assert finding.score >= 70
    assert "ext:.sql" in finding.matched_indicators
    assert "segment:backup" in finding.matched_indicators
    assert finding.sources == ["wayback_cdx"]
    assert finding.http_status == 200


def test_administrative_login_is_contextual_not_vulnerability():
    finding = analyze_sensitive_url("https://example.com/admin/login")
    assert finding is not None
    assert finding.category in ("administrative_interfaces", "authentication_and_account")
    assert finding.confidence in ("low", "medium", "informational")
    assert "manual review" in finding.note.lower()


@pytest.mark.parametrize("url,expected_cat", [
    ("https://example.com/.env", "configuration_and_environment"),
    ("https://example.com/.env.production", "configuration_and_environment"),
    ("https://example.com/.git/config", "configuration_and_environment"),
    ("https://example.com/wp-config.php.bak", "configuration_and_environment"),
    ("https://example.com/deploy/kubeconfig", "cloud_and_infrastructure"),
    ("https://example.com/export?file=users.sql&download=1", "backups_and_database"),
])
def test_high_signal_configs_and_query_params(url, expected_cat):
    finding = analyze_sensitive_url(url)
    assert finding is not None
    assert finding.category == expected_cat
    assert finding.score >= 45
