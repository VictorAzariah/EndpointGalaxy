"""Tests for multi-stage domain syntax validation, IDNA, normalization, and scope."""

from __future__ import annotations

import pytest

from endpointgalaxy.validation import (
    classify_scope,
    extract_candidate_from_text_token,
    extract_host,
    extract_target_domain,
    is_in_scope,
    is_ip_address,
    is_valid_hostname,
    looks_like_filename_noise,
    normalize_subdomain_set,
    normalize_url,
    validate_and_normalize_domain,
)
from endpointgalaxy.models import ScopeType


@pytest.mark.parametrize("valid", [
    "example.com",
    "sub.example.com",
    "a.b.c.example.co.uk",
    "API.Example.COM",
    "api.example.com.",
    "123.example.com",
    "v1-beta.example.io",
    "münchen.de",
    "Bücher.example.com.",
    "xn--mnchen-3ya.de",
])
def test_valid_domains_accepted_and_normalized(valid):
    res = validate_and_normalize_domain(valid)
    assert res.is_valid, f"Expected valid for {valid!r}, got reason={res.reason}"
    assert res.normalized == res.normalized.lower()
    assert not res.normalized.endswith(".")


@pytest.mark.parametrize("invalid,expected_reason", [
    ("", "empty"),
    ("   ", "empty"),
    ("https://example.com", "url_not_domain"),
    ("http://sub.example.com/login?x=1", "url_not_domain"),
    ("sub.example.com/admin", "contains_url_path_or_query"),
    ("sub.example.com?foo=bar", "contains_url_path_or_query"),
    ("sub.example.com#frag", "contains_url_path_or_query"),
    ("sub.example.com:8080", "contains_port_or_colon"),
    ("admin@example.com", "contains_userinfo_or_email"),
    ("192.168.1.1", "ip_address"),
    ("2001:db8::1", "contains_port_or_colon"),
    ("0x7f.0.0.1", "ip_address"),
    ("not a domain", "forbidden_character"),
    ("localhost", "missing_tld"),
    ("com", "missing_tld"),
    ("co.uk", "bare_public_suffix"),
    (".example.com", "empty_label"),
    ("a..example.com", "empty_label"),
    ("example.com..", "double_trailing_dot"),
    ("-bad.example.com", "invalid_label_chars"),
    ("bad-.example.com", "invalid_label_chars"),
    ("bad_host.example.com", "invalid_label_chars"),
    ("*.example.com", "malformed_wildcard"),
    ("*.*.example.com", "malformed_wildcard"),
    ("foo.*.example.com", "malformed_wildcard"),
    ("*api.example.com", "malformed_wildcard"),
    ("a" * 64 + ".example.com", "invalid_label_length"),
    (".".join(["a" * 50] * 5) + ".com", "domain_too_long"),
    ("123.456", "ip_address"),
    ("not-a-real-tld.zzzzzz99", "invalid_tld_format"),
])
def test_invalid_domains_rejected(invalid, expected_reason):
    res = validate_and_normalize_domain(invalid)
    assert not res.is_valid, f"Expected rejection for {invalid!r}, normalized={res.normalized}"
    assert res.reason == expected_reason


def test_wildcard_prefix_stripping_only_when_explicitly_enabled():
    strict = validate_and_normalize_domain("*.api.example.com", allow_leading_wildcard_strip=False)
    assert not strict.is_valid

    ct = validate_and_normalize_domain("*.api.example.com", allow_leading_wildcard_strip=True)
    assert ct.is_valid
    assert ct.normalized == "api.example.com"
    assert ct.had_wildcard_prefix is True

    # Malformed wildcards still rejected even with allow_leading_wildcard_strip=True
    for bad_wc in ("*.*.example.com", "foo.*.example.com", "*.com", "*api.example.com"):
        res = validate_and_normalize_domain(bad_wc, allow_leading_wildcard_strip=True)
        assert not res.is_valid


def test_idna_invalid_punycode_rejected():
    res = validate_and_normalize_domain("xn--invalid-punycode-99999999999.com")
    assert not res.is_valid
    assert "idna_error" in res.reason


def test_normalize_subdomain_set_deduplicates_and_enforces_scope():
    raw = {
        "API.Example.COM",
        "api.example.com.",
        "www.example.com",
        "https://evil.example.com/path",
        "notexample.com",
        "example.com.evil.org",
        "192.168.1.1",
        "münchen.example.com",
    }
    out = normalize_subdomain_set(raw, "example.com")
    assert out == {
        "example.com",
        "api.example.com",
        "www.example.com",
        "xn--mnchen-3ya.example.com",
    }


def test_scope_boundary_prevents_substring_bypass():
    assert is_in_scope("example.com", "example.com")
    assert is_in_scope("api.example.com.", "EXAMPLE.COM")
    assert not is_in_scope("notexample.com", "example.com")
    assert not is_in_scope("example.com.attacker.net", "example.com")
    assert classify_scope("acme.net", "acme.com", from_company_source=True) == ScopeType.COMPANY_ASSET
    assert classify_scope("evil.net", "acme.com", from_company_source=False) == ScopeType.OUT_OF_SCOPE


def test_extract_host_and_url_normalization():
    assert extract_host("https://john.de:secret@sub.example.com:8443/api?x=1") == "sub.example.com"
    assert extract_host("http://API.EXAMPLE.COM:80/v1") == "api.example.com"
    assert normalize_url("https://Example.COM:443/api/users/") == "https://example.com/api/users"
    assert normalize_url("example.com:8080/admin") == "http://example.com:8080/admin"


def test_extract_target_domain():
    ok = extract_target_domain("https://Example.COM/")
    assert ok.is_valid and ok.normalized == "example.com"
    bad = extract_target_domain("https://example.com/admin")
    assert not bad.is_valid
    assert is_ip_address("127.0.0.1")
    assert is_ip_address("::1")
    assert is_valid_hostname("sub.example.com")
    assert looks_like_filename_noise("readme.md")
    assert not looks_like_filename_noise("portal.example.com")
    assert extract_candidate_from_text_token(" (api.example.com), ").normalized == "api.example.com"
