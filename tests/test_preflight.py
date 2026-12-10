"""Tests for API credential preflight validation and secret masking."""

from __future__ import annotations

from endpointgalaxy.preflight import print_preflight_summary, run_preflight


def test_preflight_status_classifications_and_secret_masking(capsys):
    keys = {
        "shodan": "SHODAN_REAL_KEY_ABCDEF1234",
        "virustotal": "VT_BAD_KEY_999999999",
        "securitytrails": "ST_TIMEOUT_KEY_1111111",
        "urlscan": "US_RATELIMIT_KEY_222222",
        "binaryedge": "BE_QUOTA_KEY_333333333",
        "fullhunt": "short",  # invalid format
        "chaos": "CHAOS_PLAUSIBLE_KEY_4444",
        "censys_id": "CENSYS_ID_ONLY_55555",
        "censys_secret": "",  # missing pair -> Invalid
    }

    def fake_probe(method, url, **kw):
        if "shodan.io" in url:
            return 200, '{"query_credits": 100}', ""
        if "virustotal.com" in url:
            return 401, '{"error": "Wrong API key"}', ""
        if "securitytrails.com" in url:
            return None, "", "request timed out"
        if "urlscan.io" in url:
            return 429, "Too many requests", ""
        if "binaryedge.io" in url:
            return 402, "Credit quota exceeded", ""
        return 200, "{}", ""

    results, effective = run_preflight(keys, probe_fn=fake_probe)
    by_name = {r.key_name: r for r in results}

    assert by_name["shodan"].status == "Valid"
    assert by_name["virustotal"].status == "Authentication rejected"
    assert by_name["securitytrails"].status == "Provider unavailable"
    assert by_name["urlscan"].status == "Rate limited"
    assert by_name["binaryedge"].status == "Quota exceeded"
    assert by_name["fullhunt"].status == "Invalid"
    assert by_name["chaos"].status == "Unable to verify"
    assert by_name["censys"].status == "Invalid"
    assert by_name["otx"].status == "Missing"

    # Invalid/rejected/quota integrations disabled cleanly without disabling valid ones
    assert effective["shodan"] == "SHODAN_REAL_KEY_ABCDEF1234"
    assert effective["virustotal"] == ""
    assert effective["binaryedge"] == ""
    assert effective["fullhunt"] == ""
    assert effective["censys_id"] == ""
    assert effective["securitytrails"] == "ST_TIMEOUT_KEY_1111111"  # temporary outage != invalid

    # Printed report must NEVER expose full secret keys
    print_preflight_summary(results)
    out = capsys.readouterr().out
    for raw_secret in keys.values():
        if raw_secret and len(raw_secret) >= 8:
            assert raw_secret not in out
