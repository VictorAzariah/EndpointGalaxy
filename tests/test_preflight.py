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


def test_preflight_censys_v3_pat_with_and_without_org_id(capsys):
    fake_pat = "censys_" + "FakePatTokenValue1234567890"
    fake_org = "11111111-2222-3333-4444-555555555555"
    seen = []

    def fake_probe(method, url, headers=None, **kw):
        seen.append((method, url, dict(headers or {})))
        return 200, '{"balance": 100}', ""

    # 1. PAT with Org ID hits /organizations/{org_id}/credits with Bearer + X-Organization-ID
    res_org, eff_org = run_preflight({"censys_token": fake_pat, "censys_org_id": fake_org}, probe_fn=fake_probe)
    by_name = {r.key_name: r for r in res_org}
    assert by_name["censys"].status == "Valid"
    assert eff_org["censys_token"] == fake_pat
    assert f"/v3/accounts/organizations/{fake_org}/credits" in seen[0][1]
    assert seen[0][2]["Authorization"] == f"Bearer {fake_pat}"
    assert seen[0][2]["X-Organization-ID"] == fake_org

    # 2. PAT without Org ID hits /users/credits (free tier)
    seen.clear()
    res_free, eff_free = run_preflight({"censys_token": fake_pat}, probe_fn=fake_probe)
    assert {r.key_name: r for r in res_free}["censys"].status == "Valid"
    assert eff_free["censys_token"] == fake_pat
    assert seen[0][1].endswith("/v3/accounts/users/credits")

    # 3. Rejected PAT disables censys_token without leaking secret
    res_bad, eff_bad = run_preflight(
        {"censys_token": fake_pat},
        probe_fn=lambda *a, **kw: (401, '{"error": "unauthorized"}', ""),
    )
    assert {r.key_name: r for r in res_bad}["censys"].status == "Authentication rejected"
    assert eff_bad["censys_token"] == ""
    print_preflight_summary(res_bad)
    assert fake_pat not in capsys.readouterr().out


def test_preflight_zoomeye_v2_endpoint_and_error_code():
    seen = []

    def fake_ok(method, url, headers=None, **kw):
        seen.append((method, url, dict(headers or {})))
        return 200, '{"code": 60000, "message": "success"}', ""

    res_ok, eff_ok = run_preflight({"zoomeye": "ZOOM_KEY_VALID_12345"}, probe_fn=fake_ok)
    assert {r.key_name: r for r in res_ok}["zoomeye"].status == "Valid"
    assert eff_ok["zoomeye"] == "ZOOM_KEY_VALID_12345"
    assert seen[0][0] == "POST"
    assert seen[0][1] == "https://api.zoomeye.ai/v2/userinfo"
    assert seen[0][2]["API-KEY"] == "ZOOM_KEY_VALID_12345"

    res_bad, eff_bad = run_preflight(
        {"zoomeye": "ZOOM_KEY_BAD_123456"},
        probe_fn=lambda *a, **kw: (200, '{"code": 40001, "message": "invalid key"}', ""),
    )
    assert {r.key_name: r for r in res_bad}["zoomeye"].status == "Authentication rejected"
    assert eff_bad["zoomeye"] == ""
