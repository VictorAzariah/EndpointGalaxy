"""Non-destructive subdomain takeover detection with confidence scoring."""

from __future__ import annotations

import concurrent.futures
import re
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .dns_engine import MultiResolver
from .models import DnsStatus, DomainRecord, TakeoverFinding
from .utils import COLORS, DiagnosticLogger


@dataclass(frozen=True)
class ProviderSignature:
    provider: str
    cname_patterns: Tuple[str, ...]
    body_patterns: Tuple[str, ...]
    expected_statuses: Tuple[int, ...] = (404, 410)
    unique_without_cname: bool = True
    remediation: str = "Remove the dangling CNAME record or claim/recreate the target resource."


PROVIDER_SIGNATURES: Tuple[ProviderSignature, ...] = (
    ProviderSignature(
        provider="GitHub Pages",
        cname_patterns=(r"\.github\.io$", r"\.github\.com$"),
        body_patterns=("There isn't a GitHub Pages site here.", "For root URLs (like http://example.com/) you must provide an index.html file"),
    ),
    ProviderSignature(
        provider="AWS S3",
        cname_patterns=(r"\.s3[.\-a-z0-9]*\.amazonaws\.com$", r"\.s3-website[.\-a-z0-9]*\.amazonaws\.com$"),
        body_patterns=("The specified bucket does not exist", "NoSuchBucket"),
        expected_statuses=(404,),
    ),
    ProviderSignature(
        provider="Heroku",
        cname_patterns=(r"\.herokuapp\.com$", r"\.herokudns\.com$", r"\.herokussl\.com$"),
        body_patterns=("No such app", "There is no app configured at that hostname"),
        expected_statuses=(404, 410),
    ),
    ProviderSignature(
        provider="Microsoft Azure",
        cname_patterns=(
            r"\.azurewebsites\.net$",
            r"\.cloudapp\.net$",
            r"\.cloudapp\.azure\.com$",
            r"\.trafficmanager\.net$",
            r"\.blob\.core\.windows\.net$",
            r"\.azureedge\.net$",
        ),
        body_patterns=("404 Web Site not found", "The specified container does not exist"),
        expected_statuses=(404,),
    ),
    ProviderSignature(
        provider="Fastly",
        cname_patterns=(r"\.fastly\.net$", r"\.fastlylb\.net$"),
        body_patterns=("Fastly error: unknown domain",),
        expected_statuses=(404, 500),
    ),
    ProviderSignature(
        provider="Shopify",
        cname_patterns=(r"\.myshopify\.com$",),
        body_patterns=("Sorry, this shop is currently unavailable.", "Only one step left! To finish setting up your new web address"),
        expected_statuses=(404,),
    ),
    ProviderSignature(
        provider="Tumblr",
        cname_patterns=(r"domains\.tumblr\.com$",),
        body_patterns=("Whatever you were looking for doesn't currently exist at this address.",),
    ),
    ProviderSignature(
        provider="Pantheon",
        cname_patterns=(r"\.pantheonsite\.io$", r"\.gotpantheon\.com$"),
        body_patterns=("404 error unknown site!", "The gods are wise, but do not know of the site which you seek."),
    ),
    ProviderSignature(
        provider="Zendesk",
        cname_patterns=(r"\.zendesk\.com$",),
        body_patterns=("Help Center Closed", "this help center no longer exists"),
    ),
    ProviderSignature(
        provider="Surge.sh",
        cname_patterns=(r"\.surge\.sh$",),
        body_patterns=("project not found",),
        unique_without_cname=False,
    ),
    ProviderSignature(
        provider="ReadTheDocs",
        cname_patterns=(r"\.readthedocs\.io$", r"\.readthedocs\.org$"),
        body_patterns=("unknown to Read the Docs",),
    ),
    ProviderSignature(
        provider="Bitbucket",
        cname_patterns=(r"\.bitbucket\.io$",),
        body_patterns=("Repository not found",),
        unique_without_cname=False,
    ),
    ProviderSignature(
        provider="Ghost",
        cname_patterns=(r"\.ghost\.io$",),
        body_patterns=("The thing you were looking for is no longer here",),
        unique_without_cname=False,
    ),
    ProviderSignature(
        provider="Netlify",
        cname_patterns=(r"\.netlify\.app$", r"\.netlify\.com$"),
        body_patterns=("Not Found - Request ID:",),
    ),
    ProviderSignature(
        provider="Vercel",
        cname_patterns=(r"\.vercel\.app$", r"^cname\.vercel-dns\.com$"),
        body_patterns=("The deployment could not be found on Vercel.", "DEPLOYMENT_NOT_FOUND"),
    ),
    ProviderSignature(
        provider="Webflow",
        cname_patterns=(r"proxy\.webflow\.com$", r"proxy-ssl\.webflow\.com$"),
        body_patterns=("The page you are looking for doesn't exist or has been moved",),
        unique_without_cname=False,
    ),
    ProviderSignature(
        provider="Fly.io",
        cname_patterns=(r"\.fly\.dev$",),
        body_patterns=("Could not find app",),
        unique_without_cname=False,
    ),
    ProviderSignature(
        provider="DigitalOcean Spaces",
        cname_patterns=(r"\.digitaloceanspaces\.com$",),
        body_patterns=("NoSuchBucket", "The specified bucket does not exist"),
    ),
    ProviderSignature(
        provider="Unbounce",
        cname_patterns=(r"\.unbouncepages\.com$",),
        body_patterns=("The requested URL / was not found on this server",),
        unique_without_cname=False,
    ),
    ProviderSignature(
        provider="HelpJuice / HelpScout / Freshdesk",
        cname_patterns=(r"\.helpjuice\.com$", r"\.helpscoutdocs\.com$", r"\.freshdesk\.com$"),
        body_patterns=("We could not find what you're looking for.", "No settings were found for this company", "There is no helpdesk here!"),
        unique_without_cname=False,
    ),
    ProviderSignature(
        provider="Statuspage / Pingdom / Cargo",
        cname_patterns=(r"\.statuspage\.io$", r"\.stats\.pingdom\.com$", r"\.cargocollective\.com$"),
        body_patterns=("Sorry, couldn't find the status page",),
        unique_without_cname=False,
    ),
)

_COMPILED_SIGNATURES = [
    (sig, [re.compile(pat, re.I) for pat in sig.cname_patterns])
    for sig in PROVIDER_SIGNATURES
]


def _match_provider_by_cname(cnames: Sequence[str]) -> Tuple[str, Optional[ProviderSignature]]:
    for cname in cnames:
        c = cname.rstrip(".").lower()
        for sig, patterns in _COMPILED_SIGNATURES:
            if any(p.search(c) for p in patterns):
                return c, sig
    return (cnames[0].rstrip(".").lower() if cnames else ""), None


def _default_http_fetch(subdomain: str, timeout: float = 8.0) -> Tuple[Optional[int], str]:
    import httpx

    for scheme in ("https://", "http://"):
        try:
            with httpx.Client(verify=False, timeout=timeout, follow_redirects=True) as client:
                resp = client.get(f"{scheme}{subdomain}/")
                snippet = (resp.text or "")[:65536]
                return resp.status_code, snippet
        except Exception:
            continue
    return None, ""


def check_subdomain_takeover(
    record: DomainRecord,
    parent_domain: str,
    *,
    resolver: Optional[MultiResolver] = None,
    http_fetch_fn: Optional[Callable[[str, float], Tuple[Optional[int], str]]] = None,
    timeout: float = 8.0,
) -> Optional[TakeoverFinding]:
    """
    Perform non-destructive DNS + HTTP evidence correlation for subdomain takeover risk.
    Generic 404/403/NXDOMAIN responses without dangling CNAME or provider unclaimed indicators
    are NEVER reported as takeover vulnerabilities.
    """
    sub = record.domain.lower().rstrip(".")
    if not sub or sub == parent_domain.lower().rstrip("."):
        return None

    res_obj = resolver or MultiResolver(timeout=min(timeout, 4.0))
    cnames = [c.rstrip(".").lower() for c in (record.cname_targets or []) if c]
    a_ips = list(record.resolved_ips or [])
    dns_status = record.dns_status

    if not cnames and dns_status == DnsStatus.NOT_CHECKED:
        dns_res = res_obj.resolve(sub)
        dns_status = dns_res.status
        a_ips = list(dns_res.ips or dns_res.ipv6)
        cnames = list(dns_res.cnames)

    cname_target, provider_sig = _match_provider_by_cname(cnames)
    cname_dangling_nxdomain = False
    if cname_target:
        target_res = res_obj.resolve(cname_target)
        if target_res.status == DnsStatus.NXDOMAIN:
            cname_dangling_nxdomain = True

    # Only probe HTTP when we have a CNAME, or when host resolved and wasn't HTTP-checked yet
    http_status: Optional[int] = record.http_status
    http_body = ""
    should_fetch_http = bool(cname_target) or (dns_status == DnsStatus.RESOLVED and (http_status is None or http_status in (404, 410, 500)))
    if should_fetch_http and dns_status != DnsStatus.NXDOMAIN:
        fetch = http_fetch_fn or _default_http_fetch
        try:
            http_status, http_body = fetch(sub, timeout)
        except Exception:
            http_status, http_body = record.http_status, ""

    matched_body_marker = ""
    matched_body_provider: Optional[ProviderSignature] = None
    if http_body:
        low_body = http_body.lower()
        if provider_sig is not None:
            for marker in provider_sig.body_patterns:
                if marker.lower() in low_body:
                    matched_body_marker = marker
                    matched_body_provider = provider_sig
                    break
        else:
            for sig, _ in _COMPILED_SIGNATURES:
                if not sig.unique_without_cname:
                    continue
                for marker in sig.body_patterns:
                    if marker.lower() in low_body:
                        matched_body_marker = marker
                        matched_body_provider = sig
                        break
                if matched_body_provider:
                    break

    dns_snapshot = {
        "status": dns_status,
        "ips": a_ips,
        "cnames": cnames,
        "cname_target_nxdomain": cname_dangling_nxdomain,
    }

    # Strict false-positive suppression & confidence classification
    # 1. Recognized provider CNAME + provider unclaimed body fingerprint -> HIGH
    if provider_sig and matched_body_marker:
        return TakeoverFinding(
            subdomain=sub,
            parent_domain=parent_domain,
            dns_records=dns_snapshot,
            cname_target=cname_target,
            provider=provider_sig.provider,
            http_status=http_status,
            http_evidence=f"Matched provider unclaimed indicator: '{matched_body_marker}'",
            detection_source="dns_cname+http_fingerprint",
            confidence="high",
            reason=f"CNAME points to {provider_sig.provider} ({cname_target}) and HTTP response matches unclaimed-resource signature.",
            remediation=provider_sig.remediation,
        )

    # 2. Recognized provider CNAME whose target resolves to NXDOMAIN -> MEDIUM
    if provider_sig and cname_dangling_nxdomain:
        return TakeoverFinding(
            subdomain=sub,
            parent_domain=parent_domain,
            dns_records=dns_snapshot,
            cname_target=cname_target,
            provider=provider_sig.provider,
            http_status=http_status,
            http_evidence="CNAME target returned NXDOMAIN",
            detection_source="dns_cname_nxdomain",
            confidence="medium",
            reason=f"Dangling CNAME points to {provider_sig.provider} target ({cname_target}) which currently returns NXDOMAIN.",
            remediation=provider_sig.remediation,
        )

    # 3. Unrecognized CNAME whose target returns NXDOMAIN -> LOW
    if cname_target and not provider_sig and cname_dangling_nxdomain:
        return TakeoverFinding(
            subdomain=sub,
            parent_domain=parent_domain,
            dns_records=dns_snapshot,
            cname_target=cname_target,
            provider="Unidentified External Target",
            http_status=http_status,
            http_evidence="CNAME target returned NXDOMAIN",
            detection_source="dns_cname_nxdomain",
            confidence="low",
            reason=f"Subdomain has CNAME to '{cname_target}' which resolves to NXDOMAIN (stale DNS alias).",
            remediation="Verify whether the external domain is still owned or remove the stale CNAME record.",
        )

    # 4. Specific provider unclaimed HTTP fingerprint without CNAME (e.g., A record alias) -> LOW
    if matched_body_provider and matched_body_marker and not provider_sig:
        return TakeoverFinding(
            subdomain=sub,
            parent_domain=parent_domain,
            dns_records=dns_snapshot,
            cname_target=cname_target,
            provider=matched_body_provider.provider,
            http_status=http_status,
            http_evidence=f"Matched provider unclaimed indicator without CNAME: '{matched_body_marker}'",
            detection_source="http_fingerprint",
            confidence="low",
            reason=f"HTTP body contains {matched_body_provider.provider} unclaimed-resource message without a matching CNAME; verify DNS A/ALIAS ownership.",
            remediation=matched_body_provider.remediation,
        )

    # 5. Recognized provider CNAME returning 404/410 with NO confirmed unclaimed body -> POTENTIAL
    if provider_sig and http_status in provider_sig.expected_statuses:
        return TakeoverFinding(
            subdomain=sub,
            parent_domain=parent_domain,
            dns_records=dns_snapshot,
            cname_target=cname_target,
            provider=provider_sig.provider,
            http_status=http_status,
            http_evidence=f"HTTP {http_status} on recognized provider CNAME without confirmed unclaimed body",
            detection_source="dns_cname+http_status",
            confidence="potential",
            reason=f"CNAME points to {provider_sig.provider} ({cname_target}) and returned HTTP {http_status}; requires manual verification (404 alone is not proof).",
            remediation=provider_sig.remediation,
        )

    # Generic 404, 403, NXDOMAIN, or error pages without dangling CNAME or unclaimed fingerprint -> NOT flagged
    return None


def scan_takeover_candidates(
    records: Sequence[DomainRecord],
    parent_domain: str,
    *,
    resolver: Optional[MultiResolver] = None,
    http_fetch_fn: Optional[Callable[[str, float], Tuple[Optional[int], str]]] = None,
    max_workers: int = 10,
    timeout: float = 8.0,
    logger: Optional[DiagnosticLogger] = None,
) -> List[TakeoverFinding]:
    """Run non-destructive takeover checks concurrently across eligible in-scope subdomains."""
    candidates = [
        r for r in records
        if r.domain != parent_domain and (r.cname_targets or r.dns_status == DnsStatus.RESOLVED)
    ]
    if not candidates:
        return []

    findings: List[TakeoverFinding] = []
    workers = min(max_workers, max(1, len(candidates)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [
            pool.submit(
                check_subdomain_takeover,
                rec,
                parent_domain,
                resolver=resolver,
                http_fetch_fn=http_fetch_fn,
                timeout=timeout,
            )
            for rec in candidates
        ]
        for fut in concurrent.futures.as_completed(futs):
            try:
                res = fut.result()
                if res is not None:
                    findings.append(res)
            except Exception as exc:
                if logger:
                    logger.debug(f"[takeover] check error: {exc}")

    rank = {"manually_verified": 0, "high": 1, "medium": 2, "low": 3, "potential": 4}
    findings.sort(key=lambda f: (rank.get(f.confidence, 9), f.subdomain))
    if findings:
        print(COLORS.Fore.YELLOW + f"    [Takeover] {len(findings)} potential takeover indicator(s) identified")
    return findings
