"""Non-destructive multi-method subdomain & domain takeover detection with confidence scoring."""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import socket
import ssl
import tempfile
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .dns_engine import MultiResolver
from .models import DnsStatus, DomainRecord, TakeoverFinding
from .utils import COLORS, DiagnosticLogger, SubprocessOutcome, find_executable, run_subprocess_detailed
from .validation import is_in_scope, is_ip_address, validate_and_normalize_domain

_SPF_INCLUDE_RE = re.compile(r"\b(?:include:|redirect=)([A-Za-z0-9._\-]+)", re.I)
_DNS_SERVICE_HOST_RE = re.compile(r"^(?:[A-Za-z0-9_](?:[A-Za-z0-9_\-]{0,61}[A-Za-z0-9_])?\.)+[A-Za-z]{2,63}$")
_CONF_RANK: Dict[str, int] = {"manually_verified": 0, "high": 1, "medium": 2, "low": 3, "potential": 4}
_MAX_UNRESOLVED_CNAME_PROBES = 200


@dataclass(frozen=True)
class ProviderSignature:
    provider: str
    cname_patterns: Tuple[str, ...]
    body_patterns: Tuple[str, ...]
    header_patterns: Tuple[Tuple[str, str], ...] = ()
    redirect_patterns: Tuple[str, ...] = ()
    tls_san_suffixes: Tuple[str, ...] = ()
    expected_statuses: Tuple[int, ...] = (404, 410)
    unique_without_cname: bool = True
    remediation: str = "Remove the dangling DNS record or reclaim/recreate the target resource."


@dataclass
class HttpProbeResult:
    status: Optional[int] = None
    body: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    location: str = ""
    tls_sans: List[str] = field(default_factory=list)
    tls_error: str = ""
    scheme_used: str = ""


PROVIDER_SIGNATURES: Tuple[ProviderSignature, ...] = (
    ProviderSignature(
        provider="GitHub Pages",
        cname_patterns=(r"\.github\.io$", r"\.github\.com$"),
        body_patterns=(
            "There isn't a GitHub Pages site here.",
            "For root URLs (like http://example.com/) you must provide an index.html file",
        ),
        tls_san_suffixes=(".github.io", ".github.com"),
    ),
    ProviderSignature(
        provider="GitLab Pages",
        cname_patterns=(r"\.gitlab\.io$",),
        body_patterns=("The page you're looking for could not be found.", "404: Page not found"),
        expected_statuses=(404, 401),
        unique_without_cname=False,
        tls_san_suffixes=(".gitlab.io",),
    ),
    ProviderSignature(
        provider="AWS S3",
        cname_patterns=(
            r"\.s3[.\-a-z0-9]*\.amazonaws\.com$",
            r"\.s3-website[.\-a-z0-9]*\.amazonaws\.com$",
            r"\.s3-accelerate[.\-a-z0-9]*\.amazonaws\.com$",
        ),
        body_patterns=("The specified bucket does not exist", "NoSuchBucket"),
        expected_statuses=(404,),
        tls_san_suffixes=(".amazonaws.com",),
    ),
    ProviderSignature(
        provider="AWS Elastic Beanstalk",
        cname_patterns=(r"\.elasticbeanstalk\.com$",),
        body_patterns=("404 Not Found", "Sorry, the page you are looking for is currently unavailable"),
        expected_statuses=(404, 502, 503),
        unique_without_cname=False,
        tls_san_suffixes=(".elasticbeanstalk.com",),
    ),
    ProviderSignature(
        provider="AWS CloudFront",
        cname_patterns=(r"\.cloudfront\.net$",),
        body_patterns=("Bad request", "The request could not be satisfied.", "ERROR: The request could not be satisfied"),
        expected_statuses=(403, 400, 404, 502),
        unique_without_cname=False,
        tls_san_suffixes=(".cloudfront.net",),
    ),
    ProviderSignature(
        provider="AWS Amplify",
        cname_patterns=(r"\.amplifyapp\.com$",),
        body_patterns=("The page you are looking for does not exist",),
        expected_statuses=(404,),
        unique_without_cname=False,
        tls_san_suffixes=(".amplifyapp.com",),
    ),
    ProviderSignature(
        provider="Heroku",
        cname_patterns=(r"\.herokuapp\.com$", r"\.herokudns\.com$", r"\.herokussl\.com$"),
        body_patterns=(
            "No such app",
            "There is no app configured at that hostname",
            "herokucdn.com/error-pages/no-such-app.html",
        ),
        expected_statuses=(404, 410),
        tls_san_suffixes=(".herokuapp.com", ".herokudns.com"),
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
            r"\.azurefd\.net$",
            r"\.azurestaticapps\.net$",
            r"\.azurecontainer\.io$",
        ),
        body_patterns=(
            "404 Web Site not found",
            "The specified container does not exist",
            "The specified blob does not exist",
            "Web App - Unavailable",
        ),
        expected_statuses=(404, 400),
        tls_san_suffixes=(".azurewebsites.net", ".azurefd.net", ".azurestaticapps.net"),
    ),
    ProviderSignature(
        provider="Google Cloud Storage",
        cname_patterns=(r"^c\.storage\.googleapis\.com$", r"\.storage\.googleapis\.com$"),
        body_patterns=("The specified bucket does not exist", "NoSuchBucket"),
        expected_statuses=(404,),
    ),
    ProviderSignature(
        provider="Google App Engine / Hosted",
        cname_patterns=(r"^ghs\.googlehosted\.com$", r"\.appspot\.com$"),
        body_patterns=("The requested URL was not found on this server", "404. That's an error."),
        expected_statuses=(404,),
        unique_without_cname=False,
    ),
    ProviderSignature(
        provider="Firebase Hosting",
        cname_patterns=(r"\.firebaseapp\.com$", r"\.web\.app$"),
        body_patterns=("Site Not Found", "Why am I seeing this?"),
        expected_statuses=(404,),
        unique_without_cname=False,
        tls_san_suffixes=(".firebaseapp.com", ".web.app"),
    ),
    ProviderSignature(
        provider="Cloudflare Pages",
        cname_patterns=(r"\.pages\.dev$",),
        body_patterns=("Nothing is here yet", "Deployment not found"),
        expected_statuses=(404, 522, 523),
        unique_without_cname=False,
        tls_san_suffixes=(".pages.dev",),
    ),
    ProviderSignature(
        provider="Cloudflare Workers",
        cname_patterns=(r"\.workers\.dev$",),
        body_patterns=("Error 1001", "DNS resolution error"),
        expected_statuses=(404, 522, 523, 530),
        unique_without_cname=False,
    ),
    ProviderSignature(
        provider="Fastly",
        cname_patterns=(r"\.fastly\.net$", r"\.fastlylb\.net$"),
        body_patterns=("Fastly error: unknown domain",),
        expected_statuses=(404, 500),
    ),
    ProviderSignature(
        provider="Shopify",
        cname_patterns=(r"\.myshopify\.com$", r"^shops\.myshopify\.com$"),
        body_patterns=(
            "Sorry, this shop is currently unavailable.",
            "Only one step left! To finish setting up your new web address",
        ),
        expected_statuses=(404,),
        tls_san_suffixes=(".myshopify.com",),
    ),
    ProviderSignature(
        provider="Tumblr",
        cname_patterns=(r"domains\.tumblr\.com$",),
        body_patterns=("Whatever you were looking for doesn't currently exist at this address.",),
    ),
    ProviderSignature(
        provider="Pantheon",
        cname_patterns=(r"\.pantheonsite\.io$", r"\.gotpantheon\.com$"),
        body_patterns=(
            "404 error unknown site!",
            "The gods are wise, but do not know of the site which you seek.",
        ),
    ),
    ProviderSignature(
        provider="Zendesk",
        cname_patterns=(r"\.zendesk\.com$",),
        body_patterns=("Help Center Closed", "this help center no longer exists"),
        redirect_patterns=("zendesk.com/hc/",),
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
        header_patterns=(("x-nf-request-id", ""),),
        tls_san_suffixes=(".netlify.app",),
    ),
    ProviderSignature(
        provider="Vercel",
        cname_patterns=(r"\.vercel\.app$", r"^cname\.vercel-dns\.com$", r"\.now\.sh$"),
        body_patterns=("The deployment could not be found on Vercel.", "DEPLOYMENT_NOT_FOUND"),
        header_patterns=(("x-vercel-error", "deployment_not_found"),),
        tls_san_suffixes=(".vercel.app",),
    ),
    ProviderSignature(
        provider="Render",
        cname_patterns=(r"\.onrender\.com$",),
        body_patterns=("Not Found", "Service Unavailable"),
        expected_statuses=(404, 503),
        unique_without_cname=False,
        tls_san_suffixes=(".onrender.com",),
    ),
    ProviderSignature(
        provider="Railway",
        cname_patterns=(r"\.up\.railway\.app$",),
        body_patterns=("Application not found", "404: This page could not be found"),
        expected_statuses=(404,),
        unique_without_cname=False,
        tls_san_suffixes=(".up.railway.app",),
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
        provider="DigitalOcean App Platform",
        cname_patterns=(r"\.ondigitalocean\.app$",),
        body_patterns=("The page you were looking for doesn't exist",),
        expected_statuses=(404,),
        unique_without_cname=False,
        tls_san_suffixes=(".ondigitalocean.app",),
    ),
    ProviderSignature(
        provider="HubSpot",
        cname_patterns=(r"\.hubspot\.net$", r"\.hs-sites\.com$", r"\.sites\.hubspot\.net$"),
        body_patterns=("Domain not found", "does not exist in our system"),
        redirect_patterns=("hubspot.com/hs-fs", "www.hubspot.com"),
    ),
    ProviderSignature(
        provider="Squarespace",
        cname_patterns=(r"ext-cust\.squarespace\.com$", r"ext-sq\.squarespace\.com$"),
        body_patterns=("No Such Account", "You're Almost There"),
        redirect_patterns=("error.squarespace.com",),
    ),
    ProviderSignature(
        provider="WordPress.com",
        cname_patterns=(r"\.wordpress\.com$",),
        body_patterns=("Do you want to register",),
        redirect_patterns=("wordpress.com/typo",),
    ),
    ProviderSignature(
        provider="Intercom",
        cname_patterns=(r"^custom\.intercom\.help$",),
        body_patterns=("Uh oh. That page doesn't exist.", "This page is reserved for artistic dogs"),
    ),
    ProviderSignature(
        provider="Campaign Monitor",
        cname_patterns=(r"\.createsend\.com$",),
        body_patterns=("Trying to access your account?",),
        unique_without_cname=False,
    ),
    ProviderSignature(
        provider="Tilda",
        cname_patterns=(r"\.tilda\.ws$",),
        body_patterns=("Please renew your subscription", "Domain has been assigned"),
        unique_without_cname=False,
    ),
    ProviderSignature(
        provider="Wix",
        cname_patterns=(r"\.wixdns\.net$", r"\.wixsite\.com$"),
        body_patterns=("Connect Your Domain", "Looks like this domain isn't connected to a website yet"),
    ),
    ProviderSignature(
        provider="Strikingly",
        cname_patterns=(r"\.strikinglydns\.com$",),
        body_patterns=("page not found", "But if you're looking to build your own website"),
        unique_without_cname=False,
    ),
    ProviderSignature(
        provider="Framer",
        cname_patterns=(r"sites\.framer\.app$",),
        body_patterns=("Site Not Found", "This site has not been published"),
        unique_without_cname=False,
    ),
    ProviderSignature(
        provider="Kinsta / WP Engine",
        cname_patterns=(r"\.kinsta\.cloud$", r"\.wpengine\.com$", r"\.wpenginepowered\.com$"),
        body_patterns=("No Site For Domain", "The site you were looking for couldn't be found"),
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
        body_patterns=(
            "We could not find what you're looking for.",
            "No settings were found for this company",
            "There is no helpdesk here!",
        ),
        unique_without_cname=False,
    ),
    ProviderSignature(
        provider="Statuspage / Pingdom / Cargo",
        cname_patterns=(r"\.statuspage\.io$", r"\.stats\.pingdom\.com$", r"\.cargocollective\.com$"),
        body_patterns=("Sorry, couldn't find the status page",),
        unique_without_cname=False,
    ),
    ProviderSignature(
        provider="Agile CRM / Aftership / UserVoice",
        cname_patterns=(r"\.agilecrm\.com$", r"\.aftership\.com$", r"\.uservoice\.com$"),
        body_patterns=(
            "Sorry, this page is no longer available.",
            "Oops. We could not find the page",
            "This UserVoice subdomain is currently available!",
        ),
        unique_without_cname=False,
    ),
    ProviderSignature(
        provider="Acquia / HatenaBlog / Airee",
        cname_patterns=(r"\.acquia-sites\.com$", r"\.hatenablog\.com$", r"\.airee\.ru$"),
        body_patterns=("If you are an Acquia Cloud customer", "404 Blog is not found", "Ошибка 402"),
        unique_without_cname=False,
    ),
)

_COMPILED_SIGNATURES = [
    (sig, [re.compile(pat, re.I) for pat in sig.cname_patterns])
    for sig in PROVIDER_SIGNATURES
]


def _match_provider_by_cname(cnames: Sequence[str]) -> Tuple[str, Optional[ProviderSignature]]:
    """Match ANY hop in a CNAME chain against provider signatures."""
    for cname in cnames:
        c = cname.rstrip(".").lower()
        for sig, patterns in _COMPILED_SIGNATURES:
            if any(p.search(c) for p in patterns):
                return c, sig
    return (cnames[-1].rstrip(".").lower() if cnames else ""), None


def _inspect_tls_sans(hostname: str, timeout: float = 4.0) -> Tuple[List[str], str]:
    """Read TLS certificate SAN/CN entries without verifying trust (non-destructive)."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((hostname, 443), timeout=min(timeout, 4.0)) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
                sans: List[str] = []
                if cert:
                    for kind, val in cert.get("subjectAltName") or ():
                        if kind.lower() == "dns" and val:
                            sans.append(str(val).lower())
                return sans, ""
    except Exception as exc:
        return [], str(exc)[:120]


def _default_http_probe(subdomain: str, timeout: float = 8.0) -> HttpProbeResult:
    """
    Dual-scheme HTTP/HTTPS probe capturing:
      - initial non-redirect status & Location header (for redirect takeover hints)
      - final status, response headers, and body snippet
      - HTTPS certificate SAN/CN (when TLS handshake completes)
    """
    import httpx

    best = HttpProbeResult()
    tls_sans, tls_err = _inspect_tls_sans(subdomain, timeout=min(timeout, 4.0))
    best.tls_sans = tls_sans
    best.tls_error = tls_err

    for scheme in ("https://", "http://"):
        url = f"{scheme}{subdomain}/"
        try:
            with httpx.Client(verify=False, timeout=timeout, follow_redirects=False) as client:
                r1 = client.get(url)
                headers_1 = {k.lower(): str(v) for k, v in r1.headers.items()}
                loc_1 = headers_1.get("location", "")
                status_final = r1.status_code
                body_final = (r1.text or "")[:65536]
                headers_final = headers_1

                # Follow redirect once to inspect landing page body/headers if no immediate answer
                if r1.status_code in (301, 302, 303, 307, 308) and loc_1:
                    try:
                        with httpx.Client(verify=False, timeout=timeout, follow_redirects=True) as fclient:
                            r2 = fclient.get(url)
                            status_final = r2.status_code
                            body_final = (r2.text or "")[:65536]
                            headers_final = {k.lower(): str(v) for k, v in r2.headers.items()}
                    except Exception:
                        pass

                cand = HttpProbeResult(
                    status=status_final,
                    body=body_final,
                    headers=headers_final,
                    location=loc_1,
                    tls_sans=tls_sans,
                    tls_error=tls_err,
                    scheme_used=scheme.rstrip(":/"),
                )
                # Prefer a probe that returned a 4xx/5xx error body or redirect clue
                if best.status is None or cand.status in (404, 410, 400, 500, 502, 503):
                    best = cand
                if cand.status in (404, 410) and cand.body:
                    break
        except Exception:
            continue
    return best


def _call_probe(
    subdomain: str,
    timeout: float,
    http_fetch_fn: Optional[Callable[[str, float], Tuple[Optional[int], str]]],
    http_probe_fn: Optional[Callable[[str, float], HttpProbeResult]],
) -> HttpProbeResult:
    if http_probe_fn is not None:
        return http_probe_fn(subdomain, timeout)
    if http_fetch_fn is not None:
        st, body = http_fetch_fn(subdomain, timeout)
        return HttpProbeResult(status=st, body=body or "")
    return _default_http_probe(subdomain, timeout)


def _match_http_evidence(
    probe: HttpProbeResult,
    provider_sig: Optional[ProviderSignature],
) -> Tuple[Optional[ProviderSignature], str, str]:
    """Return `(matched_provider, evidence_kind, evidence_detail)` from body/header/redirect/TLS."""
    low_body = (probe.body or "").lower()
    low_loc = (probe.location or "").lower()
    headers = {k.lower(): str(v).lower() for k, v in (probe.headers or {}).items()}
    low_sans = [s.lower() for s in (probe.tls_sans or ())]

    def _check_sig(sig: ProviderSignature, *, require_unique: bool) -> Tuple[str, str]:
        if require_unique and not sig.unique_without_cname:
            return "", ""
        for marker in sig.body_patterns:
            if marker.lower() in low_body:
                return "body", f"Matched provider unclaimed indicator: '{marker}'"
        for h_name, h_sub in sig.header_patterns:
            if h_name in headers and (not h_sub or h_sub in headers[h_name]):
                if not h_sub and not low_body and probe.status not in sig.expected_statuses:
                    continue
                if h_sub or probe.status in sig.expected_statuses:
                    return "header", f"Matched provider header '{h_name}: {headers[h_name][:60]}'"
        for r_pat in sig.redirect_patterns:
            if r_pat.lower() in low_loc:
                return "redirect", f"Redirect Location matched unclaimed pattern: '{r_pat}'"
        return "", ""

    if provider_sig is not None:
        kind, detail = _check_sig(provider_sig, require_unique=False)
        if kind:
            return provider_sig, kind, detail
        # TLS SAN suffix corroboration when CNAME matched provider
        if provider_sig.tls_san_suffixes and low_sans:
            for sfx in provider_sig.tls_san_suffixes:
                if any(san.endswith(sfx) for san in low_sans):
                    return provider_sig, "tls_san", f"TLS certificate SAN matches provider default ({sfx})"
        return None, "", ""

    for sig, _ in _COMPILED_SIGNATURES:
        kind, detail = _check_sig(sig, require_unique=True)
        if kind:
            return sig, kind, detail
    return None, "", ""


def _valid_hostnames_only(values: Iterable[str]) -> List[str]:
    out: List[str] = []
    seen: Set[str] = set()
    for raw in values or ():
        s = str(raw or "").strip().lower().rstrip(".")
        if not s or "%" in s or is_ip_address(s):
            continue
        vo = validate_and_normalize_domain(s)
        if vo.is_valid and vo.normalized not in seen:
            seen.add(vo.normalized)
            out.append(vo.normalized)
    return out


def _valid_dns_service_targets(values: Iterable[str]) -> List[str]:
    """Allow RFC 2181 underscore DNS labels (e.g. `_spf.vendor.net`) for SPF/TXT checks."""
    out: List[str] = []
    seen: Set[str] = set()
    for raw in values or ():
        s = str(raw or "").strip().lower().rstrip(".")
        if not s or "%" in s or is_ip_address(s) or len(s) > 253:
            continue
        if _DNS_SERVICE_HOST_RE.match(s) and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def check_dangling_ns_delegation(
    hostname: str,
    parent_domain: str,
    resolver: MultiResolver,
    *,
    ignore_ns: Optional[Set[str]] = None,
) -> Optional[TakeoverFinding]:
    """Detect delegated NS records returning NXDOMAIN or complete lame delegation."""
    st_ns, vals_ns = resolver.query_records(hostname, "NS")
    if st_ns != DnsStatus.RESOLVED or not vals_ns:
        return None
    ns_hosts = _valid_hostnames_only(vals_ns)
    if not ns_hosts:
        return None
    if ignore_ns and set(ns_hosts) == ignore_ns and hostname != parent_domain:
        return None

    dangling: List[str] = []
    errored: List[str] = []
    for ns in ns_hosts[:8]:
        r = resolver.resolve(ns)
        if r.status == DnsStatus.NXDOMAIN:
            dangling.append(ns)
        elif r.status == DnsStatus.DNS_ERROR:
            errored.append(ns)

    if dangling:
        return TakeoverFinding(
            subdomain=hostname,
            parent_domain=parent_domain,
            dns_records={"ns_records": ns_hosts, "dangling_ns": dangling},
            cname_target=dangling[0],
            provider="DNS Delegation (NS)",
            http_status=None,
            http_evidence=f"Delegated NS returned NXDOMAIN: {', '.join(dangling)}",
            detection_source="dns_ns_delegation",
            confidence="high",
            reason=f"Zone delegation on {hostname} points to unresolvable NS ({', '.join(dangling)}) — potential NS/subzone takeover risk.",
            remediation="Update or remove dangling NS delegation records and verify ownership of the delegated NS domain.",
        )
    if len(errored) == len(ns_hosts[:8]) and len(ns_hosts) > 0:
        return TakeoverFinding(
            subdomain=hostname,
            parent_domain=parent_domain,
            dns_records={"ns_records": ns_hosts, "error_ns": errored},
            cname_target=errored[0],
            provider="DNS Delegation (NS)",
            http_status=None,
            http_evidence=f"All delegated NS failed to resolve: {', '.join(errored)}",
            detection_source="dns_ns_lame_delegation",
            confidence="low",
            reason=f"All delegated NS servers for {hostname} failed resolution (possible lame delegation).",
            remediation="Verify delegated nameserver health and remove stale zone delegations.",
        )
    return None


def check_dangling_mx_and_spf(
    hostname: str,
    parent_domain: str,
    resolver: MultiResolver,
) -> List[TakeoverFinding]:
    """Detect MX exchanges and SPF include:/redirect= targets returning NXDOMAIN."""
    findings: List[TakeoverFinding] = []

    # MX records
    st_mx, vals_mx = resolver.query_records(hostname, "MX")
    if st_mx == DnsStatus.RESOLVED and vals_mx:
        exchanges: List[str] = []
        for raw in vals_mx:
            parts = str(raw or "").strip().split()
            ex = parts[-1] if parts else ""
            if ex == ".":
                continue
            exchanges.append(ex)
        for ex_host in _valid_hostnames_only(exchanges)[:10]:
            r = resolver.resolve(ex_host)
            if r.status == DnsStatus.NXDOMAIN:
                findings.append(TakeoverFinding(
                    subdomain=hostname,
                    parent_domain=parent_domain,
                    dns_records={"mx_target": ex_host, "status": "NXDOMAIN"},
                    cname_target=ex_host,
                    provider="Mail Exchange (MX)",
                    http_status=None,
                    http_evidence=f"MX exchange returned NXDOMAIN: {ex_host}",
                    detection_source="dns_mx_nxdomain",
                    confidence="high",
                    reason=f"MX record on {hostname} points to '{ex_host}' which returns NXDOMAIN (abandoned mail domain / hijack risk).",
                    remediation="Remove obsolete MX records or reclaim ownership of the mail-exchange domain.",
                ))

    # SPF TXT include: / redirect=
    st_txt, vals_txt = resolver.query_records(hostname, "TXT")
    if st_txt == DnsStatus.RESOLVED and vals_txt:
        spf_targets: List[str] = []
        for raw in vals_txt:
            txt_clean = str(raw or "").strip().strip('"')
            if "v=spf1" not in txt_clean.lower():
                continue
            for m in _SPF_INCLUDE_RE.finditer(txt_clean):
                spf_targets.append(m.group(1))
        for spf_dom in _valid_dns_service_targets(spf_targets)[:12]:
            # Check TXT/A (some SPF-only hosts have TXT but no A; NXDOMAIN only if truly missing)
            r = resolver.resolve(spf_dom)
            if r.status == DnsStatus.NXDOMAIN:
                findings.append(TakeoverFinding(
                    subdomain=hostname,
                    parent_domain=parent_domain,
                    dns_records={"spf_target": spf_dom, "status": "NXDOMAIN"},
                    cname_target=spf_dom,
                    provider="SPF Record (TXT)",
                    http_status=None,
                    http_evidence=f"SPF include/redirect target returned NXDOMAIN: {spf_dom}",
                    detection_source="dns_spf_nxdomain",
                    confidence="medium",
                    reason=f"SPF record on {hostname} delegates mail authorization to '{spf_dom}' which returns NXDOMAIN.",
                    remediation="Remove the stale include:/redirect= mechanism from your SPF TXT record.",
                ))

    return findings


def check_subdomain_takeover(
    record: DomainRecord,
    parent_domain: str,
    *,
    resolver: Optional[MultiResolver] = None,
    http_fetch_fn: Optional[Callable[[str, float], Tuple[Optional[int], str]]] = None,
    http_probe_fn: Optional[Callable[[str, float], HttpProbeResult]] = None,
    parent_ns_set: Optional[Set[str]] = None,
    timeout: float = 8.0,
) -> Optional[TakeoverFinding]:
    """
    Perform non-destructive multi-method takeover detection:
      1. Full multi-hop CNAME chain resolution (even when A returns NXDOMAIN/NO_DATA)
      2. 40+ cloud/SaaS provider fingerprints (HTTP body, headers, redirect Location, TLS SAN)
      3. Delegated subzone NS lame/NXDOMAIN checks
    Generic 404/403/NXDOMAIN responses without dangling CNAME, dangling NS, or provider
    unclaimed indicators are NEVER reported as takeover vulnerabilities.
    """
    sub = record.domain.lower().rstrip(".")
    p_dom = parent_domain.lower().rstrip(".")
    if not sub or sub == p_dom:
        return None

    res_obj = resolver or MultiResolver(timeout=min(timeout, 4.0))
    cnames = _valid_hostnames_only(record.cname_targets or [])
    a_ips = list(record.resolved_ips or [])
    dns_status = record.dns_status

    # Always trace multi-hop CNAME chain when none recorded yet OR to extend single-hop chains
    # (critical when A returned NXDOMAIN because of a dangling CNAME!).
    cname_terminal_status = ""
    if not cnames:
        chain, term_st = res_obj.resolve_cname_chain(sub, max_hops=8)
        if chain:
            cnames = chain
            cname_terminal_status = term_st
    elif len(cnames) >= 1:
        tail_chain, term_st = res_obj.resolve_cname_chain(cnames[-1], max_hops=6)
        for hop in tail_chain:
            if hop not in cnames:
                cnames.append(hop)
        cname_terminal_status = term_st

    if not a_ips and dns_status == DnsStatus.NOT_CHECKED:
        dns_res = res_obj.resolve(sub)
        dns_status = dns_res.status
        a_ips = list(dns_res.ips or dns_res.ipv6)
        if not cnames and dns_res.cnames:
            cnames = _valid_hostnames_only(dns_res.cnames)

    cname_target, provider_sig = _match_provider_by_cname(cnames)
    cname_dangling_nxdomain = False
    if cname_target:
        if cname_terminal_status == DnsStatus.NXDOMAIN:
            cname_dangling_nxdomain = True
        else:
            target_res = res_obj.resolve(cname_target)
            if target_res.status == DnsStatus.NXDOMAIN:
                cname_dangling_nxdomain = True

    # Probe HTTP whenever we have a CNAME chain or a resolved host without a known clean body
    http_status: Optional[int] = record.http_status
    probe = HttpProbeResult(status=http_status)
    should_fetch_http = bool(cname_target) or (
        dns_status == DnsStatus.RESOLVED
        and (http_status is None or http_status in (301, 302, 307, 308, 400, 404, 410, 500, 502, 503))
    )
    if should_fetch_http and dns_status != DnsStatus.NXDOMAIN:
        try:
            probe = _call_probe(sub, timeout, http_fetch_fn, http_probe_fn)
            http_status = probe.status
        except Exception:
            probe = HttpProbeResult(status=record.http_status)

    matched_prov, ev_kind, ev_detail = _match_http_evidence(probe, provider_sig)

    dns_snapshot = {
        "status": dns_status,
        "ips": a_ips,
        "cnames": cnames,
        "cname_chain": cnames,
        "cname_target_nxdomain": cname_dangling_nxdomain,
    }

    # 1. Recognized provider CNAME + HTTP body/header/redirect unclaimed fingerprint -> HIGH
    if provider_sig and matched_prov and ev_kind in ("body", "header", "redirect"):
        return TakeoverFinding(
            subdomain=sub,
            parent_domain=parent_domain,
            dns_records=dns_snapshot,
            cname_target=cname_target,
            provider=provider_sig.provider,
            http_status=http_status,
            http_evidence=ev_detail,
            detection_source=f"dns_cname+http_{ev_kind}",
            confidence="high",
            reason=f"CNAME chain points to {provider_sig.provider} ({cname_target}) and HTTP {ev_kind} matches unclaimed-resource signature.",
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
            reason=f"Dangling CNAME chain points to {provider_sig.provider} target ({cname_target}) which currently returns NXDOMAIN.",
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
            reason=f"Subdomain CNAME chain points to '{cname_target}' which resolves to NXDOMAIN (stale DNS alias).",
            remediation="Verify whether the external domain is still owned or remove the stale CNAME record.",
        )

    # 4. Unique provider unclaimed HTTP body/header/redirect without CNAME -> LOW
    if matched_prov and not provider_sig and ev_kind in ("body", "header", "redirect"):
        return TakeoverFinding(
            subdomain=sub,
            parent_domain=parent_domain,
            dns_records=dns_snapshot,
            cname_target=cname_target,
            provider=matched_prov.provider,
            http_status=http_status,
            http_evidence=ev_detail,
            detection_source=f"http_{ev_kind}",
            confidence="low",
            reason=f"HTTP {ev_kind} matches {matched_prov.provider} unclaimed-resource indicator without a matching CNAME; verify DNS A/ALIAS ownership.",
            remediation=matched_prov.remediation,
        )

    # 5. Recognized provider CNAME returning expected error status OR provider default TLS SAN -> POTENTIAL
    if provider_sig and (http_status in provider_sig.expected_statuses or ev_kind == "tls_san"):
        ev_text = ev_detail if ev_kind == "tls_san" else f"HTTP {http_status} on recognized provider CNAME without confirmed unclaimed body"
        src_text = "dns_cname+tls_san" if ev_kind == "tls_san" else "dns_cname+http_status"
        return TakeoverFinding(
            subdomain=sub,
            parent_domain=parent_domain,
            dns_records=dns_snapshot,
            cname_target=cname_target,
            provider=provider_sig.provider,
            http_status=http_status,
            http_evidence=ev_text,
            detection_source=src_text,
            confidence="potential",
            reason=f"CNAME chain points to {provider_sig.provider} ({cname_target}) ({ev_text}); requires manual verification.",
            remediation=provider_sig.remediation,
        )

    # 6. Delegated subzone NS lame / NXDOMAIN check (only if distinct from parent zone's NS)
    ns_finding = check_dangling_ns_delegation(sub, parent_domain, res_obj, ignore_ns=parent_ns_set)
    if ns_finding is not None:
        return ns_finding

    return None


def _run_external_takeover_tools(
    hosts: Sequence[str],
    parent_domain: str,
    *,
    find_exe_fn: Optional[Callable[[Sequence[str]], Optional[str]]] = None,
    subproc_fn: Optional[Callable[..., SubprocessOutcome]] = None,
    timeout: int = 120,
    logger: Optional[DiagnosticLogger] = None,
) -> List[TakeoverFinding]:
    """
    Optionally corroborate takeover candidates using installed read-only `subzy` or `subjack`.
    Never installs tools, never exploits or claims targets.
    """
    unique_hosts = [h for h in _valid_hostnames_only(hosts) if is_in_scope(h, parent_domain)]
    if not unique_hosts:
        return []
    finder = find_exe_fn or find_executable
    run_cmd = subproc_fn or run_subprocess_detailed
    findings: List[TakeoverFinding] = []

    with tempfile.TemporaryDirectory(prefix="eg_to_") as tmpdir:
        targets_file = os.path.join(tmpdir, "subs.txt")
        with open(targets_file, "w", encoding="utf-8") as fh:
            fh.write("\n".join(unique_hosts) + "\n")

        # 1. subzy
        subzy_bin = finder(["subzy"])
        if subzy_bin:
            out_json = os.path.join(tmpdir, "subzy.json")
            res = run_cmd([subzy_bin, "run", "--targets", targets_file, "--hide_fails", "--output", out_json], timeout=timeout, logger=logger)
            raw_json = ""
            if os.path.isfile(out_json):
                try:
                    raw_json = open(out_json, "r", encoding="utf-8", errors="ignore").read()
                except Exception:
                    raw_json = ""
            elif res.stdout and res.stdout.strip().startswith(("[", "{")):
                raw_json = res.stdout
            if raw_json:
                try:
                    data = json.loads(raw_json)
                    items = data if isinstance(data, list) else (data.get("results") or [])
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        status_txt = str(item.get("status") or "").lower()
                        if status_txt not in ("vulnerable", "edge case", "possible"):
                            continue
                        sub = str(item.get("subdomain") or "").strip().lower().rstrip(".")
                        if not sub or not is_in_scope(sub, parent_domain):
                            continue
                        findings.append(TakeoverFinding(
                            subdomain=sub,
                            parent_domain=parent_domain,
                            dns_records={"external_status": status_txt},
                            cname_target="",
                            provider=str(item.get("service") or "External Check (subzy)"),
                            http_status=None,
                            http_evidence=str(item.get("documentation") or f"subzy status: {status_txt}")[:180],
                            detection_source="external:subzy",
                            confidence="high" if status_txt == "vulnerable" else "medium",
                            reason=f"subzy reported '{status_txt}' for {sub} ({item.get('service') or 'unknown service'}).",
                        ))
                except Exception:
                    pass

        # 2. subjack
        subjack_bin = finder(["subjack"])
        if subjack_bin:
            out_txt = os.path.join(tmpdir, "subjack.txt")
            res = run_cmd([subjack_bin, "-w", targets_file, "-ssl", "-t", "20", "-timeout", "10", "-o", out_txt], timeout=timeout, logger=logger)
            raw_txt = ""
            if os.path.isfile(out_txt):
                try:
                    raw_txt = open(out_txt, "r", encoding="utf-8", errors="ignore").read()
                except Exception:
                    raw_txt = ""
            if not raw_txt and res.stdout:
                raw_txt = res.stdout
            for line in (raw_txt or "").splitlines():
                ls = line.strip()
                if not ls or "[" not in ls or "]" not in ls:
                    continue
                if "not vulnerable" in ls.lower():
                    continue
                m = re.match(r"^\[([^\]]+)\]\s+(\S+)", ls)
                if not m:
                    continue
                svc = m.group(1).strip()
                sub = m.group(2).strip().lower().rstrip(".")
                if not sub or not is_in_scope(sub, parent_domain):
                    continue
                findings.append(TakeoverFinding(
                    subdomain=sub,
                    parent_domain=parent_domain,
                    dns_records={"external_tool": "subjack"},
                    cname_target="",
                    provider=svc,
                    http_status=None,
                    http_evidence=f"subjack matched signature: {svc}",
                    detection_source="external:subjack",
                    confidence="high",
                    reason=f"subjack reported potential takeover fingerprint '{svc}' on {sub}.",
                ))

    return findings


def scan_takeover_candidates(
    records: Sequence[DomainRecord],
    parent_domain: str,
    *,
    resolver: Optional[MultiResolver] = None,
    http_fetch_fn: Optional[Callable[[str, float], Tuple[Optional[int], str]]] = None,
    http_probe_fn: Optional[Callable[[str, float], HttpProbeResult]] = None,
    allow_external_tools: bool = False,
    find_exe_fn: Optional[Callable[[Sequence[str]], Optional[str]]] = None,
    subproc_fn: Optional[Callable[..., SubprocessOutcome]] = None,
    max_workers: int = 10,
    timeout: float = 8.0,
    logger: Optional[DiagnosticLogger] = None,
) -> List[TakeoverFinding]:
    """
    Run multi-method non-destructive takeover checks across eligible subdomains AND
    apex DNS records (NS delegation, MX exchanges, SPF include:/redirect= targets).
    """
    res_obj = resolver or MultiResolver(timeout=min(timeout, 4.0))
    p_dom = parent_domain.lower().rstrip(".")

    # Fetch parent zone NS once so subzone delegation checks don't duplicate parent NS findings
    st_pns, vals_pns = res_obj.query_records(p_dom, "NS")
    parent_ns_set = set(_valid_hostnames_only(vals_pns)) if st_pns == DnsStatus.RESOLVED else set()

    # Check ALL records with CNAMEs or RESOLVED status, PLUS unresolved/NXDOMAIN records
    # (up to cap) so hidden dangling CNAMEs whose A query returned NXDOMAIN are NEVER skipped!
    primary_cands: List[DomainRecord] = []
    unresolved_cands: List[DomainRecord] = []
    for r in records:
        if r.domain.lower().rstrip(".") == p_dom:
            continue
        if r.cname_targets or r.dns_status == DnsStatus.RESOLVED:
            primary_cands.append(r)
        elif r.dns_status in (DnsStatus.NXDOMAIN, DnsStatus.NO_DATA, DnsStatus.DNS_ERROR, DnsStatus.NOT_CHECKED):
            unresolved_cands.append(r)
    candidates = primary_cands + unresolved_cands[:_MAX_UNRESOLVED_CNAME_PROBES]

    findings: List[TakeoverFinding] = []
    seen_keys: Dict[Tuple[str, str], TakeoverFinding] = {}

    def _merge(f: TakeoverFinding) -> None:
        key = (f.subdomain.lower(), f.provider.lower())
        existing = seen_keys.get(key)
        if existing is None:
            seen_keys[key] = f
            findings.append(f)
            return
        if _CONF_RANK.get(f.confidence, 9) < _CONF_RANK.get(existing.confidence, 9):
            existing.confidence = f.confidence
            existing.reason = f"{existing.reason} | {f.reason}"
        if f.detection_source not in existing.detection_source:
            existing.detection_source = f"{existing.detection_source},{f.detection_source}"

    # 1. Apex DNS hygiene takeover checks (NS delegation, MX, SPF include/redirect)
    root_ns = check_dangling_ns_delegation(p_dom, p_dom, res_obj)
    if root_ns is not None:
        _merge(root_ns)
    for mx_spf_f in check_dangling_mx_and_spf(p_dom, p_dom, res_obj):
        _merge(mx_spf_f)

    # 2. Subdomain multi-hop CNAME + HTTP/Header/Redirect/TLS + subzone NS checks
    if candidates:
        workers = min(max_workers, max(1, len(candidates)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [
                pool.submit(
                    check_subdomain_takeover,
                    rec,
                    parent_domain,
                    resolver=res_obj,
                    http_fetch_fn=http_fetch_fn,
                    http_probe_fn=http_probe_fn,
                    parent_ns_set=parent_ns_set,
                    timeout=timeout,
                )
                for rec in candidates
            ]
            for fut in concurrent.futures.as_completed(futs):
                try:
                    res = fut.result()
                    if res is not None:
                        _merge(res)
                except Exception as exc:
                    if logger:
                        logger.debug(f"[takeover] check error: {exc}")

    # 3. Optional read-only external tool corroboration (subzy / subjack)
    if allow_external_tools and candidates:
        ext_findings = _run_external_takeover_tools(
            [r.domain for r in candidates],
            parent_domain,
            find_exe_fn=find_exe_fn,
            subproc_fn=subproc_fn,
            logger=logger,
        )
        for ef in ext_findings:
            _merge(ef)

    findings.sort(key=lambda f: (_CONF_RANK.get(f.confidence, 9), f.subdomain))
    if findings:
        print(COLORS.Fore.YELLOW + f"    [Takeover] {len(findings)} potential takeover indicator(s) identified")
    return findings
