"""JavaScript static-asset fetcher and secret/key scanner with strict masking."""

from __future__ import annotations

import concurrent.futures
import math
import posixpath
import re
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from .models import EndpointRecord, JsSecretFinding
from .utils import COLORS, DiagnosticLogger, mask_secret

_MAX_JS_BYTES = 2 * 1024 * 1024  # 2 MiB hard read cap per JS file

# Well-known public client libraries that add scan noise without custom app secrets
_BENIGN_VENDOR_RE = re.compile(
    r"^(?:jquery|bootstrap|popper|lodash|underscore|moment|chart|d3|react|react-dom|vue|angular|modernizr|fontawesome|polyfill)(?:[.\-_]v?\d[\d.]*)?(?:\.bundle|\.umd|\.esm|\.production)?\.min\.(?:m?js)$",
    re.I,
)

_PLACEHOLDER_HINTS = {
    "example",
    "placeholder",
    "changeme",
    "your_api_key",
    "your_key",
    "your_token",
    "your_secret",
    "dummy",
    "sample",
    "test_key",
    "testtoken",
    "undefined",
    "null",
    "false",
    "true",
    "localhost",
}


@dataclass(frozen=True)
class SecretPattern:
    name: str
    regex: re.Pattern[str]
    severity: str
    confidence: str
    min_entropy: float = 0.0
    check_placeholders: bool = True


_SECRET_PATTERNS: Tuple[SecretPattern, ...] = (
    # Cloud & infrastructure keys
    SecretPattern(
        "AWS Access Key ID",
        re.compile(r"\b((?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16})\b"),
        "critical",
        "high",
        min_entropy=2.5,
    ),
    SecretPattern(
        "AWS Secret Access Key",
        re.compile(r"(?i)(?:aws_secret_access_key|aws_secret|secretAccessKey)\s*[:=]\s*[\"']([A-Za-z0-9/+=]{40})[\"']"),
        "critical",
        "high",
        min_entropy=3.4,
    ),
    SecretPattern(
        "Google API Key",
        re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        "high",
        "high",
        min_entropy=3.0,
    ),
    SecretPattern(
        "Google OAuth Client Secret",
        re.compile(r"\b(GOCSPX-[0-9A-Za-z\-_]{24,})\b"),
        "critical",
        "high",
        min_entropy=3.2,
    ),
    SecretPattern(
        "Private Key Block",
        re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]{0,120})"),
        "critical",
        "high",
        check_placeholders=False,
    ),
    # Payments & SaaS tokens
    SecretPattern(
        "Stripe Secret / Restricted Key",
        re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{16,99})\b"),
        "critical",
        "high",
        min_entropy=3.0,
    ),
    SecretPattern(
        "Stripe Test Key",
        re.compile(r"\b((?:sk|rk)_test_[0-9A-Za-z]{16,99})\b"),
        "low",
        "high",
        min_entropy=2.8,
    ),
    SecretPattern(
        "GitHub Token",
        re.compile(r"\b(gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,255})\b"),
        "critical",
        "high",
        min_entropy=3.2,
    ),
    SecretPattern(
        "GitLab Token",
        re.compile(r"\b(glpat-[0-9A-Za-z\-_]{20,})\b"),
        "critical",
        "high",
        min_entropy=3.0,
    ),
    SecretPattern(
        "Slack Token",
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,128})\b"),
        "high",
        "high",
        min_entropy=2.8,
    ),
    SecretPattern(
        "Slack Webhook URL",
        re.compile(r"(https://hooks\.slack\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9A-Za-z]{16,})"),
        "high",
        "high",
    ),
    SecretPattern(
        "Discord Webhook URL",
        re.compile(r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,22}/[A-Za-z0-9_\-]{32,100})"),
        "high",
        "high",
    ),
    SecretPattern(
        "SendGrid API Key",
        re.compile(r"\b(SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43})\b"),
        "critical",
        "high",
        min_entropy=3.4,
    ),
    SecretPattern(
        "Mailgun API Key",
        re.compile(r"\b(key-[0-9a-f]{32})\b"),
        "high",
        "medium",
        min_entropy=3.0,
    ),
    SecretPattern(
        "AI / LLM Provider Key",
        re.compile(r"\b(sk-ant-api03-[A-Za-z0-9\-_]{20,}|sk-proj-[A-Za-z0-9\-_]{24,}|hf_[A-Za-z0-9]{30,})\b"),
        "critical",
        "high",
        min_entropy=3.2,
    ),
    SecretPattern(
        "Database URI with Credentials",
        re.compile(r"(?i)\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s\"']+:[^@\s\"']+@[^/\s\"':]+[^\s\"']*)"),
        "critical",
        "high",
        check_placeholders=False,
    ),
    SecretPattern(
        "Hardcoded JWT Token",
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
        "medium",
        "medium",
        min_entropy=3.2,
    ),
    SecretPattern(
        "Bearer Token Literal",
        re.compile(r"(?i)[\"']Bearer\s+([A-Za-z0-9\-._~+/]{20,}=*)[\"']"),
        "high",
        "medium",
        min_entropy=3.3,
    ),
    # Generic high-entropy secret variable assignments
    SecretPattern(
        "Hardcoded Secret / API Key Assignment",
        re.compile(
            r"(?i)(?:api[_-]?key|apikey|client[_-]?secret|app[_-]?secret|auth[_-]?token|"
            r"access[_-]?token|refresh[_-]?token|private[_-]?key|secret[_-]?key|signing[_-]?secret|"
            r"webhook[_-]?secret|service[_-]?key)\s*[:=]\s*[\"']([A-Za-z0-9+/=._\-]{16,128})[\"']"
        ),
        "medium",
        "medium",
        min_entropy=3.2,
    ),
)


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits per character) to separate real secrets from low-entropy placeholders."""
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _looks_like_placeholder(value: str) -> bool:
    v = (value or "").strip().lower()
    if len(set(v)) <= 3:
        return True
    if any(hint in v for hint in _PLACEHOLDER_HINTS):
        return True
    if v.startswith(("http://", "https://", "/", "./", "../")) or v.endswith((".js", ".css", ".png", ".svg", ".json")):
        return True
    # Repeated char placeholders like xxxxxxxxxxxxxxxx or 0000000000000000
    if re.search(r"(.)\1{6,}", v):
        return True
    return False


def _is_soft_html_response(content_type: str, body: str) -> bool:
    ct = (content_type or "").lower()
    head = (body or "").lstrip()[:256].lower()
    if "html" in ct:
        return True
    if head.startswith(("<!doctype html", "<html", "<?xml")) and "javascript" not in ct:
        return True
    return False


def _mask_found_secret(raw_value: str) -> str:
    """Mask raw credential cleanly (also handles URI passwords)."""
    if "://" in raw_value and "@" in raw_value:
        scheme, rest = raw_value.split("://", 1)
        creds, host_part = rest.split("@", 1)
        if ":" in creds:
            user, pwd = creds.split(":", 1)
            return f"{scheme}://{user}:{mask_secret(pwd)}@{host_part}"
    return mask_secret(raw_value)


def _line_number_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _redacted_snippet(
    text: str,
    start: int,
    end: int,
    replacements: Sequence[Tuple[str, str]],
) -> str:
    """Extract a short redacted surrounding context snippet that NEVER leaks raw credentials."""
    ctx_start = max(0, start - 36)
    ctx_end = min(len(text), end + 36)
    safe_window = text[ctx_start:ctx_end].replace("\r", " ").replace("\n", " ")
    # Mask longest secrets first so adjacent tokens on minified JS lines are all masked
    for raw_sec, masked_sec in sorted(replacements, key=lambda p: -len(p[0])):
        if raw_sec:
            safe_window = safe_window.replace(raw_sec, masked_sec)
    return " ".join(safe_window.split())[:140]


def scan_js_content(
    url: str,
    content: str,
    *,
    http_status: Optional[int] = None,
    sources: Iterable[str] = (),
) -> List[JsSecretFinding]:
    """Scan downloaded JavaScript text for API keys and secrets, masking all found values."""
    if not content:
        return []

    raw_matches = []
    seen_keys = set()
    src_list = sorted({str(s) for s in sources if s})

    for pat in _SECRET_PATTERNS:
        for m in pat.regex.finditer(content):
            raw_val = m.group(1).strip() if m.lastindex else m.group(0).strip()
            if not raw_val or len(raw_val) < 12:
                continue
            if pat.check_placeholders and _looks_like_placeholder(raw_val):
                continue
            ent = round(shannon_entropy(raw_val), 2)
            if pat.min_entropy > 0.0 and ent < pat.min_entropy:
                continue

            masked = _mask_found_secret(raw_val)
            dedup_key = (url, pat.name, masked)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            raw_matches.append((pat, m.start(), m.end(), raw_val, masked, ent))

    replacements = [(raw_val, masked) for _, _, _, raw_val, masked, _ in raw_matches]
    findings: List[JsSecretFinding] = []
    for pat, start, end, raw_val, masked, ent in raw_matches:
        line_no = _line_number_at(content, start)
        snippet = _redacted_snippet(content, start, end, replacements)
        findings.append(
            JsSecretFinding(
                url=url,
                secret_type=pat.name,
                severity=pat.severity,
                confidence=pat.confidence,
                masked_value=masked,
                line_number=line_no,
                context_snippet=snippet,
                entropy=ent,
                http_status=http_status,
                sources=src_list,
            )
        )

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (sev_rank.get(f.severity, 9), f.url, f.line_number))
    return findings


def _default_fetch_js(url: str, timeout: float = 10.0) -> Tuple[Optional[int], str, str]:
    """Stream up to _MAX_JS_BYTES of a JS URL cleanly without buffering massive payloads."""
    import httpx

    try:
        with httpx.Client(verify=False, timeout=timeout, follow_redirects=True) as client:
            with client.stream("GET", url, headers={"Accept": "*/*"}) as resp:
                ctype = resp.headers.get("Content-Type", "")
                if resp.status_code != 200:
                    return resp.status_code, ctype, ""
                chunks: List[bytes] = []
                total = 0
                for chunk in resp.iter_bytes():
                    if not chunk:
                        continue
                    remaining = _MAX_JS_BYTES - total
                    if remaining <= 0:
                        break
                    chunks.append(chunk[:remaining])
                    total += len(chunk[:remaining])
                    if total >= _MAX_JS_BYTES:
                        break
                text = b"".join(chunks).decode("utf-8", errors="replace")
                return resp.status_code, ctype, text
    except Exception:
        return None, "", ""


def is_vendor_library_js(url: str) -> bool:
    try:
        bname = posixpath.basename((urlparse(url).path or "").rstrip("/"))
        return bool(_BENIGN_VENDOR_RE.match(bname))
    except Exception:
        return False


def scan_js_secrets(
    records: Sequence[EndpointRecord],
    *,
    max_files: int = 100,
    threads: int = 10,
    timeout: float = 10.0,
    fetch_js_fn: Optional[Callable[[str, float], Tuple[Optional[int], str, str]]] = None,
    prefetched_js: Optional[Dict[str, Tuple[int, str, str]]] = None,
    quiet: bool = False,
    logger: Optional[DiagnosticLogger] = None,
) -> List[JsSecretFinding]:
    """
    Fetch eligible discovered `.js` files concurrently and analyze them for exposed
    credentials/keys. Reuses any JS bodies already cached by live crawling.
    Never exposes raw secret values and skips non-JS/HTML error pages.
    """
    candidates = [
        r for r in records
        if r.is_js
        and r.scope_class in ("in_scope", "company_candidate")
        and (r.http_status is None or r.http_status == 200)
        and not is_vendor_library_js(r.url)
    ]
    if not candidates:
        return []

    # Prioritize confirmed 200 JS files, then alphabetical deterministic order
    candidates.sort(key=lambda r: (0 if r.http_status == 200 else 1, r.url))
    if max_files > 0:
        candidates = candidates[:max_files]

    if not quiet:
        print(COLORS.Fore.CYAN + f"[*] Scanning {len(candidates)} JavaScript file(s) for exposed keys & secrets...")

    fetcher = fetch_js_fn or _default_fetch_js
    cached = prefetched_js or {}
    all_findings: List[JsSecretFinding] = []
    workers = min(max(1, threads), max(1, len(candidates)), 10)

    def _scan_one(rec: EndpointRecord) -> List[JsSecretFinding]:
        if rec.url in cached:
            status, ctype, body = cached[rec.url]
        else:
            status, ctype, body = fetcher(rec.url, timeout)
        if status is not None and rec.http_status is None:
            rec.http_status = status
            rec.probe_status = "tested"
        if status != 200 or not body:
            return []
        if _is_soft_html_response(ctype, body):
            return []
        return scan_js_content(rec.url, body, http_status=status, sources=rec.sources)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        fmap = {pool.submit(_scan_one, rec): rec for rec in candidates}
        for fut in concurrent.futures.as_completed(fmap):
            rec = fmap[fut]
            try:
                all_findings.extend(fut.result())
            except Exception as exc:
                if logger:
                    logger.debug(f"[js_secrets] error scanning {rec.url}: {exc}")

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    all_findings.sort(key=lambda f: (sev_rank.get(f.severity, 9), f.url, f.line_number))
    if not quiet:
        if all_findings:
            print(COLORS.Fore.RED + f"[!] Identified {len(all_findings)} potential secret/key indicator(s) in JS files (values masked)")
        else:
            print(COLORS.Fore.GREEN + "[+] No exposed keys or secrets detected in scanned JS files.")
    return all_findings
