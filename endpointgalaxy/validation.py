"""Multi-stage domain normalization, syntax validation, IDNA, and scope filtering."""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable, Optional, Set, Tuple
from urllib.parse import urlparse, urlunparse

from .models import ScopeType, ValidationOutcome

try:
    import idna as _idna
except ImportError:
    _idna = None

try:
    import tldextract as _tldextract
except ImportError:
    _tldextract = None

_EXTRACTOR = None

_ASCII_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$")
_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://")
_FORBIDDEN_CHARS = set(" \t\r\n\v\f/\\?#[]@:;\"'<>!$^&()+=,{}|~`%")

# Common code/document/asset extensions that also happen to collide with real ccTLDs/gTLDs
# (e.g., .py, .sh, .md, .pl, .rs, .ml, .zip, .mov) when scraping noisy HTML/text.
_LIKELY_FILE_EXTENSIONS = {
    "py", "sh", "md", "pl", "rs", "ml", "zip", "mov", "js", "css", "html", "htm",
    "php", "asp", "aspx", "jsp", "json", "xml", "yaml", "yml", "toml", "ini", "cfg",
    "conf", "log", "txt", "csv", "sql", "bak", "old", "tmp", "swp", "pdf", "doc",
    "docx", "xls", "xlsx", "ppt", "pptx", "png", "jpg", "jpeg", "gif", "svg", "ico",
    "webp", "woff", "woff2", "ttf", "eot", "mp3", "mp4", "avi", "mkv", "wav", "tar",
    "gz", "bz2", "xz", "rar", "7z", "exe", "dll", "so", "bin", "lock", "map",
}


def _get_extractor():
    global _EXTRACTOR
    if _EXTRACTOR is not None:
        return _EXTRACTOR
    if _tldextract is None:
        return None
    # suffix_list_urls=() ensures no unexpected network fetch on offline hosts
    _EXTRACTOR = _tldextract.TLDExtract(
        suffix_list_urls=(),
        include_psl_private_domains=False,
    )
    return _EXTRACTOR


def is_ip_address(value: str) -> bool:
    """Return True if value is an IPv4/IPv6 address or numeric/hex IP literal."""
    v = (value or "").strip().strip("[]")
    if not v:
        return False
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        pass
    # Catch obfuscated numeric/octal/hex dotted literals (e.g. 0x7f.0.0.1 or 127.000.000.001)
    parts = v.split(".")
    if len(parts) >= 2 and all(
        re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", p, re.I) for p in parts
    ):
        return True
    return False


def _to_idna_ascii(domain: str) -> Tuple[str, bool, str]:
    """Convert Unicode or punycode domain to canonical ASCII A-labels."""
    is_idn = any(ord(ch) > 127 for ch in domain) or ("xn--" in domain.lower())
    if _idna is not None:
        try:
            # First validate/normalize Unicode or A-label form
            ascii_bytes = _idna.encode(domain, uts46=True)
            ascii_domain = ascii_bytes.decode("ascii").lower()
            # Verify all xn-- labels decode cleanly
            _idna.decode(ascii_domain)
            return ascii_domain, is_idn, ""
        except _idna.IDNAError as exc:
            return "", is_idn, f"idna_error: {exc}"
        except Exception as exc:
            return "", is_idn, f"idna_error: {exc}"
    try:
        ascii_domain = domain.encode("idna").decode("ascii").lower()
        if "xn--" in ascii_domain:
            ascii_domain.encode("ascii").decode("idna")
        return ascii_domain, is_idn, ""
    except Exception as exc:
        return "", is_idn, f"idna_error: {exc}"


def validate_and_normalize_domain(
    candidate: object,
    *,
    allow_leading_wildcard_strip: bool = False,
) -> ValidationOutcome:
    """
    Validate and normalize a domain/subdomain through multi-stage checks:
      1. Type & dangerous character / URL / path / query / IP rejection
      2. Wildcard pattern handling
      3. Trailing dot & empty label normalization
      4. IDNA punycode conversion & round-trip check
      5. RFC 1035/1123 length and label structure validation
      6. Public Suffix List (PSL) registered-domain check
    """
    if candidate is None:
        return ValidationOutcome(raw="", normalized="", is_valid=False, reason="empty")

    if isinstance(candidate, bytes):
        try:
            raw_str = candidate.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return ValidationOutcome(raw=repr(candidate), normalized="", is_valid=False, reason="invalid_utf8")
    elif isinstance(candidate, str):
        raw_str = candidate
    else:
        return ValidationOutcome(raw=str(candidate), normalized="", is_valid=False, reason="non_string")

    s = raw_str.strip()
    if not s:
        return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="empty")

    # Reject URLs, schemes, paths, queries, fragments, ports, credentials, whitespace
    if _URL_SCHEME_RE.match(s):
        return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="url_not_domain")

    for ch in s:
        if ord(ch) < 32 or ord(ch) == 127:
            return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="control_character")
        if ch in _FORBIDDEN_CHARS:
            if ch in ("/", "?", "#"):
                return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="contains_url_path_or_query")
            if ch == "@":
                return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="contains_userinfo_or_email")
            if ch == ":":
                return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="contains_port_or_colon")
            return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="forbidden_character")

    # Wildcard check (reject internal/malformed wildcards always; optionally strip single leading "*.")
    had_wildcard = False
    if "*" in s:
        if allow_leading_wildcard_strip and s.startswith("*.") and "*" not in s[2:]:
            s = s[2:]
            had_wildcard = True
        else:
            return ValidationOutcome(
                raw=raw_str,
                normalized="",
                is_valid=False,
                reason="malformed_wildcard",
                had_wildcard_prefix=True,
            )

    if not s:
        return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="empty")

    # Trailing dot normalization: allow at most ONE trailing dot
    if s.endswith(".."):
        return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="double_trailing_dot")
    if s.endswith("."):
        s = s[:-1]

    if not s or s.startswith(".") or ".." in s:
        return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="empty_label")

    # Reject IPv4 / IPv6 / numeric IP literals before IDNA
    if is_ip_address(s):
        return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="ip_address")

    # Normalize case and IDNA (encode non-ASCII or validate punycode A-labels)
    lower_s = s.lower()
    is_idn = any(ord(ch) > 127 for ch in lower_s) or ("xn--" in lower_s)
    if is_idn:
        ascii_domain, _, idna_err = _to_idna_ascii(lower_s)
        if idna_err or not ascii_domain:
            return ValidationOutcome(
                raw=raw_str,
                normalized="",
                is_valid=False,
                reason=idna_err or "idna_error",
                had_wildcard_prefix=had_wildcard,
                is_idn=True,
            )
    else:
        ascii_domain = lower_s

    if is_ip_address(ascii_domain):
        return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="ip_address")

    if len(ascii_domain) > 253:
        return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="domain_too_long")

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="missing_tld")

    for lbl in labels:
        if not (1 <= len(lbl) <= 63):
            return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="invalid_label_length")
        if not _ASCII_LABEL_RE.match(lbl):
            return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="invalid_label_chars")

    tld = labels[-1]
    if tld.isdigit() or len(tld) < 2:
        return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="invalid_tld")
    if not (tld.isalpha() or tld.startswith("xn--")):
        return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="invalid_tld_format")

    # Public Suffix List validation (never rely on regex alone)
    extractor = _get_extractor()
    if extractor is not None:
        te = extractor(ascii_domain)
        if not te.suffix:
            return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="unknown_public_suffix")
        if not te.domain:
            return ValidationOutcome(raw=raw_str, normalized="", is_valid=False, reason="bare_public_suffix")

    return ValidationOutcome(
        raw=raw_str,
        normalized=ascii_domain,
        is_valid=True,
        reason="ok",
        had_wildcard_prefix=had_wildcard,
        is_idn=is_idn,
    )


def is_valid_hostname(h: str) -> bool:
    """Backward-compatible strict boolean validator for hostnames/domains."""
    return validate_and_normalize_domain(h, allow_leading_wildcard_strip=False).is_valid


def extract_target_domain(raw_target: str) -> ValidationOutcome:
    """
    Normalize a user-supplied CLI target domain.
    Accepts bare domains (including trailing dot or uppercase or IDN) as well as
    bare root URLs like 'https://example.com/' while rejecting URLs with paths/queries or IPs.
    """
    s = (raw_target or "").strip()
    if not s:
        return ValidationOutcome(raw=raw_target, normalized="", is_valid=False, reason="empty_target")

    if _URL_SCHEME_RE.match(s):
        parsed = urlparse(s)
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.params:
            return ValidationOutcome(
                raw=raw_target,
                normalized="",
                is_valid=False,
                reason="target_contains_path_or_query",
            )
        if not parsed.hostname:
            return ValidationOutcome(raw=raw_target, normalized="", is_valid=False, reason="invalid_target_url")
        s = parsed.hostname

    return validate_and_normalize_domain(s, allow_leading_wildcard_strip=False)


def is_in_scope(candidate: str, root_domain: str) -> bool:
    """Strict label-boundary scope check (avoids substring false positives like 'notexample.com')."""
    cand = (candidate or "").strip().rstrip(".").lower()
    root = (root_domain or "").strip().rstrip(".").lower()
    if not cand or not root:
        return False
    return cand == root or cand.endswith("." + root)


def classify_scope(candidate: str, root_domain: str, from_company_source: bool = False) -> str:
    """Classify scope relationship of a normalized domain against target root_domain."""
    cand = (candidate or "").lower()
    root = (root_domain or "").lower()
    if cand == root:
        return ScopeType.TARGET_ROOT
    if cand.endswith("." + root):
        return ScopeType.TARGET_SUBDOMAIN
    if from_company_source:
        return ScopeType.COMPANY_ASSET
    return ScopeType.OUT_OF_SCOPE


def looks_like_filename_noise(domain: str) -> bool:
    """Heuristic for HTML/scraper false positives like 'readme.md' or 'script.py'."""
    parts = (domain or "").lower().split(".")
    if len(parts) < 2:
        return True
    ext = parts[-1]
    return ext in _LIKELY_FILE_EXTENSIONS


def extract_candidate_from_text_token(
    token: str,
    *,
    allow_leading_wildcard_strip: bool = False,
) -> ValidationOutcome:
    """
    Extract and strictly validate a candidate domain from API/CLI output lines.
    Rejects URLs, paths, queries, emails, IPs, and malformed wildcards.
    """
    cleaned = (token or "").strip().strip(",;\"'()[]{}")
    return validate_and_normalize_domain(
        cleaned,
        allow_leading_wildcard_strip=allow_leading_wildcard_strip,
    )


def normalize_url(url: str) -> str:
    """Normalize a URL cleanly while preserving scheme, host, path, and query."""
    raw = (url or "").strip()
    if not raw:
        return ""
    if not _URL_SCHEME_RE.match(raw):
        raw = "http://" + raw
    try:
        p = urlparse(raw)
        if not p.hostname:
            return ""
        host_outcome = validate_and_normalize_domain(p.hostname)
        host = host_outcome.normalized if host_outcome.is_valid else p.hostname.lower().rstrip(".")
        port = p.port
        if (p.scheme == "http" and port == 80) or (p.scheme == "https" and port == 443) or port is None:
            netloc = host
        else:
            netloc = f"{host}:{port}"
        path = p.path or "/"
        normalized = urlunparse((p.scheme.lower() or "http", netloc, path, p.params, p.query or "", ""))
        if normalized.endswith("/") and p.path not in ("", "/"):
            normalized = normalized.rstrip("/")
        return normalized
    except Exception:
        return ""


def extract_host(url: str) -> str:
    """Extract normalized bare hostname (no userinfo, no port, no trailing dot) from a URL."""
    raw = (url or "").strip()
    if not raw:
        return ""
    if not _URL_SCHEME_RE.match(raw):
        raw = "http://" + raw
    try:
        parsed = urlparse(raw)
        host = (parsed.hostname or "").strip().rstrip(".").lower()
        if not host:
            return ""
        outcome = validate_and_normalize_domain(host)
        return outcome.normalized if outcome.is_valid else host
    except Exception:
        return ""


def normalize_subdomain_set(
    raw: Iterable[str],
    root_domain: str,
    *,
    enforce_scope: bool = True,
) -> Set[str]:
    """
    Legacy-compatible normalization helper: validates, IDNA-normalizes, deduplicates,
    filters out invalid entries, optionally enforces scope, and preserves root_domain.
    """
    root_outcome = extract_target_domain(root_domain)
    norm_root = root_outcome.normalized if root_outcome.is_valid else (root_domain or "").strip().lower().rstrip(".")

    normalized: Set[str] = set()
    for item in raw:
        outcome = validate_and_normalize_domain(item, allow_leading_wildcard_strip=False)
        if not outcome.is_valid:
            continue
        if enforce_scope and norm_root and not is_in_scope(outcome.normalized, norm_root):
            continue
        normalized.add(outcome.normalized)

    if norm_root:
        normalized.add(norm_root)
    return normalized
