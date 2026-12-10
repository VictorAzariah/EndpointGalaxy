"""External CLI tool wrappers and ASN enrichment."""

from __future__ import annotations

import os
import re
import shutil
import socket
import tempfile
from typing import List, Optional, Sequence, Set

from .utils import COLORS, DiagnosticLogger, find_executable, http_request_with_retry, run_subprocess_capture, try_cli
from .validation import is_in_scope, normalize_url, validate_and_normalize_domain

ASN_RE = re.compile(r"AS(\d+)", re.I)
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s'\"<>\\]+", re.I)


def _filter_url_lines(lines: Sequence[str]) -> List[str]:
    """Strip non-URL noise (e.g. libpostal stdout lines from hakrawler)."""
    urls: List[str] = []
    for line in lines:
        s = line.strip()
        if s.startswith(("http://", "https://")):
            norm = normalize_url(s)
            if norm:
                urls.append(norm)
    return urls


def _parse_host_lines(
    out: str,
    domain: str,
    *,
    allow_amass_graph: bool = False,
) -> List[str]:
    hosts: Set[str] = set()
    for line in (out or "").splitlines():
        raw = line.strip()
        if not raw:
            continue
        # Handle Amass v4 graph lines like 'sub.example.com (FQDN) --> ...'
        token = raw.split()[0] if (allow_amass_graph and " " in raw) else raw
        outcome = validate_and_normalize_domain(token)
        if outcome.is_valid and is_in_scope(outcome.normalized, domain):
            hosts.add(outcome.normalized)
    return sorted(hosts)


def fetch_amass_passive(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    binary = find_executable(["amass"])
    if not binary:
        return []
    out = try_cli(
        [binary, "enum", "-passive", "-norecursive", "-timeout", "120", "-silent", "-d", domain],
        retries=2,
        delay=1.0,
        timeout=130,
        suppress_stderr=True,
        logger=logger,
    )
    return _parse_host_lines(out, domain, allow_amass_graph=True)


def fetch_amass_active(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    binary = find_executable(["amass"])
    if not binary:
        return []
    out = try_cli(
        [binary, "enum", "-active", "-timeout", "120", "-max-dns-queries", "500", "-silent", "-d", domain],
        retries=1,
        delay=1.0,
        timeout=130,
        suppress_stderr=True,
        logger=logger,
    )
    return _parse_host_lines(out, domain, allow_amass_graph=True)


def fetch_assetfinder(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    binary = find_executable(["assetfinder"])
    if not binary:
        return []
    out = try_cli([binary, domain], timeout=60, logger=logger)
    return _parse_host_lines(out, domain)


def fetch_subfinder(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    binary = find_executable(["subfinder"])
    if not binary:
        return []
    out = try_cli([binary, "-d", domain, "-silent"], timeout=90, logger=logger)
    return _parse_host_lines(out, domain)


def fetch_findomain(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    binary = find_executable(["findomain", "findomain-linux", "findomain.exe"])
    if not binary:
        return []
    out = try_cli([binary, "-t", domain, "--quiet"], timeout=90, logger=logger)
    hosts = _parse_host_lines(out, domain)
    print(COLORS.Fore.CYAN + f"    [findomain] {len(hosts)} subdomains")
    return hosts


def fetch_waybackurls(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    binary = find_executable(["waybackurls"])
    if not binary:
        return []
    out = try_cli([binary], input_text=domain + "\n", logger=logger)
    return _filter_url_lines(out.splitlines())


def fetch_gau(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    primary = find_executable(["getallurls"])
    fallback = find_executable(["gau"])
    if not primary and not fallback:
        if logger:
            logger.detail("    [gau] neither 'getallurls' nor 'gau' found in PATH", COLORS.Fore.YELLOW)
        return []
    binary = primary or fallback
    assert binary is not None
    exe_name = os.path.basename(binary).lower()
    cmd = [binary, "-subs", domain] if "getallurls" in exe_name else [binary, "--subs", domain]
    out = try_cli(cmd, retries=2, delay=0.8, timeout=90, logger=logger)
    if not out or not out.strip():
        # Retry without --subs flag in case an older gau version expects plain domain
        out = try_cli([binary, domain], retries=1, timeout=90, logger=logger)
    urls = _filter_url_lines(out.splitlines())
    print(COLORS.Fore.CYAN + f"    [gau] {len(urls)} URLs")
    return urls


def fetch_gospider(domain_or_url: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    binary = find_executable(["gospider"])
    if not binary:
        return []
    results: Set[str] = set()
    for scheme in ("https://", "http://"):
        target = domain_or_url if domain_or_url.startswith(("http://", "https://")) else (scheme + domain_or_url)
        if not target.endswith("/"):
            target += "/"
        outdir = tempfile.mkdtemp(prefix="gospider_")
        try:
            cmd = [
                binary,
                "-s", target,
                "-o", outdir,
                "-c", "10",
                "-d", "1",
                "--other-source",
                "--include-subs",
            ]
            run_subprocess_capture(cmd, timeout=60, suppress_stderr=True, logger=logger)
            for root_dir, _, files in os.walk(outdir):
                for fname in files:
                    try:
                        with open(os.path.join(root_dir, fname), "r", encoding="utf-8", errors="ignore") as fh:
                            for m in _URL_IN_TEXT_RE.findall(fh.read()):
                                cleaned = m.rstrip(").,;]}")
                                norm = normalize_url(cleaned)
                                if norm:
                                    results.add(norm)
                    except OSError:
                        pass
        finally:
            shutil.rmtree(outdir, ignore_errors=True)
    return sorted(results)


def fetch_hakrawler(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    """Run hakrawler with stdout noise filtering."""
    binary = find_executable(["hakrawler"])
    if not binary:
        return []
    host = domain.strip()
    if host.startswith(("http://", "https://")):
        from urllib.parse import urlparse
        host = urlparse(host).hostname or ""
    outcome = validate_and_normalize_domain(host)
    if not outcome.is_valid:
        print(COLORS.Fore.YELLOW + f"    [hakrawler] invalid host: {domain!r}")
        return []
    norm_host = outcome.normalized
    cmd = [binary, "-subs", "-d", "2", "-insecure"]
    out = run_subprocess_capture(cmd, input_text=f"https://{norm_host}\n", timeout=60, logger=logger)
    urls = _filter_url_lines(out.splitlines())
    if urls:
        return urls
    out2 = run_subprocess_capture(cmd, input_text=f"http://{norm_host}\n", timeout=45, logger=logger)
    return _filter_url_lines(out2.splitlines())


def fetch_katana(domain_or_url: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    binary = find_executable(["katana"])
    if not binary:
        return []
    target = domain_or_url if domain_or_url.startswith(("http://", "https://")) else f"https://{domain_or_url}"
    out = try_cli([binary, "-u", target, "-d", "2", "-silent"], timeout=60, logger=logger)
    return _filter_url_lines(out.splitlines())


def resolve_host_to_ips(host: str) -> List[str]:
    ips: Set[str] = set()
    try:
        for res in socket.getaddrinfo(host, None, socket.AF_INET):
            ip = res[4][0]
            if ":" not in ip:
                ips.add(ip)
    except Exception:
        pass
    return sorted(ips)


def get_asns_from_ips(
    ips: Sequence[str],
    *,
    ipinfo_token: str = "",
    timeout: float = 8.0,
    logger: Optional[DiagnosticLogger] = None,
) -> Set[str]:
    asns: Set[str] = set()
    token = (ipinfo_token or os.getenv("IPINFO_TOKEN", "")).strip()
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    for ip in ips:
        try:
            r = http_request_with_retry(
                "GET",
                f"https://ipinfo.io/{ip}/json",
                headers=headers,
                timeout=timeout,
                retries=1,
                logger=logger,
                source_name="ipinfo",
            )
            if not r or r.status_code != 200:
                continue
            org = (r.json() or {}).get("org") or ""
            m = ASN_RE.search(org)
            if m:
                asns.add("AS" + m.group(1))
        except Exception:
            continue
    return asns


def amass_enum_for_asn(
    asn: str,
    domain: str,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    binary = find_executable(["amass"])
    if not binary:
        return []
    found: Set[str] = set()
    for cmd in (
        [binary, "enum", "-passive", "-norecursive", "-silent", "-asn", asn, "-d", domain],
        [binary, "intel", "-asn", asn],
    ):
        out = try_cli(cmd, retries=1, delay=0.5, timeout=90, suppress_stderr=True, logger=logger)
        for line in out.splitlines():
            token = line.strip().split()[0] if line.strip() else ""
            outcome = validate_and_normalize_domain(token)
            if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                found.add(outcome.normalized)
    return sorted(found)
