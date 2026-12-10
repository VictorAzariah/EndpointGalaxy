"""Endpoint collection (Wayback, CommonCrawl, OTX, URLScan, robots/sitemaps) and HTTP probing."""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import threading
import time
import xml.etree.ElementTree as ET
from collections import defaultdict
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote as url_quote, urljoin, urlparse

from .cli_tools import fetch_gau, fetch_gospider, fetch_hakrawler, fetch_katana, fetch_waybackurls
from .config import (
    COMMONCRAWL_FALLBACK_INDICES,
    HEAD_RETRY_TO_GET,
    IMAGE_VIDEO_EXTS,
    SENSITIVE_KEYWORDS,
    SENSITIVE_PATH_COMPONENTS,
)
from .utils import COLORS, DiagnosticLogger, http_request_with_retry
from .validation import extract_host, is_in_scope, normalize_url, validate_and_normalize_domain

_COMMONCRAWL_CACHE: Optional[List[str]] = None


def has_media_extension(url: str) -> bool:
    try:
        path = (urlparse(url).path or "").lower()
        return any(path.endswith(e) for e in IMAGE_VIDEO_EXTS)
    except Exception:
        return False


def looks_sensitive(url: str) -> Tuple[bool, str]:
    lower = (url or "").lower()
    for kw in SENSITIVE_KEYWORDS:
        if kw in lower:
            return True, f"keyword:{kw}"
    try:
        p = urlparse(lower if lower.startswith(("http://", "https://")) else ("http://" + lower))
        for comp in [c for c in p.path.split("/") if c]:
            for sk in SENSITIVE_PATH_COMPONENTS:
                if sk in comp:
                    return True, f"path_component:{sk}"
    except Exception:
        pass
    return False, ""


def scan_json_for_urls(obj, out: Set[str]) -> None:
    if isinstance(obj, str):
        if obj.startswith(("http://", "https://")):
            out.add(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            scan_json_for_urls(v, out)
    elif isinstance(obj, list):
        for e in obj:
            scan_json_for_urls(e, out)


def fetch_wayback_cdx(
    domain: str,
    *,
    timeout: float = 25.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Query Wayback Machine CDX API for archived URLs."""
    try:
        r = http_request_with_retry(
            "GET",
            "https://web.archive.org/cdx/search/cdx",
            params={
                "url": f"*.{domain}/*",
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
            },
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="wayback_cdx",
        )
        if not r or r.status_code != 200:
            return []
        data = r.json()
        if not isinstance(data, list):
            return []
        urls: List[str] = []
        for idx, item in enumerate(data):
            raw = item[0] if isinstance(item, list) and item else (item if isinstance(item, str) else "")
            if idx == 0 and raw == "original":
                continue
            norm = normalize_url(raw)
            if norm:
                urls.append(norm)
        return urls
    except Exception as exc:
        if logger:
            logger.debug(f"[wayback_cdx] error: {exc}")
        return []


def get_commoncrawl_indices(
    *,
    timeout: float = 10.0,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Discover latest CommonCrawl indices dynamically with safe fallback."""
    global _COMMONCRAWL_CACHE
    if _COMMONCRAWL_CACHE is not None:
        return _COMMONCRAWL_CACHE
    try:
        r = http_request_with_retry(
            "GET",
            "https://index.commoncrawl.org/collinfo.json",
            timeout=timeout,
            retries=1,
            logger=logger,
            source_name="CommonCrawl/collinfo",
        )
        if r and r.status_code == 200:
            data = r.json()
            if isinstance(data, list):
                ids = [entry.get("id") for entry in data if isinstance(entry, dict) and entry.get("id")]
                if ids:
                    _COMMONCRAWL_CACHE = ids[:5]
                    return _COMMONCRAWL_CACHE
    except Exception as exc:
        if logger:
            logger.debug(f"[CommonCrawl] collinfo lookup failed: {exc}")
    _COMMONCRAWL_CACHE = list(COMMONCRAWL_FALLBACK_INDICES)
    return _COMMONCRAWL_CACHE


def fetch_commoncrawl(
    domain: str,
    *,
    indices: Optional[Sequence[str]] = None,
    timeout: float = 25.0,
    retries: int = 1,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Fetch archived URLs from CommonCrawl indices."""
    urls: List[str] = []
    idx_list = list(indices) if indices is not None else get_commoncrawl_indices(logger=logger)
    for idx in idx_list:
        try:
            r = http_request_with_retry(
                "GET",
                f"https://index.commoncrawl.org/{idx}",
                params={"url": f"*.{domain}/*", "output": "json"},
                timeout=timeout,
                retries=retries,
                logger=logger,
                source_name=f"CommonCrawl/{idx}",
            )
            if not r or r.status_code != 200:
                continue
            for line in r.text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    j = json.loads(line)
                    orig = j.get("url") or j.get("original")
                    if orig:
                        norm = normalize_url(orig)
                        if norm:
                            urls.append(norm)
                except Exception:
                    continue
        except Exception:
            continue
    if not urls and logger:
        logger.detail("    [CommonCrawl] no results from configured indices", COLORS.Fore.YELLOW)
    return urls


def fetch_otx_full(
    domain: str,
    api_key: Optional[str],
    limit: int = 200,
    *,
    scope_root: Optional[str] = None,
    timeout: float = 20.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Fetch URLs from AlienVault OTX, prioritizing target-scope URLs before limiting."""
    raw_urls: Set[str] = set()
    headers = {"X-OTX-API-KEY": api_key} if api_key else {}
    target_scope = (scope_root or domain).lower()

    for ep in (
        f"https://otx.alienvault.com/api/v1/indicators/domain/{url_quote(domain)}/url_list",
        f"https://otx.alienvault.com/api/v1/indicators/domain/{url_quote(domain)}/general",
    ):
        try:
            r = http_request_with_retry(
                "GET",
                ep,
                headers=headers,
                timeout=timeout,
                retries=retries,
                logger=logger,
                source_name="OTX",
            )
            if not r or r.status_code != 200:
                continue
            scan_json_for_urls(r.json(), raw_urls)
            time.sleep(0.15)
        except Exception as exc:
            if logger:
                logger.debug(f"[OTX] error on {ep}: {exc}")

    scoped: List[str] = []
    other: List[str] = []
    for u in sorted(raw_urls):
        norm = normalize_url(u)
        if not norm:
            continue
        if is_in_scope(extract_host(norm), target_scope):
            scoped.append(norm)
        else:
            other.append(norm)
    combined = scoped + other
    return combined[: max(0, limit)]


def fetch_urlscan(
    domain: str,
    api_key: Optional[str],
    limit: int = 200,
    *,
    scope_root: Optional[str] = None,
    timeout: float = 25.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Fetch URLs from URLScan.io while avoiding urlscan.io internal link pollution."""
    raw_urls: Set[str] = set()
    headers = {"API-Key": api_key} if api_key else {}
    target_scope = (scope_root or domain).lower()
    try:
        r = http_request_with_retry(
            "GET",
            "https://urlscan.io/api/v1/search/",
            headers=headers,
            params={"q": f"domain:{domain}"},
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="URLScan",
        )
        if not r:
            return []
        if r.status_code == 401:
            print(COLORS.Fore.YELLOW + "    [urlscan] 401 — set URLSCAN_API_KEY")
            return []
        if r.status_code != 200:
            return []
        data = r.json()
        for item in (data or {}).get("results") or []:
            if not isinstance(item, dict):
                continue
            for u in ((item.get("page") or {}).get("url"), (item.get("task") or {}).get("url")):
                if u:
                    raw_urls.add(u)
    except Exception as exc:
        if logger:
            logger.debug(f"[URLScan] error: {exc}")

    scoped: List[str] = []
    other: List[str] = []
    for u in sorted(raw_urls):
        norm = normalize_url(u)
        if not norm:
            continue
        if is_in_scope(extract_host(norm), target_scope):
            scoped.append(norm)
        else:
            other.append(norm)
    return (scoped + other)[: max(0, limit)]


def fetch_sitemap(
    sitemap_url: str,
    *,
    timeout: float = 12.0,
    max_depth: int = 2,
    _visited: Optional[Set[str]] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Parse sitemap XML, supporting recursive <sitemapindex> up to max_depth."""
    visited = _visited if _visited is not None else set()
    if sitemap_url in visited or max_depth < 0 or len(visited) >= 25:
        return []
    visited.add(sitemap_url)

    try:
        r = http_request_with_retry(
            "GET",
            sitemap_url,
            timeout=timeout,
            retries=1,
            logger=logger,
            source_name="sitemap",
        )
        if not r or r.status_code != 200:
            return []
        root = ET.fromstring(r.content)
        urls: List[str] = []
        tag_name = root.tag.lower()
        is_index = tag_name.endswith("sitemapindex")
        for child in root.iter():
            if child.tag.lower().endswith("loc") and child.text:
                loc = child.text.strip()
                if not loc:
                    continue
                if is_index and max_depth > 0:
                    urls.extend(
                        fetch_sitemap(
                            loc,
                            timeout=timeout,
                            max_depth=max_depth - 1,
                            _visited=visited,
                            logger=logger,
                        )
                    )
                else:
                    norm = normalize_url(loc)
                    if norm:
                        urls.append(norm)
        return urls
    except Exception:
        return []


def fetch_robots_and_sitemaps(
    hosts: Iterable[str],
    *,
    scope_root: Optional[str] = None,
    timeout: float = 10.0,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Fetch robots.txt and referenced sitemaps strictly for valid, in-scope hosts."""
    found: List[str] = []
    visited_sitemaps: Set[str] = set()

    for raw_host in hosts:
        host = extract_host(raw_host)
        if not host or not validate_and_normalize_domain(host).is_valid:
            continue
        if scope_root and not is_in_scope(host, scope_root):
            continue

        for scheme in ("https", "http"):
            robots_url = f"{scheme}://{host}/robots.txt"
            try:
                r = http_request_with_retry(
                    "GET",
                    robots_url,
                    timeout=timeout,
                    retries=0,
                    logger=logger,
                    source_name="robots.txt",
                )
                if not r or r.status_code != 200:
                    continue
                for line in r.text.splitlines():
                    clean = line.split("#", 1)[0].strip()
                    if not clean:
                        continue
                    low = clean.lower()
                    if low.startswith("sitemap:"):
                        sm = clean.split(":", 1)[1].strip()
                        if sm and sm not in visited_sitemaps:
                            sm_host = extract_host(sm)
                            if not scope_root or is_in_scope(sm_host, scope_root):
                                found.extend(
                                    fetch_sitemap(
                                        sm,
                                        timeout=timeout,
                                        _visited=visited_sitemaps,
                                        logger=logger,
                                    )
                                )
                    elif low.startswith("disallow:"):
                        path = clean.split(":", 1)[1].strip()
                        if path and "*" not in path:
                            norm = normalize_url(urljoin(f"{scheme}://{host}", path))
                            if norm:
                                found.append(norm)
                found.append(robots_url)
                break  # prefer https if succeeded
            except Exception:
                continue
    return found


def collect_for_subdomain(
    sub: str,
    args,
    otx_key: Optional[str],
    urlscan_key: Optional[str],
    *,
    scope_root: Optional[str] = None,
    is_live_dns: bool = True,
    logger: Optional[DiagnosticLogger] = None,
) -> Tuple[Set[str], List[Tuple[str, str]], Dict[str, int]]:
    """Collect URLs for a single subdomain across crawlers, archives, and APIs."""
    collected: Set[str] = set()
    tool_counts: Dict[str, int] = defaultdict(int)
    root = (scope_root or sub).lower()
    timeout = float(getattr(args, "timeout", 12.0) or 12.0)
    retries = int(getattr(args, "retries", 2) or 2)

    if not getattr(args, "no_external_tools", False):
        crawler_jobs = [
            ("waybackurls", lambda: fetch_waybackurls(sub, logger=logger)),
            ("gau", lambda: fetch_gau(sub, logger=logger)),
        ]
        # Active live crawling makes sense only if DNS resolves
        if is_live_dns:
            crawler_jobs.extend([
                ("gospider", lambda: fetch_gospider(sub, logger=logger)),
                ("hakrawler", lambda: fetch_hakrawler(sub, logger=logger)),
                ("katana", lambda: fetch_katana(sub, logger=logger)),
            ])
        for name, fn in crawler_jobs:
            try:
                urls = fn()
                for u in urls:
                    norm = normalize_url(u)
                    if norm:
                        collected.add(norm)
                tool_counts[name] += len(urls)
            except Exception:
                pass

    api_jobs = [
        ("OTX", lambda: fetch_otx_full(sub, otx_key, getattr(args, "otx_limit", 200), scope_root=root, timeout=max(timeout, 15.0), retries=retries, logger=logger)),
        ("URLScan", lambda: fetch_urlscan(sub, urlscan_key, getattr(args, "urlscan_limit", 200), scope_root=root, timeout=max(timeout, 15.0), retries=retries, logger=logger)),
    ]
    if not getattr(args, "no_wayback", False):
        api_jobs.append(("wayback_cdx", lambda: fetch_wayback_cdx(sub, timeout=max(timeout, 20.0), retries=retries, logger=logger)))
    if not getattr(args, "no_commoncrawl", False):
        api_jobs.append(("CommonCrawl", lambda: fetch_commoncrawl(sub, timeout=max(timeout, 20.0), retries=min(retries, 1), logger=logger)))

    for name, fn in api_jobs:
        try:
            urls = fn()
            for u in urls:
                norm = normalize_url(u)
                if norm:
                    collected.add(norm)
            tool_counts[name] += len(urls)
        except Exception:
            pass

    if not getattr(args, "no_robots", False) and is_live_dns:
        try:
            candidate_hosts = {extract_host(u) for u in collected if u and is_in_scope(extract_host(u), root)}
            candidate_hosts.add(sub)
            rb = fetch_robots_and_sitemaps(candidate_hosts, scope_root=root, timeout=min(timeout, 10.0), logger=logger)
            for u in rb:
                norm = normalize_url(u)
                if norm:
                    collected.add(norm)
            tool_counts["robots_sitemaps"] += len(rb)
        except Exception:
            pass

    collected.discard("")

    sensitive: List[Tuple[str, str]] = []
    for u in sorted(collected):
        ok, why = looks_sensitive(u)
        if ok:
            sensitive.append((u, why))
    return collected, sensitive, dict(tool_counts)


async def _alive_single(url: str, client, sem: asyncio.Semaphore, timeout: float):
    async with sem:
        try:
            r = None
            try:
                r = await client.head(url, follow_redirects=True, timeout=timeout)
            except Exception:
                r = None
            if (r is None or r.status_code in (405, 501)) and HEAD_RETRY_TO_GET:
                r = await client.get(url, follow_redirects=True, timeout=timeout)
            return url, (r.status_code if r is not None else None)
        except Exception:
            return url, None


async def gather_alive(urls: Sequence[str], concurrency: int, timeout: float) -> List[Tuple[str, Optional[int]]]:
    import httpx

    sem = asyncio.Semaphore(max(1, concurrency))
    limits = httpx.Limits(max_keepalive_connections=max(1, concurrency), max_connections=max(2, concurrency * 2))
    out: List[Tuple[str, Optional[int]]] = []
    async with httpx.AsyncClient(verify=False, limits=limits) as client:
        tasks = [_alive_single(u, client, sem, timeout) for u in urls]
        for fut in asyncio.as_completed(tasks):
            try:
                out.append(await fut)
            except Exception:
                continue
    return out


async def check_domain_light(domain: str, client, sem: asyncio.Semaphore, timeout: float) -> Tuple[str, Optional[int]]:
    async with sem:
        for scheme in ("https://", "http://"):
            url = f"{scheme}{domain}/"
            try:
                r = None
                try:
                    r = await client.head(url, follow_redirects=True, timeout=timeout)
                except Exception:
                    r = None
                if (r is None or r.status_code in (405, 501)) and HEAD_RETRY_TO_GET:
                    r = await client.get(url, follow_redirects=True, timeout=timeout)
                if r is not None:
                    return domain, r.status_code
            except Exception:
                continue
        return domain, None


async def gather_domains(domains: Sequence[str], concurrency: int, timeout: float) -> List[Tuple[str, Optional[int]]]:
    import httpx

    sem = asyncio.Semaphore(max(1, concurrency))
    limits = httpx.Limits(max_keepalive_connections=max(1, concurrency), max_connections=max(2, concurrency * 2))
    results: List[Tuple[str, Optional[int]]] = []
    async with httpx.AsyncClient(verify=False, limits=limits) as client:
        tasks = [check_domain_light(d, client, sem, timeout) for d in domains]
        for fut in asyncio.as_completed(tasks):
            try:
                results.append(await fut)
            except Exception:
                continue
    return results


def probe_sensitive_urls(
    to_probe: Sequence[Tuple[str, str]],
    *,
    threads: int = 10,
    timeout: float = 8.0,
    quiet: bool = False,
) -> Dict[str, Optional[int]]:
    """Probe sensitive endpoint URLs concurrently using a shared httpx client."""
    import httpx

    if not to_probe:
        return {}

    max_workers = min(10, max(2, threads))
    probed: Dict[str, Optional[int]] = {}
    lock = threading.Lock()
    done = [0]
    total = len(to_probe)
    thread_local = threading.local()
    clients: List[httpx.Client] = []
    clients_lock = threading.Lock()

    def _get_client() -> httpx.Client:
        c = getattr(thread_local, "client", None)
        if c is None:
            c = httpx.Client(verify=False, timeout=timeout, follow_redirects=True)
            thread_local.client = c
            with clients_lock:
                clients.append(c)
        return c

    def _probe_one(u: str) -> Optional[int]:
        client = _get_client()
        try:
            r = None
            try:
                r = client.head(u)
            except Exception:
                r = None
            if r is None or r.status_code in (405, 501):
                try:
                    r = client.get(u)
                except Exception:
                    r = None
            return r.status_code if r is not None else None
        except Exception:
            return None

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            fmap = {pool.submit(_probe_one, u): u for u, _ in to_probe}
            for fut in concurrent.futures.as_completed(fmap):
                u = fmap[fut]
                try:
                    probed[u] = fut.result()
                except Exception:
                    probed[u] = None
                with lock:
                    done[0] += 1
                    if not quiet:
                        print(f"\r    [{done[0]}/{total}]", end="", flush=True)
            if not quiet:
                print("")
    finally:
        for c in clients:
            try:
                c.close()
            except Exception:
                pass
    return probed
