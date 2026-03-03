#!/usr/bin/env python3
# EndpointGalaxy v3.0 - Updated with --mode and ASN subdomain discovery + tool fixes
from __future__ import annotations
import argparse
import asyncio
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import datetime, timezone
from typing import List, Set, Tuple, Dict, Optional
from urllib.parse import urlparse, urljoin, urlunparse
import httpx
import tldextract
import concurrent.futures, threading, time as _time

# color output
try:
    from colorama import Fore, Style, init as color_init
    color_init(autoreset=True)
except Exception:
    class _C:
        def __getattr__(self, n): return ""
    Fore = Style = _C()

# Banner
print(r"""
███████╗███╗░░██╗██████╗░██████╗░░█████╗░██╗███╗░░██╗████████╗░██████╗░░█████╗░██╗░░░░░░█████╗░██╗░░██╗██╗░░░██╗
██╔════╝████╗░██║██╔══██╗██╔══██╗██╔══██╗██║████╗░██║╚══██╔══╝██╔════╝░██╔══██╗██║░░░░░██╔══██╗╚██╗██╔╝╚██╗░██╔╝
█████╗░░██╔██╗██║██║░░██║██████╔╝██║░░██║██║██╔██╗██║░░░██║░░░██║░░██╗░███████║██║░░░░░███████║░╚███╔╝░░╚████╔╝░
██╔══╝░░██║╚████║██║░░██║██╔═══╝░██║░░██║██║██║╚████║░░░██║░░░██║░░╚██╗██╔══██║██║░░░░░██╔══██║░██╔██╗░░░╚██╔╝░░
███████╗██║░╚███║██████╔╝██║░░░░░╚█████╔╝██║██║░╚███║░░░██║░░░╚██████╔╝██║░░██║███████╗██║░░██║██╔╝╚██╗░░░██║░░░
╚══════╝╚═╝░░╚══╝╚═════╝░╚═╝░░░░░░╚════╝░╚═╝╚═╝░░╚══╝░░░╚═╝░░░░╚═════╝░╚═╝░░╚═╝╚══════╝╚═╝░░╚═╝╚═╝░░╚═╝░░░╚═╝░░░
                                          EndpointGalaxy v3.0
""")

# ----------------- Config -----------------
THREADS_DEFAULT = 20
DOMAIN_CONCURRENCY_DEFAULT = 10
HTTP_TIMEOUT_DEFAULT = 12.0
HEAD_RETRY_TO_GET = True

IMAGE_VIDEO_EXTS = {
    '.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.ico',
    '.bmp', '.tiff', '.tif', '.avif', '.css', '.woff', '.woff2', '.ttf', '.jfif',
    '.mp4', '.mov', '.avi', '.mkv', '.webm', '.flv', '.wmv', '.mpeg', '.mpg', '.3gp'
}

COMMONCRAWL_INDICES = [
    "CC-MAIN-2023-14-index",
    "CC-MAIN-2022-05-index",
    "CC-MAIN-2021-10-index",
    "CC-MAIN-2020-24-index",
    "CC-MAIN-2019-47-index",
]

IPINFO_TOKEN = os.getenv("IPINFO_TOKEN", "")

# ----------------- Helpers -----------------
def run_subprocess_capture(cmd_list: List[str], input_text: Optional[str] = None, timeout: int = 60) -> str:
    try:
        result = subprocess.run(
            cmd_list,
            input=input_text,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout
        )
        if result.returncode != 0:
            print(Fore.YELLOW + f"[debug] {' '.join(cmd_list)} exited {result.returncode}: {(result.stderr or '')[:300]}")
        elif result.stderr:
            print(Fore.YELLOW + f"[debug] {' '.join(cmd_list)} stderr: {(result.stderr or '')[:300]}")
        return result.stdout or ""
    except subprocess.TimeoutExpired as e:
        print(Fore.RED + f"[debug] {' '.join(cmd_list)} timed out after {timeout}s")
        if hasattr(e, "stdout") and e.stdout:
            return e.stdout
        return ""
    except FileNotFoundError:
        print(Fore.YELLOW + f"[debug] command not found: {cmd_list[0]}")
        return ""
    except Exception as e:
        print(Fore.RED + f"[debug] running {' '.join(cmd_list)} failed: {e}")
        return ""

def _try_cli_fetch(cmd: List[str], input_text: Optional[str] = None, retries: int = 2, delay: float = 0.6, timeout: int = 60) -> str:
    for i in range(retries):
        out = run_subprocess_capture(cmd, input_text=input_text, timeout=timeout)
        if out and out.strip():
            return out
        if i + 1 < retries:
            _time.sleep(delay)
    return ""

def normalize_url(url: str) -> str:
    url = (url or "").strip()
    if not url:
        return ""
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9+\-.]*://', url):
        url = "http://" + url
    try:
        p = urlparse(url)
        normalized = urlunparse((p.scheme or "http", p.netloc, p.path or "/", p.params, p.query or "", ""))
        if normalized.endswith("/") and (p.path not in ("", "/")):
            normalized = normalized.rstrip("/")
        return normalized
    except Exception:
        return url

def extract_host(url: str) -> str:
    try:
        if not re.match(r'^[a-zA-Z][a-zA-Z0-9+\-.]*://', url):
            url = "http://" + url
        p = urlparse(url)
        host = p.netloc.lower()
        host = re.sub(r':(80|443)$', '', host)
        return host
    except Exception:
        te = tldextract.extract(url)
        if te.registered_domain:
            return te.registered_domain
        return url.lower()

_HOSTNAME_RX = re.compile(r"^(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", flags=re.I)

def is_valid_hostname(h: str) -> bool:
    if not h or not isinstance(h, str):
        return False
    h = h.strip().lower()
    if h.startswith("http://") or h.startswith("https://"):
        try:
            h = urlparse(h).netloc
        except Exception:
            return False
    h = h.split(":")[0].rstrip("/")
    if _HOSTNAME_RX.match(h):
        te = tldextract.extract(h)
        if te.registered_domain:
            return True
        return False
    return False

def write_lines(path: str, lines: List[str]):
    with open(path, "w", encoding="utf-8") as fh:
        for l in lines:
            fh.write(l.rstrip() + "\n")

def has_media_extension(url: str) -> bool:
    try:
        p = urlparse(url)
        path = (p.path or "").lower()
        for ext in IMAGE_VIDEO_EXTS:
            if path.endswith(ext):
                return True
        q = (p.query or "").lower()
        for ext in IMAGE_VIDEO_EXTS:
            if ext in q:
                return True
    except Exception:
        pass
    return False

# ─── FIX: filter lines from any tool to only valid URL lines ───────────────────
def _filter_url_lines(raw_lines: List[str]) -> List[str]:
    """
    Keep only lines that look like URLs (start with http:// or https://).
    This strips noise like hakrawler's libpostal init messages which some
    versions emit to stdout instead of stderr.
    """
    out = []
    for line in raw_lines:
        line = line.strip()
        if line.startswith("http://") or line.startswith("https://"):
            out.append(line)
    return out

# ----------------- CLI tool wrappers -----------------
def fetch_waybackurls(domain: str) -> List[str]:
    if shutil.which("waybackurls") is None:
        return []
    out = _try_cli_fetch(["waybackurls"], input_text=domain + "\n")
    return _filter_url_lines(out.splitlines())

def fetch_gau(domain: str) -> List[str]:
    primary = "getallurls"
    fallback = "gau"
    cmd = None
    tool_name = None
    if shutil.which(primary):
        cmd = [primary, "-subs", domain]
        tool_name = primary
    elif shutil.which(fallback):
        cmd = [fallback, domain]
        tool_name = fallback
    else:
        print(Fore.YELLOW + f"[getallurls] neither '{primary}' nor '{fallback}' found in PATH")
        return []
    out = _try_cli_fetch(cmd, retries=2, delay=0.8, timeout=90)
    if not out or not out.strip():
        print(Fore.YELLOW + f"[{tool_name}] no output for {domain}")
        return []
    urls = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("http://") or line.startswith("https://"):
            urls.append(normalize_url(line))
        else:
            if "." in line and " " not in line:
                urls.append(normalize_url("http://" + line))
            else:
                continue
    print(Fore.CYAN + f"[{tool_name}] collected {len(urls)} URLs")
    return urls

def fetch_gospider(domain_or_url: str) -> List[str]:
    if shutil.which("gospider") is None:
        return []
    results: Set[str] = set()
    url_rx = re.compile(r"https?://[^\s'\"<>]+", flags=re.I)
    for scheme in ("https://", "http://"):
        target = domain_or_url if domain_or_url.startswith("http") else (scheme + domain_or_url.rstrip("/"))
        if not target.endswith("/"):
            target = target + "/"
        outdir = None
        try:
            outdir = tempfile.mkdtemp(prefix="gospider_out_")
            cmd = [
                "gospider",
                "-s", target,
                "-o", outdir,
                "-c", "10",
                "-d", "1",
                "--other-source",
                "--include-subs"
            ]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            except subprocess.TimeoutExpired:
                print(Fore.RED + f"[debug] gospider {target} timed out after 60s")
                continue
            if proc.returncode != 0:
                print(Fore.YELLOW + f"[debug] gospider returned {proc.returncode}: {proc.stderr.strip()[:300]}")
            for root, _, files in os.walk(outdir):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    try:
                        with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                            data = fh.read()
                        for m in url_rx.findall(data):
                            results.add(normalize_url(m))
                    except Exception:
                        continue
        except FileNotFoundError:
            print(Fore.YELLOW + "[debug] gospider binary not found")
            break
        except Exception as e:
            print(Fore.YELLOW + f"[debug] gospider run error: {e}")
        finally:
            try:
                if outdir and os.path.isdir(outdir):
                    shutil.rmtree(outdir)
            except Exception:
                pass
    return sorted(results)

def fetch_hakrawler(domain: str) -> List[str]:
    """
    Safe hakrawler wrapper.
    FIX: libpostal init messages ('libpostal data file up to date' etc.) are emitted
    to stdout by some hakrawler builds instead of stderr, polluting output files.
    We now filter the raw output so only lines starting with http:// or https://
    are returned — discarding all non-URL noise unconditionally.
    """
    if shutil.which("hakrawler") is None:
        return []

    host = domain.strip() if isinstance(domain, str) else ""
    if host.startswith("http://") or host.startswith("https://"):
        host = urlparse(host).netloc

    if not is_valid_hostname(host):
        print(Fore.YELLOW + f"[hakrawler] skipping invalid host: {repr(domain)}")
        return []

    cmd = ["hakrawler", "-subs", "-d", "2", "-insecure"]

    def _run_hakrawler(url_input: str, timeout_sec: int = 60) -> List[str]:
        try:
            proc = subprocess.run(
                cmd,
                input=url_input,
                capture_output=True,
                text=True,
                timeout=timeout_sec
            )
            if proc.stderr and proc.stderr.strip():
                print(Fore.YELLOW + f"[debug] hakrawler stderr: {proc.stderr.strip()[:400]}")
            raw_lines = (proc.stdout or "").splitlines()
            # ── KEY FIX: keep ONLY lines that are valid URLs ──────────────────
            return _filter_url_lines(raw_lines)
        except subprocess.TimeoutExpired:
            print(Fore.RED + f"[debug] hakrawler {host} timed out after {timeout_sec}s")
            return []
        except Exception as e:
            print(Fore.YELLOW + f"[debug] hakrawler error for {host}: {e}")
            return []

    # Try HTTPS first
    results = _run_hakrawler(f"https://{host}\n", timeout_sec=60)
    if results:
        return results

    # Fallback to HTTP
    results = _run_hakrawler(f"http://{host}\n", timeout_sec=45)
    return results

def fetch_katana(domain_or_url: str) -> List[str]:
    if shutil.which("katana") is None:
        return []
    target = domain_or_url if domain_or_url.startswith("http") else ("https://" + domain_or_url)
    out = _try_cli_fetch(["katana", "-u", target, "-d", "2", "-silent"], timeout=60)
    return _filter_url_lines(out.splitlines())

def fetch_assetfinder(domain: str) -> List[str]:
    if shutil.which("assetfinder") is None:
        return []
    out = _try_cli_fetch(["assetfinder", domain], timeout=60)
    return [l.strip() for l in out.splitlines() if l.strip()]

def fetch_subfinder(domain: str) -> List[str]:
    if shutil.which("subfinder") is None:
        return []
    out = _try_cli_fetch(["subfinder", "-d", domain, "-silent"], timeout=60)
    return [l.strip() for l in out.splitlines() if l.strip()]

# ----------------- Amass (tuned) -----------------
def fetch_amass_passive(domain: str) -> List[str]:
    if shutil.which("amass") is None:
        return []
    cmd = ["amass", "enum", "-passive", "-norecursive", "-timeout", "120", "-silent", "-d", domain]
    out = _try_cli_fetch(cmd, retries=2, delay=1.0, timeout=120)
    return [l.strip() for l in out.splitlines() if l.strip()]

def fetch_amass_active(domain: str) -> List[str]:
    if shutil.which("amass") is None:
        return []
    cmd = ["amass", "enum", "-active", "-timeout", "120", "-max-dns-queries", "500", "-silent", "-d", domain]
    out = _try_cli_fetch(cmd, retries=1, delay=1.0, timeout=120)
    return [l.strip() for l in out.splitlines() if l.strip()]

# ----------------- Passive public sources -----------------
def fetch_crtsh(domain: str) -> List[str]:
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        r = httpx.get(url, timeout=15)
        if r.status_code != 200:
            return []
        hosts = []
        for entry in r.json():
            nv = entry.get("name_value") or ""
            for n in nv.splitlines():
                n = n.replace("*.", "").strip()
                if n:
                    hosts.append(n)
        return hosts
    except Exception:
        return []

def fetch_wayback_cdx(domain: str) -> List[str]:
    cdx_url = f"http://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original&collapse=urlkey"
    try:
        r = httpx.get(cdx_url, timeout=20)
        if r.status_code != 200:
            return []
        data = r.json()
        urls = []
        for item in data:
            if isinstance(item, list) and item:
                urls.append(item[0])
            elif isinstance(item, str):
                urls.append(item)
        return urls
    except Exception:
        return []

def fetch_commoncrawl(domain: str) -> List[str]:
    urls = []
    for idx in COMMONCRAWL_INDICES:
        base = f"https://index.commoncrawl.org/{idx}?url=*.{domain}/*&output=json"
        try:
            r = httpx.get(base, timeout=25)
            if r.status_code != 200:
                continue
            for line in r.text.splitlines():
                if not line.strip():
                    continue
                try:
                    j = json.loads(line)
                    orig = j.get("url") or j.get("original")
                    if orig:
                        urls.append(orig)
                except Exception:
                    continue
        except Exception:
            continue
    if not urls:
        print(Fore.YELLOW + "[CommonCrawl] no results from configured indices (this can happen)")
    return urls

def fetch_sitemap(sitemap_url: str, timeout: float = 12.0) -> List[str]:
    urls = []
    try:
        r = httpx.get(sitemap_url, timeout=timeout, follow_redirects=True)
        if r.status_code != 200:
            return urls
        content = r.content
        try:
            root = ET.fromstring(content)
        except ET.ParseError:
            return urls
        for child in root.iter():
            tag = child.tag.lower()
            if tag.endswith("loc") and child.text:
                urls.append(child.text.strip())
        return urls
    except Exception:
        return []

def fetch_robots_and_sitemaps(hosts: Set[str], timeout: float = 10.0) -> List[str]:
    found = []
    for host in hosts:
        base_host = host if host.startswith("http") else "http://" + host
        parsed = urlparse(base_host)
        base_https = f"https://{parsed.netloc}"
        base_http = f"http://{parsed.netloc}"
        candidates = [base_https, base_http]
        visited = set()
        for base in candidates:
            robots_url = urljoin(base, "/robots.txt")
            try:
                r = httpx.get(robots_url, timeout=timeout, follow_redirects=True)
                if r.status_code != 200:
                    continue
                txt = r.text
                for line in txt.splitlines():
                    l = line.strip()
                    if not l:
                        continue
                    if l.lower().startswith("sitemap:"):
                        sm = l.split(":", 1)[1].strip()
                        if sm and sm not in visited:
                            visited.add(sm)
                            found += fetch_sitemap(sm)
                    if l.lower().startswith("disallow:"):
                        path = l.split(":", 1)[1].strip()
                        if path:
                            found.append(urljoin(base, path))
                found.append(robots_url)
            except Exception:
                continue
    return found

# ----------------- OTX & URLScan -----------------
def scan_json_for_urls(obj, out_set: Set[str]):
    if isinstance(obj, str):
        if obj.startswith('http://') or obj.startswith('https://'):
            out_set.add(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            scan_json_for_urls(v, out_set)
    elif isinstance(obj, list):
        for e in obj:
            scan_json_for_urls(e, out_set)

def fetch_otx_full(domain: str, api_key: Optional[str], limit: int = 200) -> List[str]:
    urls: Set[str] = set()
    headers = {}
    if api_key:
        headers['X-OTX-API-KEY'] = api_key
    endpoints = [
        f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list",
        f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general",
    ]
    for ep in endpoints:
        try:
            r = httpx.get(ep, headers=headers, timeout=20)
            if r.status_code == 429:
                time.sleep(2)
                continue
            if r.status_code != 200:
                continue
            data = r.json()
            scan_json_for_urls(data, urls)
            if isinstance(data, dict):
                for k in ('url_list', 'urls', 'references', 'data'):
                    if data.get(k):
                        scan_json_for_urls(data.get(k), urls)
            time.sleep(0.2)
        except Exception:
            continue
        if len(urls) >= limit:
            break
    if api_key and len(urls) < limit:
        try:
            pulses_ep = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/pulses"
            r = httpx.get(pulses_ep, headers=headers, timeout=20)
            if r.status_code == 200:
                scan_json_for_urls(r.json(), urls)
        except Exception:
            pass
    out = list(urls)[:max(0, limit)]
    return [normalize_url(u) for u in out]

def fetch_urlscan(domain: str, api_key: Optional[str], limit: int = 200) -> List[str]:
    urls = set()
    base = "https://urlscan.io/api/v1/search/"
    headers = {}
    if api_key:
        headers['API-Key'] = api_key
    params = {'q': f'domain:{domain}'}
    try:
        r = httpx.get(base, headers=headers, params=params, timeout=25)
        if r.status_code == 401:
            print(Fore.YELLOW + "[urlscan] 401 Unauthorized — set URLSCAN_API_KEY environment variable or provide --urlscan-key")
            return []
        if r.status_code != 200:
            print(Fore.YELLOW + f"[debug] urlscan status {r.status_code}")
            return []
        data = r.json()
        for item in data.get('results', []):
            page = item.get('page') or {}
            task = item.get('task') or {}
            u = page.get('url') or task.get('url')
            if u:
                urls.add(u)
            scan_json_for_urls(item, urls)
            if len(urls) >= limit:
                break
    except Exception as e:
        print(Fore.YELLOW + f"[debug] urlscan error: {e}")
        pass
    return [normalize_url(u) for u in list(urls)[:max(0, limit)]]

# ----------------- Alive helpers -----------------
async def _alive_single(url: str, client: httpx.AsyncClient, sem: asyncio.Semaphore, timeout: float):
    async with sem:
        try:
            try:
                r = await client.head(url, follow_redirects=True, timeout=timeout)
            except Exception:
                if HEAD_RETRY_TO_GET:
                    r = await client.get(url, follow_redirects=True, timeout=timeout)
                else:
                    return url, None
            return url, r.status_code
        except Exception:
            return url, None

async def gather_alive(urls: List[str], concurrency: int, timeout: float):
    sem = asyncio.Semaphore(concurrency)
    limits = httpx.Limits(max_keepalive_connections=concurrency, max_connections=concurrency*2)
    out = []
    async with httpx.AsyncClient(verify=False, limits=limits) as client:
        tasks = [_alive_single(u, client, sem, timeout) for u in urls]
        for f in asyncio.as_completed(tasks):
            try:
                res = await f
                out.append(res)
            except Exception:
                continue
    return out

async def check_domain_light(domain: str, client: httpx.AsyncClient, semaphore: asyncio.Semaphore, timeout: float):
    async with semaphore:
        schemes = ['https://', 'http://']
        for scheme in schemes:
            url = scheme + domain + '/'
            try:
                try:
                    r = await client.head(url, follow_redirects=True, timeout=timeout)
                except Exception:
                    if HEAD_RETRY_TO_GET:
                        r = await client.get(url, follow_redirects=True, timeout=timeout)
                    else:
                        r = None
                if r is not None:
                    return domain, r.status_code
            except Exception:
                continue
        return domain, None

async def gather_domains(domains: List[str], concurrency: int, timeout: float):
    sem = asyncio.Semaphore(concurrency)
    limits = httpx.Limits(max_keepalive_connections=concurrency, max_connections=concurrency*2)
    results = []
    async with httpx.AsyncClient(verify=False, limits=limits) as client:
        tasks = [check_domain_light(d, client, sem, timeout) for d in domains]
        for f in asyncio.as_completed(tasks):
            try:
                r = await f
                results.append(r)
            except Exception:
                continue
    return results

# ----------------- Sensitive detection -----------------
SENSITIVE_KEYWORDS = [
    '.env', 'wp-config', 'config.php', '.git', 'id_rsa', 'web.config', 'backup', '.sql', '.zip', 'pass', 'cred',
    'credentials', 'password', 'passwd', 'shadow', '.htpasswd', 'docker-compose.yml', 'kubeconfig', 'api', 'user'
]
SENSITIVE_PATH_COMPONENTS = [
    'admin', 'login', 'config', 'backup', 'db', '.git', '.env', 'wp-admin', 'auth', 'token', 'user', 'database'
]

def looks_sensitive(url: str) -> Tuple[bool, str]:
    lower = url.lower()
    for kw in SENSITIVE_KEYWORDS:
        if kw in lower:
            return True, f"keyword:{kw}"
    try:
        p = urlparse(lower if lower.startswith("http") else ("http://" + lower))
        comps = [c for c in p.path.split("/") if c]
        for comp in comps:
            for sk in SENSITIVE_PATH_COMPONENTS:
                if sk in comp:
                    return True, f"path_component:{sk}"
    except Exception:
        pass
    return False, ""

# ----------------- Collector (per subdomain; returns data only) -----------------
def collect_for_subdomain(sub: str, args, otx_key, urlscan_key) -> Tuple[Set[str], List[Tuple[str,str]], Dict[str,int]]:
    collected: Set[str] = set()
    tool_counts: Dict[str,int] = defaultdict(int)

    if not getattr(args, "no_external_tools", False):
        if shutil.which("waybackurls"):
            try:
                wb = fetch_waybackurls(sub)
                for u in wb: collected.add(normalize_url(u))
                tool_counts['waybackurls'] += len(wb)
            except Exception:
                pass
        if shutil.which("getallurls") or shutil.which("gau"):
            try:
                g = fetch_gau(sub)
                for u in g: collected.add(normalize_url(u))
                tool_counts['getallurls'] += len(g)
            except Exception:
                pass
        if shutil.which("gospider"):
            try:
                gsp = fetch_gospider(sub)
                for u in gsp: collected.add(normalize_url(u))
                tool_counts['gospider'] += len(gsp)
            except Exception:
                pass
        if shutil.which("hakrawler"):
            try:
                hak = fetch_hakrawler(sub)
                for u in hak: collected.add(normalize_url(u))
                tool_counts['hakrawler'] += len(hak)
            except Exception:
                pass
        if shutil.which("katana"):
            try:
                kat = fetch_katana(sub)
                for u in kat: collected.add(normalize_url(u))
                tool_counts['katana'] += len(kat)
            except Exception:
                pass

    try:
        otx_urls = fetch_otx_full(sub, otx_key, limit=args.otx_limit)
        for u in otx_urls: collected.add(normalize_url(u))
        tool_counts['OTX'] += len(otx_urls)
    except Exception:
        pass
    try:
        urlscan_urls = fetch_urlscan(sub, urlscan_key, limit=args.urlscan_limit)
        for u in urlscan_urls: collected.add(normalize_url(u))
        tool_counts['URLScan'] += len(urlscan_urls)
    except Exception:
        pass

    try:
        for h in fetch_crtsh(sub):
            if h:
                collected.add(normalize_url("http://" + h))
    except Exception:
        pass

    try:
        wb_cdx = fetch_wayback_cdx(sub)
        for u in wb_cdx:
            if u: collected.add(normalize_url(u))
        tool_counts['wayback_cdx'] += len(wb_cdx)
    except Exception:
        pass
    try:
        cc = fetch_commoncrawl(sub)
        for u in cc:
            if u: collected.add(normalize_url(u))
        tool_counts['CommonCrawl'] += len(cc)
    except Exception:
        pass

    try:
        hosts = {extract_host(u) for u in collected if u}
        robots_urls = fetch_robots_and_sitemaps(hosts, timeout=args.timeout)
        for u in robots_urls:
            if u: collected.add(normalize_url(u))
        tool_counts['robots_sitemaps'] += len(robots_urls)
    except Exception:
        pass

    collected.discard("")

    sensitive_entries: List[Tuple[str,str]] = []
    for u in sorted(collected):
        ok, why = looks_sensitive(u)
        if ok:
            sensitive_entries.append((u, why))

    return collected, sensitive_entries, dict(tool_counts)

# ----------------- ASN helpers -----------------
def resolve_host_to_ips(host: str) -> List[str]:
    ips = set()
    try:
        for res in socket.getaddrinfo(host, None):
            ip = res[4][0]
            if ":" not in ip:
                ips.add(ip)
    except Exception:
        pass
    return list(ips)

ASN_RE = re.compile(r"AS(\d+)", flags=re.I)

def get_asns_from_ips(ips: List[str]) -> Set[str]:
    asns = set()
    headers = {}
    if IPINFO_TOKEN:
        headers['Authorization'] = f"Bearer {IPINFO_TOKEN}"
    for ip in ips:
        try:
            r = httpx.get(f"https://ipinfo.io/{ip}/json", headers=headers, timeout=8)
            if r.status_code != 200:
                continue
            j = r.json()
            org = j.get("org") or j.get("asn") or ""
            m = ASN_RE.search(org)
            if m:
                asns.add("AS" + m.group(1))
        except Exception:
            continue
    return asns

def amass_enum_for_asn(asn: str, domain: str) -> List[str]:
    found = set()
    if shutil.which("amass") is None:
        return []
    cmd1 = ["amass", "enum", "-passive", "-norecursive", "-asn", asn, "-d", domain]
    out1 = _try_cli_fetch(cmd1, retries=1, delay=0.5, timeout=90)
    for l in out1.splitlines():
        l = l.strip()
        if l:
            found.add(l)
    cmd2 = ["amass", "intel", "-asn", asn]
    out2 = _try_cli_fetch(cmd2, retries=1, delay=0.5, timeout=90)
    for l in out2.splitlines():
        l = l.strip()
        if l and "." in l and " " not in l:
            found.add(l)
    return sorted(found)

# ----------------- Subdomain normalization helper -----------------
def normalize_subdomain_set(raw: Set[str], domain: str) -> Set[str]:
    normalized: Set[str] = set()
    bad_count = 0
    for s in raw:
        if isinstance(s, bytes):
            try:
                s = s.decode("utf-8", errors="ignore")
            except Exception:
                s = str(s)
        try:
            s = (s or "").strip()
        except Exception:
            s = str(s)
        if not s:
            bad_count += 1
            continue
        if s.startswith("http://") or s.startswith("https://"):
            try:
                s = urlparse(s).netloc
            except Exception:
                pass
        s = s.split(":")[0].lower().rstrip("/")
        if is_valid_hostname(s):
            normalized.add(s)
        else:
            bad_count += 1

    normalized.add(domain.lower().strip())

    if bad_count:
        print(Fore.YELLOW + f"[subdomains] filtered out {bad_count} invalid entries before processing")

    return normalized

# ----------------- Main -----------------
def main():
    parser = argparse.ArgumentParser(description="EndpointGalaxy - multi-source endpoint collector")
    parser.add_argument("domain", help="target domain (example.com)")
    parser.add_argument("--mode", choices=["subdomains", "endpoints", "both"], default="both",
                        help="what to run: subdomains, endpoints, or both")
    parser.add_argument("--alive", action="store_true", help="enable heavy endpoint alive checking")
    parser.add_argument("--threads", type=int, default=THREADS_DEFAULT, help="concurrency for probes")
    parser.add_argument("--domain-concurrency", type=int, default=DOMAIN_CONCURRENCY_DEFAULT,
                        help="concurrency for domain checks")
    parser.add_argument("--timeout", type=float, default=HTTP_TIMEOUT_DEFAULT, help="http timeout seconds")
    parser.add_argument("--no-external-tools", action="store_true", help="skip invoking local tools")
    parser.add_argument("--no-amass-passive", action="store_true", help="skip amass passive")
    parser.add_argument("--no-amass-active", action="store_true", help="skip amass active")
    parser.add_argument("--no-assetfinder", action="store_true", help="skip assetfinder")
    parser.add_argument("--no-subfinder", action="store_true", help="skip subfinder")
    parser.add_argument("--http-crawl", action="store_true", help="enable http crawl (disabled by default)")
    parser.add_argument("--no-gf", action="store_true", help="disable gf-style heuristics")
    parser.add_argument("--otx-key", help="OTX API key (or set OTX_API_KEY env var)")
    parser.add_argument("--urlscan-key", help="URLScan API key (or set URLSCAN_API_KEY env var)")
    parser.add_argument("--otx-limit", type=int, default=200, help="max URLs to retrieve from OTX")
    parser.add_argument("--urlscan-limit", type=int, default=200, help="max URLs to retrieve from URLScan")
    args = parser.parse_args()

    otx_key = args.otx_key or os.getenv("OTX_API_KEY")
    urlscan_key = args.urlscan_key or os.getenv("URLSCAN_API_KEY")

    domain = args.domain.strip().lower()
    base_out = os.path.abspath(domain)
    os.makedirs(base_out, exist_ok=True)

    print(Fore.GREEN + f"[+] Starting EndpointGalaxy for {domain} at {datetime.now(timezone.utc).isoformat()}")

    do_subdomains = args.mode in ("subdomains", "both")
    do_endpoints = args.mode in ("endpoints", "both")

    subdomains: Set[str] = set()
    subdomains.add(domain)

    if do_subdomains:
        if not args.no_amass_passive:
            print(Fore.CYAN + "[-] running amass passive (fast mode if installed)...")
            try:
                passive = fetch_amass_passive(domain)
                for s in passive:
                    subdomains.add(s.lower())
                print(Fore.CYAN + f"    amass passive found {len(passive)}")
            except Exception as e:
                print(Fore.YELLOW + f"    amass passive error: {e}")
        else:
            print(Fore.YELLOW + "[-] skipping amass passive")

        if not args.no_amass_active:
            print(Fore.CYAN + "[-] running amass active (tuned; may be slower)...")
            try:
                active = fetch_amass_active(domain)
                for s in active:
                    subdomains.add(s.lower())
                print(Fore.CYAN + f"    amass active found {len(active)}")
            except Exception as e:
                print(Fore.YELLOW + f"    amass active error: {e}")
        else:
            print(Fore.YELLOW + "[-] skipping amass active")

        if not args.no_assetfinder:
            print(Fore.CYAN + "[-] running assetfinder (if installed)...")
            try:
                af = fetch_assetfinder(domain)
                for s in af: subdomains.add(s.lower())
                print(Fore.CYAN + f"    assetfinder found {len(af)}")
            except Exception:
                print(Fore.YELLOW + "    assetfinder failed")
        else:
            print(Fore.YELLOW + "    skipping assetfinder")

        if not args.no_subfinder:
            print(Fore.CYAN + "[-] running subfinder (if installed)...")
            try:
                sf = fetch_subfinder(domain)
                for s in sf: subdomains.add(s.lower())
                print(Fore.CYAN + f"    subfinder found {len(sf)}")
            except Exception:
                print(Fore.YELLOW + "    subfinder failed")
        else:
            print(Fore.YELLOW + "    skipping subfinder")

        try:
            crt = fetch_crtsh(domain)
            for s in crt:
                if s:
                    subdomains.add(s.lower())
            print(Fore.CYAN + f"[-] crt.sh returned {len(crt)} entries")
        except Exception:
            pass

        subdomains = normalize_subdomain_set(subdomains, domain)

        print(Fore.CYAN + "[*] Performing ASN enrichment for subdomain discovery (best-effort)...")
        all_ips: Set[str] = set()
        for host in sorted(subdomains):
            try:
                ips = resolve_host_to_ips(host)
                for ip in ips:
                    all_ips.add(ip)
            except Exception:
                continue
        if all_ips:
            print(Fore.CYAN + f"    resolved {len(all_ips)} IPs from discovered hosts; querying ipinfo for ASN(s)...")
            asns = get_asns_from_ips(list(all_ips))
            if asns:
                print(Fore.CYAN + f"    discovered ASNs: {', '.join(sorted(asns))}")
                for asn in sorted(asns):
                    print(Fore.CYAN + f"    attempting amass ASN enumeration for {asn} (best-effort)...")
                    found_hosts = amass_enum_for_asn(asn, domain)
                    if found_hosts:
                        print(Fore.CYAN + f"      amass returned {len(found_hosts)} hosts for {asn}")
                        for h in found_hosts:
                            subdomains.add(h.lower())
                    else:
                        print(Fore.YELLOW + f"      amass returned nothing for {asn}")
            else:
                print(Fore.YELLOW + "    no ASNs discovered via ipinfo")
        else:
            print(Fore.YELLOW + "    no IPs resolved from discovered hosts — skipping ASN enrichment")

        subdomains.add(domain)

        sd_list = sorted(subdomains)
        write_lines(os.path.join(base_out, "subdomains.txt"), sd_list)
        print(Fore.MAGENTA + f"[saved] {len(sd_list)} subdomains -> {os.path.join(base_out, 'subdomains.txt')}")

    if not do_endpoints:
        all_hosts = sorted({extract_host("http://" + s) for s in subdomains if s})
        domain_lines: List[str] = []
        if all_hosts:
            try:
                domain_results = asyncio.run(gather_domains(all_hosts, args.domain_concurrency, args.timeout))
            except Exception:
                domain_results = []
            if domain_results:
                for host, code in sorted(domain_results, key=lambda x: x[0]):
                    status = "ERR" if code is None else str(code)
                    domain_lines.append(f"{status}\t{host}")
            else:
                for h in all_hosts:
                    try:
                        ip = socket.gethostbyname(h)
                        domain_lines.append(f"RESOLVE:{ip}\t{h}")
                    except Exception:
                        domain_lines.append(f"ERR\t{h}")
        write_lines(os.path.join(base_out, "domains.txt"), domain_lines)
        print(Fore.MAGENTA + f"[saved] {len(domain_lines)} hosts -> {os.path.join(base_out, 'domains.txt')}")
        print(Fore.GREEN + "[+] Subdomain-only mode complete.")
        return

    aggregated_endpoints: Set[str] = set()
    aggregated_sensitive: List[Tuple[str,str]] = []
    aggregated_tool_counts: Dict[str,int] = defaultdict(int)

    if do_subdomains:
        target_subdomains = sorted(subdomains)
    else:
        target_subdomains = [domain]

    print(Fore.CYAN + f"[*] Collecting endpoints across {len(target_subdomains)} target(s)...")

    for sub in target_subdomains:
        print(Fore.BLUE + f"[>>] Processing subdomain: {sub}")
        try:
            sub_endpoints, sub_sensitive, sub_counts = collect_for_subdomain(sub, args, otx_key, urlscan_key)
            aggregated_endpoints.update(sub_endpoints)
            aggregated_sensitive.extend(sub_sensitive)
            for k, v in sub_counts.items():
                aggregated_tool_counts[k] = aggregated_tool_counts.get(k, 0) + v
        except Exception as e:
            print(Fore.RED + f"    [!] error processing {sub}: {e}")

    aggregated_endpoints.discard("")

    def _in_scope_url(u: str, target_domain: str) -> bool:
        try:
            host = extract_host(u).lower()
            td = target_domain.lower()
            return host == td or host.endswith("." + td)
        except Exception:
            return False

    all_eps_all = sorted(aggregated_endpoints)
    in_scope_eps = [u for u in all_eps_all if _in_scope_url(u, domain)]
    excluded_eps = [u for u in all_eps_all if not _in_scope_url(u, domain)]

    print(Fore.CYAN + f"[scope] {len(in_scope_eps)} in-scope, {len(excluded_eps)} out-of-scope endpoints")

    write_lines(os.path.join(base_out, "all_endpoints.txt"), in_scope_eps)
    print(Fore.MAGENTA + f"[saved] {len(in_scope_eps)} endpoints -> {os.path.join(base_out, 'all_endpoints.txt')}")

    if excluded_eps:
        write_lines(os.path.join(base_out, "excluded_endpoints.txt"), excluded_eps)
        print(Fore.YELLOW + f"[excluded] {len(excluded_eps)} out-of-scope -> {os.path.join(base_out, 'excluded_endpoints.txt')}")

    aggregated_sensitive = [(u, why) for (u, why) in aggregated_sensitive if _in_scope_url(u, domain)]

    all_hosts = sorted({extract_host(u) for u in in_scope_eps if u})
    print(Fore.CYAN + f"[domains] discovered {len(all_hosts)} unique hosts from in-scope endpoints")
    domain_lines: List[str] = []
    if all_hosts:
        try:
            domain_results = asyncio.run(gather_domains(all_hosts, args.domain_concurrency, args.timeout))
        except Exception as e:
            print(Fore.YELLOW + f"[domains] gather_domains() raised: {e} — falling back to DNS resolve")
            domain_results = []
        if domain_results:
            for host, code in sorted(domain_results, key=lambda x: x[0]):
                status = "ERR" if code is None else str(code)
                domain_lines.append(f"{status}\t{host}")
        else:
            for h in all_hosts:
                try:
                    ip = socket.gethostbyname(h)
                    domain_lines.append(f"RESOLVE:{ip}\t{h}")
                except Exception:
                    domain_lines.append(f"ERR\t{h}")
    else:
        print(Fore.YELLOW + "[domains] no endpoints collected; writing root domain as fallback")
        try:
            ip = socket.gethostbyname(domain)
            domain_lines.append(f"RESOLVE:{ip}\t{domain}")
        except Exception:
            domain_lines.append(f"ERR\t{domain}")

    write_lines(os.path.join(base_out, "domains.txt"), domain_lines)
    print(Fore.MAGENTA + f"[saved] {len(domain_lines)} hosts -> {os.path.join(base_out, 'domains.txt')}")

    sensitive_to_probe = [(u, why) for (u, why) in aggregated_sensitive if not has_media_extension(u)]
    total_sensitive = len(sensitive_to_probe)
    sensitive_out: List[str] = []
    if total_sensitive == 0:
        write_lines(os.path.join(base_out, "sensitive_files.txt"), [])
        print(Fore.MAGENTA + "[saved] sensitive_files.txt (0 entries)")
    else:
        max_workers = min(10, max(2, getattr(args, "threads", THREADS_DEFAULT)))
        pause_after = 0.05 if max_workers <= 8 else 0.12
        probed_results: Dict[str, Optional[int]] = {}
        print(Fore.YELLOW + f"[sensitive] probing {total_sensitive} items using {max_workers} threads...")
        _probe_lock_local = threading.Lock()
        _completed_local = 0

        def _probe_url_local(u, pause):
            try:
                with httpx.Client(verify=False, timeout=8.0, follow_redirects=True) as c:
                    try:
                        r = c.head(u)
                    except Exception:
                        r = None
                    if r is not None and r.status_code:
                        return r.status_code
                    try:
                        g = c.get(u)
                        if g is not None:
                            return g.status_code
                    except Exception:
                        return None
            except Exception:
                return None
            finally:
                try:
                    _time.sleep(pause)
                except Exception:
                    pass
            return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
            future_map = {}
            for (u, _) in sensitive_to_probe:
                future = ex.submit(_probe_url_local, u, pause_after)
                future_map[future] = u
            for future in concurrent.futures.as_completed(future_map):
                u = future_map[future]
                try:
                    code = future.result()
                except Exception:
                    code = None
                probed_results[u] = code
                with _probe_lock_local:
                    _completed_local += 1
                    print(f"\r    {Fore.CYAN}[sensitive]{Style.RESET_ALL} {_completed_local}/{total_sensitive} completed",
                          end="", flush=True)
            print("")
        for url, why in sensitive_to_probe:
            code = probed_results.get(url)
            status = "UNKNOWN" if code is None else str(code)
            sensitive_out.append(f"{url}\t{why}\t{status}")
        write_lines(os.path.join(base_out, "sensitive_files.txt"), sensitive_out)
        print(Fore.MAGENTA + f"[saved] sensitive_files.txt ({len(sensitive_out)})")

    if getattr(args, "alive", False) and in_scope_eps:
        print(Fore.YELLOW + f"[alive] running alive checks for {len(in_scope_eps)} endpoints...")
        try:
            alive_results = asyncio.run(gather_alive(in_scope_eps, args.threads, args.timeout))
        except Exception:
            alive_results = []
        alive_lines = []
        for url, code in alive_results:
            if code is None:
                alive_lines.append(f"ERR\t{url}")
            else:
                alive_lines.append(f"{code}\t{url}")
        alive_lines_sorted = sorted(
            alive_lines,
            key=lambda x: (0 if x.startswith("ERR") else int(x.split("\t", 1)[0]), x)
        )
        write_lines(os.path.join(base_out, "alive_endpoints.txt"), alive_lines_sorted)
        print(Fore.MAGENTA + f"[saved] alive_endpoints.txt ({len(alive_lines_sorted)})")

    ordered_tools = ['waybackurls', 'gospider', 'hakrawler', 'katana', 'OTX', 'URLScan',
                     'getallurls', 'CommonCrawl', 'wayback_cdx', 'robots_sitemaps', 'assetfinder',
                     'subfinder', 'amass']
    parts = []
    for t in ordered_tools:
        v = aggregated_tool_counts.get(t, 0)
        parts.append(f"[{t}] {v}")
    for t, v in sorted(aggregated_tool_counts.items()):
        if t not in ordered_tools:
            parts.append(f"[{t}] {v}")
    summary_line = " ".join(parts)
    print(Style.BRIGHT + Fore.GREEN + summary_line)

    print(Fore.GREEN + f"[+] Done. Results saved under {base_out}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(Fore.RED + "\n[!] Process interrupted by user")
