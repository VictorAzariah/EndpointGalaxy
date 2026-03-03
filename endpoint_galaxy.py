#!/usr/bin/env python3
# EndpointGalaxy v4.0 - Massive subdomain discovery upgrade
# Supports: company name lookup, 15+ passive sources, DNS bruteforce,
#           zone transfer, permutations, wildcard detection, DNSX verify
from __future__ import annotations
import argparse
import asyncio
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import datetime, timezone
from typing import List, Set, Tuple, Dict, Optional
from urllib.parse import urlparse, urljoin, urlunparse
import httpx
import tldextract
import concurrent.futures
import threading
import time as _time

try:
    from colorama import Fore, Style, init as color_init
    color_init(autoreset=True)
except Exception:
    class _C:
        def __getattr__(self, n): return ""
    Fore = Style = _C()

print(r"""
███████╗███╗░░██╗██████╗░██████╗░░█████╗░██╗███╗░░██╗████████╗░██████╗░░█████╗░██╗░░░░░░█████╗░██╗░░██╗██╗░░░██╗
██╔════╝████╗░██║██╔══██╗██╔══██╗██╔══██╗██║████╗░██║╚══██╔══╝██╔════╝░██╔══██╗██║░░░░░██╔══██╗╚██╗██╔╝╚██╗░██╔╝
█████╗░░██╔██╗██║██║░░██║██████╔╝██║░░██║██║██╔██╗██║░░░██║░░░██║░░██╗░███████║██║░░░░░███████║░╚███╔╝░░╚████╔╝░
██╔══╝░░██║╚████║██║░░██║██╔═══╝░██║░░██║██║██║╚████║░░░██║░░░██║░░╚██╗██╔══██║██║░░░░░██╔══██║░██╔██╗░░░╚██╔╝░░
███████╗██║░╚███║██████╔╝██║░░░░░╚█████╔╝██║██║░╚███║░░░██║░░░╚██████╔╝██║░░██║███████╗██║░░██║██╔╝╚██╗░░░██║░░░
╚══════╝╚═╝░░╚══╝╚═════╝░╚═╝░░░░░░╚════╝░╚═╝╚═╝░░╚══╝░░░╚═╝░░░░╚═════╝░╚═╝░░╚═╝╚══════╝╚═╝░░╚═╝╚═╝░░╚═╝░░░╚═╝░░░
                        EndpointGalaxy v4.0  |  Maximum Subdomain Discovery
""")

# ═══════════════════════════════════════════════════════════════════════════════
#  CONFIG
# ═══════════════════════════════════════════════════════════════════════════════
THREADS_DEFAULT          = 20
DOMAIN_CONCURRENCY_DEFAULT = 10
HTTP_TIMEOUT_DEFAULT     = 12.0
HEAD_RETRY_TO_GET        = True
IPINFO_TOKEN             = os.getenv("IPINFO_TOKEN", "")

IMAGE_VIDEO_EXTS = {
    '.png','.jpg','.jpeg','.gif','.webp','.svg','.ico','.bmp','.tiff','.tif',
    '.avif','.css','.woff','.woff2','.ttf','.jfif',
    '.mp4','.mov','.avi','.mkv','.webm','.flv','.wmv','.mpeg','.mpg','.3gp'
}

COMMONCRAWL_INDICES = [
    "CC-MAIN-2023-14-index", "CC-MAIN-2022-05-index",
    "CC-MAIN-2021-10-index", "CC-MAIN-2020-24-index", "CC-MAIN-2019-47-index",
]

# ─── Built-in DNS bruteforce wordlist (400 common subdomains) ─────────────────
BUILTIN_WORDLIST = [
    "www","mail","ftp","admin","api","dev","stage","staging","test","portal",
    "vpn","remote","app","mobile","cdn","static","assets","images","img","media",
    "docs","help","support","blog","shop","store","beta","alpha","demo","old",
    "new","v1","v2","v3","api2","api3","internal","intranet","corp","office",
    "git","gitlab","github","jenkins","jira","confluence","wiki","monitor",
    "monitoring","nagios","zabbix","grafana","kibana","elastic","elasticsearch",
    "redis","mysql","db","database","smtp","pop","imap","webmail","mail2","mx",
    "ns","ns1","ns2","dns","dns1","dns2","ldap","ad","dc","proxy","gateway",
    "firewall","vpn2","ssl","secure","cloud","aws","azure","gcp","k8s",
    "kubernetes","docker","ci","cd","build","deploy","prod","production",
    "preprod","uat","qa","sandbox","local","dev2","test2","login","auth","sso",
    "oauth","web","web2","www2","ftp2","backup","archive","download","upload",
    "files","file","s3","storage","bucket","asset","content","delivery","edge",
    "origin","lb","waf","status","health","ping","metrics","logs","log","trace",
    "ws","socket","rtc","stream","video","audio","live","chat","push","notify",
    "notification","email","newsletter","crm","erp","billing","payment","pay",
    "checkout","cart","orders","helpdesk","service","services","catalog","search",
    "analytics","stats","dashboard","panel","control","manager","console",
    "admin2","superadmin","uat2","sit","int","integration","preview","review",
    "release","canary","experiment","ab","feature","ops","devops","sre","noc",
    "tech","engineering","platform","core","shared","common","global","us",
    "eu","ap","uk","ca","au","sg","jp","de","fr","br","in","cn","ru",
    "east","west","north","south","central","primary","secondary","dr","ha",
    "cluster","node","worker","master","slave","replica","read","write",
    "readreplica","standby","failover","backup2","restore","report","reporting",
    "data","datadog","sentry","pagerduty","opsgenie","prometheus","alertmanager",
    "vault","secrets","config","cfg","settings","registry","hub","nexus",
    "artifactory","sonar","sonarqube","code","repo","svn","cvs","hg","mercurial",
    "review","gerrit","teamcity","bamboo","travis","circle","drone","argocd",
    "flux","spinnaker","helm","terraform","ansible","puppet","chef","salt",
    "consul","etcd","zookeeper","kafka","rabbitmq","celery","worker","cron",
    "scheduler","queue","job","jobs","task","tasks","batch","pipeline","stream",
    "bus","broker","gateway2","apigw","apigw2","graphql","grpc","rest","soap",
    "wsdl","swagger","openapi","docs2","apidocs","developer","developers","sdk",
    "sandbox2","playground","tryit","studio","workbench","ide","tools","tooling",
    "infra","infrastructure","network","networking","security","sec","soc","csirt",
    "abuse","postmaster","hostmaster","webmaster","noreply","no-reply","bounce",
    "info","contact","sales","marketing","hr","finance","legal","compliance",
    "trust","privacy","gdpr","ccpa","dl","cdn2","media2","upload2","download2",
    "assets2","static2","img2","thumb","thumbnail","resize","crop","transform",
    "video2","audio2","podcast","radio","tv","news","press","investor","ir",
    "careers","jobs2","talent","recruit","onboarding","training","learn",
    "education","cert","certification","exam","test2","lab","labs","research",
    "rnd","innovation","hack","pentest","ctf","security2","appsec","devsecops",
    "iam","identity","directory","profile","account","accounts","user","users",
    "customer","customers","client","clients","partner","partners","vendor",
    "vendors","supplier","suppliers","affiliate","affiliates","reseller",
    "marketplace","exchange","trading","wallet","crypto","token","nft","web3",
    "iot","embedded","firmware","update","updates","patch","patches","release2",
    "changelog","status2","uptime","incident","incidents","runbook","wiki2",
    "kb","knowledgebase","faq","forum","community","social","discord","slack",
    "teams","zoom","meet","video3","conference","webinar","event","events",
    "ticket","tickets","bookings","reservations","scheduler2","calendar",
    "time","timesheet","expense","invoice","receipt","payment2","subscription",
    "billing2","pricing","quote","estimate","proposal","contract","agreement",
    "sign","esign","docusign","adobe","notary","audit","compliance2","risk",
    "governance","policy","policies","procedure","procedures","sop","itsm",
    "cmdb","asset2","inventory","procurement","purchase","vendor2","supply",
    "logistics","warehouse","shipping","delivery2","tracking","fulfillment",
]

# ═══════════════════════════════════════════════════════════════════════════════
#  HELPERS
# ═══════════════════════════════════════════════════════════════════════════════
def run_subprocess_capture(cmd: List[str], input_text: Optional[str] = None,
                           timeout: int = 60, suppress_stderr: bool = False) -> str:
    try:
        r = subprocess.run(cmd, input=input_text, capture_output=True,
                           text=True, check=False, timeout=timeout)
        if not suppress_stderr and r.returncode != 0 and r.stderr:
            print(Fore.YELLOW + f"[debug] {cmd[0]} stderr: {r.stderr.strip()[:300]}")
        return r.stdout or ""
    except subprocess.TimeoutExpired as e:
        if not suppress_stderr:
            print(Fore.RED + f"[debug] {cmd[0]} timed out after {timeout}s")
        return getattr(e, "stdout", "") or ""
    except FileNotFoundError:
        return ""
    except Exception as e:
        if not suppress_stderr:
            print(Fore.RED + f"[debug] {cmd[0]} failed: {e}")
        return ""

def _try_cli(cmd: List[str], input_text: Optional[str] = None,
             retries: int = 2, delay: float = 0.6, timeout: int = 60,
             suppress_stderr: bool = False) -> str:
    for i in range(retries):
        out = run_subprocess_capture(cmd, input_text=input_text, timeout=timeout,
                                     suppress_stderr=suppress_stderr)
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
        n = urlunparse((p.scheme or "http", p.netloc, p.path or "/",
                        p.params, p.query or "", ""))
        if n.endswith("/") and p.path not in ("", "/"):
            n = n.rstrip("/")
        return n
    except Exception:
        return url

def extract_host(url: str) -> str:
    try:
        if not re.match(r'^[a-zA-Z][a-zA-Z0-9+\-.]*://', url):
            url = "http://" + url
        host = urlparse(url).netloc.lower()
        return re.sub(r':(80|443)$', '', host)
    except Exception:
        te = tldextract.extract(url)
        return te.registered_domain or url.lower()

_HOSTNAME_RX = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)

def is_valid_hostname(h: str) -> bool:
    if not h or not isinstance(h, str):
        return False
    h = h.strip().lower()
    if h.startswith(("http://", "https://")):
        try: h = urlparse(h).netloc
        except Exception: return False
    h = h.split(":")[0].rstrip("/")
    if _HOSTNAME_RX.match(h):
        te = tldextract.extract(h)
        return bool(te.registered_domain)
    return False

def write_lines(path: str, lines: List[str]):
    with open(path, "w", encoding="utf-8") as fh:
        for l in lines:
            fh.write(l.rstrip() + "\n")

def has_media_extension(url: str) -> bool:
    try:
        p = urlparse(url)
        path = (p.path or "").lower()
        return any(path.endswith(e) for e in IMAGE_VIDEO_EXTS)
    except Exception:
        return False

def _filter_url_lines(lines: List[str]) -> List[str]:
    """Strip non-URL noise (e.g. hakrawler libpostal stdout messages)."""
    return [l.strip() for l in lines
            if l.strip().startswith("http://") or l.strip().startswith("https://")]

def _clean_hostname_line(line: str) -> str:
    """Extract a bare hostname from a potentially noisy line."""
    line = line.strip()
    if line.startswith(("http://", "https://")):
        try:
            line = urlparse(line).netloc
        except Exception:
            pass
    return line.split(":")[0].rstrip("/").lower()

def normalize_subdomain_set(raw: Set[str], root_domain: str) -> Set[str]:
    normalized: Set[str] = set()
    bad = 0
    for s in raw:
        if isinstance(s, bytes):
            try: s = s.decode("utf-8", errors="ignore")
            except Exception: s = str(s)
        s = (str(s) or "").strip()
        if not s:
            bad += 1; continue
        s = _clean_hostname_line(s)
        if is_valid_hostname(s):
            normalized.add(s)
        else:
            bad += 1
    # ALWAYS guarantee root domain is present
    normalized.add(root_domain.lower().strip())
    if bad:
        print(Fore.YELLOW + f"[subdomains] filtered {bad} invalid entries")
    return normalized

# ═══════════════════════════════════════════════════════════════════════════════
#  PASSIVE SOURCES — NO API KEY REQUIRED
# ═══════════════════════════════════════════════════════════════════════════════
def fetch_crtsh(domain: str) -> List[str]:
    """Certificate Transparency via crt.sh (wildcard domain search)."""
    try:
        r = httpx.get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=20)
        if r.status_code != 200: return []
        hosts = []
        for entry in r.json():
            for n in (entry.get("name_value") or "").splitlines():
                n = n.replace("*.", "").strip()
                if n: hosts.append(n.lower())
        print(Fore.CYAN + f"    [crt.sh] {len(hosts)} entries")
        return hosts
    except Exception: return []

def fetch_crtsh_org(company: str) -> List[str]:
    """Certificate Transparency via crt.sh — search by ORGANISATION name."""
    try:
        from urllib.parse import quote as _quote
        r = httpx.get(f"https://crt.sh/?O={_quote(company)}&output=json",
                      timeout=25)
        if r.status_code != 200: return []
        domains_found = set()
        for entry in r.json():
            for n in (entry.get("name_value") or "").splitlines():
                n = n.replace("*.", "").strip().lower()
                if n and is_valid_hostname(n):
                    domains_found.add(n)
        print(Fore.CYAN + f"    [crt.sh/org] {len(domains_found)} names for '{company}'")
        return list(domains_found)
    except Exception: return []

def fetch_hackertarget(domain: str) -> List[str]:
    """HackerTarget API — free, 50 req/day unauthenticated."""
    try:
        r = httpx.get(f"https://api.hackertarget.com/hostsearch/?q={domain}",
                      timeout=20)
        if r.status_code != 200 or "error check your search" in r.text.lower():
            return []
        hosts = []
        for line in r.text.splitlines():
            parts = line.split(",")
            if parts:
                h = parts[0].strip().lower()
                if h and is_valid_hostname(h):
                    hosts.append(h)
        print(Fore.CYAN + f"    [HackerTarget] {len(hosts)} subdomains")
        return hosts
    except Exception: return []

def fetch_rapiddns(domain: str) -> List[str]:
    """RapidDNS — scrape subdomain listing page."""
    hosts = set()
    try:
        r = httpx.get(f"https://rapiddns.io/subdomain/{domain}?full=1",
                      timeout=20, follow_redirects=True,
                      headers={"User-Agent": "Mozilla/5.0"})
        if r.status_code != 200: return []
        for m in re.findall(r'<td>([a-zA-Z0-9._-]+\.' +
                             re.escape(domain) + r')</td>', r.text, re.I):
            hosts.add(m.lower())
        print(Fore.CYAN + f"    [RapidDNS] {len(hosts)} subdomains")
    except Exception: pass
    return list(hosts)

def fetch_certspotter(domain: str) -> List[str]:
    """CertSpotter by SSLMate — free CT log search."""
    try:
        r = httpx.get(
            f"https://api.certspotter.com/v1/issuances"
            f"?domain={domain}&include_subdomains=true&expand=dns_names",
            timeout=20)
        if r.status_code != 200: return []
        hosts = set()
        for entry in r.json():
            for name in (entry.get("dns_names") or []):
                name = name.replace("*.", "").strip().lower()
                if name and is_valid_hostname(name):
                    hosts.add(name)
        print(Fore.CYAN + f"    [CertSpotter] {len(hosts)} subdomains")
        return list(hosts)
    except Exception: return []

def fetch_bufferover(domain: str) -> List[str]:
    """BufferOver.run — free DNS over TLS dataset (may be rate-limited)."""
    try:
        r = httpx.get(f"https://dns.bufferover.run/dns?q=.{domain}",
                      timeout=15)
        if r.status_code != 200: return []
        data = r.json()
        hosts = set()
        for record in (data.get("FDNS_A") or []) + (data.get("RDNS") or []):
            parts = record.split(",")
            for p in parts:
                p = p.strip().lower()
                if is_valid_hostname(p) and domain in p:
                    hosts.add(p)
        print(Fore.CYAN + f"    [BufferOver] {len(hosts)} subdomains")
        return list(hosts)
    except Exception: return []

def fetch_threatminer(domain: str) -> List[str]:
    """ThreatMiner passive DNS."""
    try:
        r = httpx.get(
            f"https://api.threatminer.org/v2/domain.php?q={domain}&rt=5",
            timeout=20)
        if r.status_code != 200: return []
        data = r.json()
        hosts = [h.strip().lower() for h in (data.get("results") or [])
                 if h.strip() and is_valid_hostname(h.strip())]
        print(Fore.CYAN + f"    [ThreatMiner] {len(hosts)} subdomains")
        return hosts
    except Exception: return []

def fetch_threatcrowd(domain: str) -> List[str]:
    """ThreatCrowd API (community, may be unreliable)."""
    try:
        r = httpx.get(
            f"https://www.threatcrowd.org/searchApi/v2/domain/report/?domain={domain}",
            timeout=15)
        if r.status_code != 200: return []
        data = r.json()
        hosts = [h.strip().lower() for h in (data.get("subdomains") or [])
                 if h.strip() and is_valid_hostname(h.strip())]
        print(Fore.CYAN + f"    [ThreatCrowd] {len(hosts)} subdomains")
        return hosts
    except Exception: return []

def fetch_alienvault_subdomains(domain: str, api_key: Optional[str] = None) -> List[str]:
    """AlienVault OTX — passive DNS subdomain endpoint."""
    headers = {}
    if api_key:
        headers['X-OTX-API-KEY'] = api_key
    try:
        r = httpx.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            headers=headers, timeout=20)
        if r.status_code != 200: return []
        hosts = set()
        for record in (r.json().get("passive_dns") or []):
            h = (record.get("hostname") or "").strip().lower()
            if h and is_valid_hostname(h) and domain in h:
                hosts.add(h)
        print(Fore.CYAN + f"    [AlienVault/DNS] {len(hosts)} subdomains")
        return list(hosts)
    except Exception: return []

def fetch_leakix(domain: str, api_key: Optional[str] = None) -> List[str]:
    """LeakIX — indexes exposed services. Free tier available."""
    headers = {"Accept": "application/json"}
    if api_key:
        headers["api-key"] = api_key
    try:
        r = httpx.get(
            f"https://leakix.net/domain/{domain}",
            headers=headers, timeout=20)
        if r.status_code != 200: return []
        data = r.json()
        hosts = set()
        for entry in (data.get("subdomains") or []):
            h = (entry.get("subdomain") or "").strip().lower()
            if h and is_valid_hostname(h):
                hosts.add(h)
        print(Fore.CYAN + f"    [LeakIX] {len(hosts)} subdomains")
        return list(hosts)
    except Exception: return []

def fetch_wayback_cdx(domain: str) -> List[str]:
    try:
        r = httpx.get(
            f"http://web.archive.org/cdx/search/cdx"
            f"?url=*.{domain}/*&output=json&fl=original&collapse=urlkey",
            timeout=25)
        if r.status_code != 200: return []
        data = r.json()
        urls = []
        for item in data:
            if isinstance(item, list) and item: urls.append(item[0])
            elif isinstance(item, str): urls.append(item)
        return urls
    except Exception: return []

def fetch_commoncrawl(domain: str) -> List[str]:
    urls = []
    for idx in COMMONCRAWL_INDICES:
        try:
            r = httpx.get(
                f"https://index.commoncrawl.org/{idx}?url=*.{domain}/*&output=json",
                timeout=25)
            if r.status_code != 200: continue
            for line in r.text.splitlines():
                if not line.strip(): continue
                try:
                    j = json.loads(line)
                    orig = j.get("url") or j.get("original")
                    if orig: urls.append(orig)
                except Exception: continue
        except Exception: continue
    if not urls:
        print(Fore.YELLOW + "    [CommonCrawl] no results from configured indices")
    return urls

# ═══════════════════════════════════════════════════════════════════════════════
#  PASSIVE SOURCES — API KEY REQUIRED
# ═══════════════════════════════════════════════════════════════════════════════
def fetch_shodan_subdomains(domain: str, api_key: str) -> List[str]:
    """Shodan DNS API — returns known subdomains for a domain."""
    if not api_key: return []
    try:
        r = httpx.get(
            f"https://api.shodan.io/dns/domain/{domain}?key={api_key}",
            timeout=20)
        if r.status_code != 200:
            print(Fore.YELLOW + f"    [Shodan] HTTP {r.status_code}")
            return []
        data = r.json()
        hosts = set()
        for sub in (data.get("subdomains") or []):
            hosts.add(f"{sub.lower()}.{domain}")
        print(Fore.CYAN + f"    [Shodan/DNS] {len(hosts)} subdomains")
        return list(hosts)
    except Exception as e:
        print(Fore.YELLOW + f"    [Shodan] error: {e}")
        return []

def fetch_shodan_org(company: str, api_key: str) -> List[str]:
    """Shodan host search by organization name — extract hostnames."""
    if not api_key: return []
    hosts = set()
    try:
        r = httpx.get(
            "https://api.shodan.io/shodan/host/search",
            params={"key": api_key, "query": f'org:"{company}"', "facets": "domain:100"},
            timeout=25)
        if r.status_code != 200:
            print(Fore.YELLOW + f"    [Shodan/org] HTTP {r.status_code}")
            return []
        data = r.json()
        for facet in (data.get("facets", {}).get("domain") or []):
            val = facet.get("value", "")
            if val and is_valid_hostname(val):
                hosts.add(val.lower())
        for match in (data.get("matches") or []):
            for hostname in (match.get("hostnames") or []):
                h = hostname.strip().lower()
                if h and is_valid_hostname(h):
                    hosts.add(h)
        print(Fore.CYAN + f"    [Shodan/org='{company}'] {len(hosts)} entries")
    except Exception as e:
        print(Fore.YELLOW + f"    [Shodan/org] error: {e}")
    return list(hosts)

def fetch_securitytrails(domain: str, api_key: str) -> List[str]:
    """SecurityTrails — comprehensive subdomain history database."""
    if not api_key: return []
    hosts = set()
    try:
        r = httpx.get(
            f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
            headers={"APIKEY": api_key}, timeout=20)
        if r.status_code != 200:
            print(Fore.YELLOW + f"    [SecurityTrails] HTTP {r.status_code}")
            return []
        data = r.json()
        for sub in (data.get("subdomains") or []):
            hosts.add(f"{sub.lower()}.{domain}")
        print(Fore.CYAN + f"    [SecurityTrails] {len(hosts)} subdomains")
    except Exception as e:
        print(Fore.YELLOW + f"    [SecurityTrails] error: {e}")
    return list(hosts)

def fetch_virustotal(domain: str, api_key: str) -> List[str]:
    """VirusTotal passive DNS subdomains (v3 API)."""
    if not api_key: return []
    hosts = set()
    try:
        r = httpx.get(
            f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains",
            headers={"x-apikey": api_key}, timeout=20,
            params={"limit": "40"})
        if r.status_code != 200:
            print(Fore.YELLOW + f"    [VirusTotal] HTTP {r.status_code}")
            return []
        for item in (r.json().get("data") or []):
            h = (item.get("id") or "").strip().lower()
            if h and is_valid_hostname(h):
                hosts.add(h)
        print(Fore.CYAN + f"    [VirusTotal] {len(hosts)} subdomains")
    except Exception as e:
        print(Fore.YELLOW + f"    [VirusTotal] error: {e}")
    return list(hosts)

def fetch_fullhunt(domain: str, api_key: str) -> List[str]:
    """FullHunt.io — attack surface intelligence."""
    if not api_key: return []
    hosts = set()
    try:
        r = httpx.get(
            f"https://fullhunt.io/api/v1/domain/{domain}/subdomains",
            headers={"X-API-KEY": api_key}, timeout=20)
        if r.status_code != 200:
            print(Fore.YELLOW + f"    [FullHunt] HTTP {r.status_code}")
            return []
        for h in (r.json().get("hosts") or []):
            h = h.strip().lower()
            if h and is_valid_hostname(h):
                hosts.add(h)
        print(Fore.CYAN + f"    [FullHunt] {len(hosts)} subdomains")
    except Exception as e:
        print(Fore.YELLOW + f"    [FullHunt] error: {e}")
    return list(hosts)

def fetch_binaryedge(domain: str, api_key: str) -> List[str]:
    """BinaryEdge — internet scanning platform."""
    if not api_key: return []
    hosts = set()
    try:
        r = httpx.get(
            f"https://api.binaryedge.io/v2/query/domains/subdomain/{domain}",
            headers={"X-Key": api_key}, timeout=20)
        if r.status_code != 200:
            print(Fore.YELLOW + f"    [BinaryEdge] HTTP {r.status_code}")
            return []
        for h in (r.json().get("events") or []):
            h = h.strip().lower()
            if h and is_valid_hostname(h):
                hosts.add(h)
        print(Fore.CYAN + f"    [BinaryEdge] {len(hosts)} subdomains")
    except Exception as e:
        print(Fore.YELLOW + f"    [BinaryEdge] error: {e}")
    return list(hosts)

def fetch_censys_subdomains(domain: str, censys_id: str, censys_secret: str) -> List[str]:
    """Censys certificates search for subdomains."""
    if not censys_id or not censys_secret: return []
    hosts = set()
    try:
        r = httpx.post(
            "https://search.censys.io/api/v2/certificates/search",
            auth=(censys_id, censys_secret),
            json={"q": f"names: {domain}", "per_page": 100},
            timeout=25)
        if r.status_code != 200:
            print(Fore.YELLOW + f"    [Censys] HTTP {r.status_code}")
            return []
        for hit in (r.json().get("result", {}).get("hits") or []):
            for name in (hit.get("names") or []):
                name = name.replace("*.", "").strip().lower()
                if name and is_valid_hostname(name) and domain in name:
                    hosts.add(name)
        print(Fore.CYAN + f"    [Censys] {len(hosts)} subdomains")
    except Exception as e:
        print(Fore.YELLOW + f"    [Censys] error: {e}")
    return list(hosts)

def fetch_censys_org(company: str, censys_id: str, censys_secret: str) -> List[str]:
    """Censys: search by organization name in certificates."""
    if not censys_id or not censys_secret: return []
    domains_found = set()
    try:
        r = httpx.post(
            "https://search.censys.io/api/v2/certificates/search",
            auth=(censys_id, censys_secret),
            json={"q": f'parsed.subject.organization: "{company}"', "per_page": 100},
            timeout=25)
        if r.status_code != 200: return []
        for hit in (r.json().get("result", {}).get("hits") or []):
            for name in (hit.get("names") or []):
                name = name.replace("*.", "").strip().lower()
                if name and is_valid_hostname(name):
                    domains_found.add(name)
        print(Fore.CYAN + f"    [Censys/org='{company}'] {len(domains_found)} entries")
    except Exception as e:
        print(Fore.YELLOW + f"    [Censys/org] error: {e}")
    return list(domains_found)

def fetch_chaos(domain: str, api_key: str) -> List[str]:
    """ProjectDiscovery Chaos — bug bounty subdomain dataset."""
    if not api_key: return []
    hosts = set()
    try:
        r = httpx.get(
            f"https://dns.projectdiscovery.io/dns/{domain}/subdomains",
            headers={"Authorization": api_key}, timeout=20)
        if r.status_code != 200:
            print(Fore.YELLOW + f"    [Chaos] HTTP {r.status_code}")
            return []
        data = r.json()
        for sub in (data.get("subdomains") or []):
            hosts.add(f"{sub.lower()}.{domain}")
        print(Fore.CYAN + f"    [Chaos] {len(hosts)} subdomains")
    except Exception as e:
        print(Fore.YELLOW + f"    [Chaos] error: {e}")
    return list(hosts)

def fetch_zoomeye(domain: str, api_key: str) -> List[str]:
    """ZoomEye — Chinese internet asset search engine."""
    if not api_key: return []
    hosts = set()
    try:
        r = httpx.get(
            "https://api.zoomeye.org/domain/search",
            headers={"API-KEY": api_key},
            params={"q": domain, "type": 1, "page": 1},
            timeout=20)
        if r.status_code != 200:
            print(Fore.YELLOW + f"    [ZoomEye] HTTP {r.status_code}")
            return []
        for item in (r.json().get("list") or []):
            h = (item.get("name") or "").strip().lower()
            if h and is_valid_hostname(h):
                hosts.add(h)
        print(Fore.CYAN + f"    [ZoomEye] {len(hosts)} subdomains")
    except Exception as e:
        print(Fore.YELLOW + f"    [ZoomEye] error: {e}")
    return list(hosts)

# ═══════════════════════════════════════════════════════════════════════════════
#  COMPANY NAME → DOMAIN DISCOVERY
# ═══════════════════════════════════════════════════════════════════════════════
def fetch_reversewhois_viewdns(company: str) -> List[str]:
    """ViewDNS Reverse WHOIS — find domains registered by a company."""
    domains_found = set()
    try:
        from urllib.parse import quote as _quote
        r = httpx.get(
            f"https://viewdns.info/reversewhois/?q={_quote(company)}",
            headers={"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1)"},
            timeout=20, follow_redirects=True)
        if r.status_code != 200:
            return []
        # Parse table rows containing domain names
        domain_rx = re.compile(
            r'<td>([a-zA-Z0-9][a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,})</td>', re.I)
        for m in domain_rx.finditer(r.text):
            d = m.group(1).lower()
            if is_valid_hostname(d):
                domains_found.add(d)
        print(Fore.CYAN + f"    [ViewDNS/reversewhois] {len(domains_found)} domains for '{company}'")
    except Exception as e:
        print(Fore.YELLOW + f"    [ViewDNS] error: {e}")
    return list(domains_found)

def fetch_theharvester(domain: str, company: str) -> List[str]:
    """Run theHarvester if installed — returns subdomains and emails."""
    if shutil.which("theHarvester") is None and shutil.which("theharvester") is None:
        return []
    binary = shutil.which("theHarvester") or shutil.which("theharvester")
    query = company if company else domain
    hosts = set()
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        outfile = tf.name
    try:
        cmd = [binary, "-d", query, "-b", "all", "-f", outfile.replace(".json", "")]
        run_subprocess_capture(cmd, timeout=180)
        json_path = outfile if os.path.exists(outfile) else outfile.replace(".json","") + ".json"
        if os.path.exists(json_path):
            with open(json_path, "r", errors="ignore") as fh:
                data = json.load(fh)
            for h in (data.get("hosts") or []):
                h = h.strip().lower().split(":")[0]
                if h and is_valid_hostname(h): hosts.add(h)
    except Exception as e:
        print(Fore.YELLOW + f"    [theHarvester] error: {e}")
    finally:
        for ext in ["", ".json", ".xml"]:
            try: os.unlink(outfile.replace(".json", ext))
            except Exception: pass
    print(Fore.CYAN + f"    [theHarvester] {len(hosts)} subdomains")
    return list(hosts)

# ═══════════════════════════════════════════════════════════════════════════════
#  ACTIVE TECHNIQUES
# ═══════════════════════════════════════════════════════════════════════════════
def attempt_zone_transfer(domain: str) -> List[str]:
    """Attempt DNS zone transfer (AXFR) against all NS servers."""
    found = set()
    print(Fore.CYAN + f"    [ZoneTransfer] querying NS records for {domain}...")

    # Try using dnspython first
    try:
        import dns.resolver
        import dns.query
        import dns.zone as dns_zone

        ns_list = []
        try:
            for rdata in dns.resolver.resolve(domain, 'NS'):
                ns_list.append(str(rdata.target).rstrip('.'))
        except Exception:
            pass

        for ns in ns_list:
            try:
                z = dns_zone.from_xfr(dns.query.xfr(ns, domain, timeout=10))
                for name in z.nodes.keys():
                    n = str(name)
                    if n != '@':
                        fqdn = f"{n}.{domain}".lower()
                        if is_valid_hostname(fqdn):
                            found.add(fqdn)
                print(Fore.GREEN + f"    [ZoneTransfer] SUCCESS on {ns}! {len(found)} records")
            except Exception:
                continue
        if found:
            return list(found)
    except ImportError:
        pass

    # Fallback: use dig
    if shutil.which("dig"):
        ns_out = run_subprocess_capture(["dig", "+short", "NS", domain], timeout=10)
        for ns in ns_out.splitlines():
            ns = ns.strip().rstrip('.')
            if not ns: continue
            axfr = run_subprocess_capture(
                ["dig", "AXFR", domain, f"@{ns}"], timeout=15)
            for line in axfr.splitlines():
                parts = line.split()
                if len(parts) >= 4 and not line.startswith(";"):
                    name = parts[0].rstrip('.').lower()
                    if name.endswith(domain) and is_valid_hostname(name):
                        found.add(name)
        if found:
            print(Fore.GREEN + f"    [ZoneTransfer] {len(found)} records via dig")

    if not found:
        print(Fore.YELLOW + "    [ZoneTransfer] no zone transfer succeeded (expected)")
    return list(found)

def detect_wildcard(domain: str) -> Optional[str]:
    """Detect if domain has wildcard DNS. Returns the wildcard IP or None."""
    probe = f"_egrandomprobexyz_.{domain}"
    try:
        ip = socket.gethostbyname(probe)
        print(Fore.YELLOW + f"    [Wildcard] detected! {domain} → {ip} (wildcard DNS active)")
        return ip
    except socket.gaierror:
        return None

async def _dns_resolve_async(hostname: str, semaphore: asyncio.Semaphore,
                              loop) -> Optional[str]:
    async with semaphore:
        try:
            result = await loop.run_in_executor(None, socket.gethostbyname, hostname)
            return hostname if result else None
        except Exception:
            return None

async def _bruteforce_async(domain: str, wordlist: List[str],
                             concurrency: int = 200,
                             wildcard_ip: Optional[str] = None) -> List[str]:
    sem = asyncio.Semaphore(concurrency)
    loop = asyncio.get_event_loop()
    candidates = [f"{w}.{domain}" for w in wordlist]
    tasks = [_dns_resolve_async(c, sem, loop) for c in candidates]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    found = []
    for r in results:
        if isinstance(r, str) and r:
            # Check wildcard — if the resolved IP matches wildcard, skip
            if wildcard_ip:
                try:
                    ip = socket.gethostbyname(r)
                    if ip == wildcard_ip:
                        continue
                except Exception:
                    pass
            found.append(r)
    return found

def bruteforce_subdomains(domain: str, wordlist: List[str],
                           wildcard_ip: Optional[str] = None) -> List[str]:
    """
    DNS bruteforce using external tools if available, Python asyncio otherwise.
    Priority: puredns > shuffledns > massdns > Python socket
    """
    print(Fore.CYAN + f"    [BruteForce] {len(wordlist)} words against {domain}...")

    # Write wordlist to temp file
    with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as tf:
        for word in wordlist:
            tf.write(word + "\n")
        wl_file = tf.name

    found: List[str] = []
    try:
        # puredns (fastest, handles wildcard)
        if shutil.which("puredns"):
            out = run_subprocess_capture(
                ["puredns", "bruteforce", wl_file, domain, "--quiet"],
                timeout=300)
            found = [l.strip() for l in out.splitlines()
                     if l.strip() and is_valid_hostname(l.strip())]
            print(Fore.CYAN + f"    [puredns] {len(found)} subdomains")

        # shuffledns
        elif shutil.which("shuffledns"):
            resolvers_file = None
            resolvers_content = "8.8.8.8\n8.8.4.4\n1.1.1.1\n1.0.0.1\n9.9.9.9\n"
            with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as rf:
                rf.write(resolvers_content)
                resolvers_file = rf.name
            try:
                out = run_subprocess_capture(
                    ["shuffledns", "-d", domain, "-w", wl_file,
                     "-r", resolvers_file, "-silent"],
                    timeout=300)
                found = [l.strip() for l in out.splitlines()
                         if l.strip() and is_valid_hostname(l.strip())]
                print(Fore.CYAN + f"    [shuffledns] {len(found)} subdomains")
            finally:
                try: os.unlink(resolvers_file)
                except Exception: pass

        # massdns
        elif shutil.which("massdns"):
            candidates_file = None
            with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as cf:
                for w in wordlist:
                    cf.write(f"{w}.{domain}\n")
                candidates_file = cf.name
            resolvers = "8.8.8.8\n8.8.4.4\n1.1.1.1\n"
            with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as rf:
                rf.write(resolvers)
                resolvers_file = rf.name
            try:
                out = run_subprocess_capture(
                    ["massdns", "-r", resolvers_file, "-t", "A",
                     "-o", "S", "-w", "-", candidates_file],
                    timeout=300)
                for line in out.splitlines():
                    parts = line.split()
                    if parts:
                        h = parts[0].rstrip('.').lower()
                        if is_valid_hostname(h) and domain in h:
                            found.append(h)
                print(Fore.CYAN + f"    [massdns] {len(found)} subdomains")
            finally:
                try: os.unlink(candidates_file)
                except Exception: pass
                try: os.unlink(resolvers_file)
                except Exception: pass

        # Python asyncio fallback
        else:
            print(Fore.YELLOW + "    [BruteForce] no external tool; using Python socket (slower)...")
            found = asyncio.run(
                _bruteforce_async(domain, wordlist, concurrency=100,
                                  wildcard_ip=wildcard_ip))
            print(Fore.CYAN + f"    [BruteForce/Python] {len(found)} subdomains")

    finally:
        try: os.unlink(wl_file)
        except Exception: pass

    return found

def permutation_scan(domain: str, known_subs: List[str],
                      wildcard_ip: Optional[str] = None) -> List[str]:
    """
    Generate and resolve subdomain permutations using dnsgen or altdns,
    with a Python fallback generator.
    """
    print(Fore.CYAN + f"    [Permutations] generating from {len(known_subs)} known subdomains...")
    found: List[str] = []

    if not known_subs:
        return []

    # Write known subs to file
    with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as tf:
        for s in known_subs:
            tf.write(s + "\n")
        subs_file = tf.name

    perm_candidates: Set[str] = set()

    try:
        # dnsgen (ProjectDiscovery)
        if shutil.which("dnsgen"):
            out = run_subprocess_capture(["dnsgen", subs_file], timeout=120)
            for l in out.splitlines():
                l = l.strip().lower()
                if l and is_valid_hostname(l): perm_candidates.add(l)
            print(Fore.CYAN + f"    [dnsgen] {len(perm_candidates)} permutations")

        # altdns
        elif shutil.which("altdns"):
            with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as of:
                out_file = of.name
            try:
                run_subprocess_capture(
                    ["altdns", "-i", subs_file, "-o", out_file,
                     "-w", "/usr/share/altdns/words.txt"], timeout=120)
                if os.path.exists(out_file):
                    with open(out_file, "r") as fh:
                        for l in fh:
                            l = l.strip().lower()
                            if l and is_valid_hostname(l): perm_candidates.add(l)
                print(Fore.CYAN + f"    [altdns] {len(perm_candidates)} permutations")
            finally:
                try: os.unlink(out_file)
                except Exception: pass

        else:
            # Python fallback: simple word-alteration permutations
            mutation_words = [
                "dev","staging","test","prod","api","v1","v2","new","old",
                "beta","alpha","admin","internal","corp","us","eu","ap",
                "backup","cdn","static","cloud","secure","vpn","app","web",
                "2","3","0","old2","backup2","demo","uat","qa","sandbox",
            ]
            for sub in known_subs:
                te = tldextract.extract(sub)
                base = te.subdomain
                if not base: continue
                parts = base.split(".")
                for word in mutation_words:
                    perm_candidates.add(f"{base}-{word}.{domain}")
                    perm_candidates.add(f"{word}-{base}.{domain}")
                    perm_candidates.add(f"{base}{word}.{domain}")
                    if len(parts) > 1:
                        perm_candidates.add(f"{word}.{parts[-1]}.{domain}")
            print(Fore.CYAN + f"    [Permutations/Python] {len(perm_candidates)} candidates")

        if perm_candidates:
            # Resolve permutations
            resolved = asyncio.run(
                _bruteforce_async(domain,
                                  [tldextract.extract(c).subdomain for c in perm_candidates
                                   if tldextract.extract(c).subdomain],
                                  concurrency=100, wildcard_ip=wildcard_ip))
            found = resolved
            print(Fore.CYAN + f"    [Permutations] {len(found)} new subdomains resolved")
    finally:
        try: os.unlink(subs_file)
        except Exception: pass

    return found

# ═══════════════════════════════════════════════════════════════════════════════
#  DNSX VERIFICATION
# ═══════════════════════════════════════════════════════════════════════════════
def verify_with_dnsx(subdomains: List[str]) -> List[str]:
    """Use dnsx to verify which subdomains actually resolve."""
    if not shutil.which("dnsx"):
        print(Fore.YELLOW + "    [DNSX] not installed — skipping verification")
        return subdomains
    with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as tf:
        for s in subdomains:
            tf.write(s + "\n")
        tmpfile = tf.name
    try:
        out = run_subprocess_capture(
            ["dnsx", "-l", tmpfile, "-silent", "-a", "-resp"], timeout=180)
        resolved = []
        for line in out.splitlines():
            line = line.strip()
            if not line: continue
            host = line.split()[0].strip().lower()
            if host and is_valid_hostname(host):
                resolved.append(host)
        if resolved:
            print(Fore.CYAN + f"    [DNSX] {len(resolved)}/{len(subdomains)} subdomains verified")
            return resolved
        return subdomains
    except Exception as e:
        print(Fore.YELLOW + f"    [DNSX] error: {e}")
        return subdomains
    finally:
        try: os.unlink(tmpfile)
        except Exception: pass

# ═══════════════════════════════════════════════════════════════════════════════
#  CLI TOOL WRAPPERS (subdomain finders)
# ═══════════════════════════════════════════════════════════════════════════════
def fetch_amass_passive(domain: str) -> List[str]:
    if not shutil.which("amass"): return []
    out = _try_cli(["amass", "enum", "-passive", "-norecursive",
                    "-timeout", "120", "-silent", "-d", domain],
                   retries=2, delay=1.0, timeout=130, suppress_stderr=True)
    return [l.strip() for l in out.splitlines() if l.strip()]

def fetch_amass_active(domain: str) -> List[str]:
    if not shutil.which("amass"): return []
    out = _try_cli(["amass", "enum", "-active", "-timeout", "120",
                    "-max-dns-queries", "500", "-silent", "-d", domain],
                   retries=1, delay=1.0, timeout=130, suppress_stderr=True)
    return [l.strip() for l in out.splitlines() if l.strip()]

def fetch_assetfinder(domain: str) -> List[str]:
    if not shutil.which("assetfinder"): return []
    out = _try_cli(["assetfinder", domain], timeout=60)
    return [l.strip() for l in out.splitlines() if l.strip()]

def fetch_subfinder(domain: str) -> List[str]:
    if not shutil.which("subfinder"): return []
    out = _try_cli(["subfinder", "-d", domain, "-silent"], timeout=90)
    return [l.strip() for l in out.splitlines() if l.strip()]

def fetch_findomain(domain: str) -> List[str]:
    """findomain — fast subdomain finder (Rust binary)."""
    binary = shutil.which("findomain") or shutil.which("findomain-linux")
    if not binary: return []
    out = _try_cli([binary, "-t", domain, "--quiet"], timeout=90)
    hosts = [l.strip().lower() for l in out.splitlines()
             if l.strip() and is_valid_hostname(l.strip())]
    print(Fore.CYAN + f"    [findomain] {len(hosts)} subdomains")
    return hosts

# ═══════════════════════════════════════════════════════════════════════════════
#  CLI TOOL WRAPPERS (endpoint crawlers)
# ═══════════════════════════════════════════════════════════════════════════════
def fetch_waybackurls(domain: str) -> List[str]:
    if not shutil.which("waybackurls"): return []
    out = _try_cli(["waybackurls"], input_text=domain + "\n")
    return _filter_url_lines(out.splitlines())

def fetch_gau(domain: str) -> List[str]:
    primary = shutil.which("getallurls")
    fallback = shutil.which("gau")
    if not primary and not fallback:
        print(Fore.YELLOW + "    [gau] neither 'getallurls' nor 'gau' found in PATH")
        return []
    binary = primary or fallback
    cmd = [binary, "-subs", domain] if "getallurls" in binary else [binary, domain]
    out = _try_cli(cmd, retries=2, delay=0.8, timeout=90)
    if not out or not out.strip(): return []
    urls = []
    for line in out.splitlines():
        line = line.strip()
        if not line: continue
        if line.startswith(("http://", "https://")):
            urls.append(normalize_url(line))
    print(Fore.CYAN + f"    [gau] {len(urls)} URLs")
    return urls

def fetch_gospider(domain_or_url: str) -> List[str]:
    if not shutil.which("gospider"): return []
    results: Set[str] = set()
    url_rx = re.compile(r"https?://[^\s'\"<>]+", re.I)
    for scheme in ("https://", "http://"):
        target = domain_or_url if domain_or_url.startswith("http") else (scheme + domain_or_url)
        if not target.endswith("/"): target += "/"
        outdir = tempfile.mkdtemp(prefix="gospider_")
        try:
            cmd = ["gospider", "-s", target, "-o", outdir,
                   "-c", "10", "-d", "1", "--other-source", "--include-subs"]
            subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            for root_dir, _, files in os.walk(outdir):
                for fname in files:
                    try:
                        with open(os.path.join(root_dir, fname), "r",
                                  encoding="utf-8", errors="ignore") as fh:
                            for m in url_rx.findall(fh.read()):
                                results.add(normalize_url(m))
                    except Exception: pass
        except Exception: pass
        finally:
            try: shutil.rmtree(outdir)
            except Exception: pass
    return sorted(results)

def fetch_hakrawler(domain: str) -> List[str]:
    """hakrawler with libpostal stdout noise filtered."""
    if not shutil.which("hakrawler"): return []
    host = domain.strip()
    if host.startswith(("http://", "https://")):
        host = urlparse(host).netloc
    if not is_valid_hostname(host):
        print(Fore.YELLOW + f"    [hakrawler] invalid host: {repr(domain)}")
        return []
    cmd = ["hakrawler", "-subs", "-d", "2", "-insecure"]

    def _run(url_input: str, timeout_sec: int = 60) -> List[str]:
        try:
            proc = subprocess.run(cmd, input=url_input, capture_output=True,
                                  text=True, timeout=timeout_sec)
            if proc.stderr and proc.stderr.strip():
                print(Fore.YELLOW + f"    [hakrawler] stderr: {proc.stderr.strip()[:300]}")
            return _filter_url_lines((proc.stdout or "").splitlines())
        except subprocess.TimeoutExpired:
            print(Fore.RED + f"    [hakrawler] timed out on {host}")
            return []
        except Exception as e:
            print(Fore.YELLOW + f"    [hakrawler] error: {e}")
            return []

    result = _run(f"https://{host}\n", 60)
    return result if result else _run(f"http://{host}\n", 45)

def fetch_katana(domain_or_url: str) -> List[str]:
    if not shutil.which("katana"): return []
    target = domain_or_url if domain_or_url.startswith("http") else "https://" + domain_or_url
    out = _try_cli(["katana", "-u", target, "-d", "2", "-silent"], timeout=60)
    return _filter_url_lines(out.splitlines())

def fetch_sitemap(sitemap_url: str, timeout: float = 12.0) -> List[str]:
    try:
        r = httpx.get(sitemap_url, timeout=timeout, follow_redirects=True)
        if r.status_code != 200: return []
        root = ET.fromstring(r.content)
        return [child.text.strip() for child in root.iter()
                if child.tag.lower().endswith("loc") and child.text]
    except Exception: return []

def fetch_robots_and_sitemaps(hosts: Set[str], timeout: float = 10.0) -> List[str]:
    found = []
    for host in hosts:
        base = urlparse(host if host.startswith("http") else "http://" + host)
        for scheme in ("https", "http"):
            robots_url = f"{scheme}://{base.netloc}/robots.txt"
            try:
                r = httpx.get(robots_url, timeout=timeout, follow_redirects=True)
                if r.status_code != 200: continue
                visited = set()
                for line in r.text.splitlines():
                    l = line.strip()
                    if l.lower().startswith("sitemap:"):
                        sm = l.split(":", 1)[1].strip()
                        if sm not in visited:
                            visited.add(sm)
                            found += fetch_sitemap(sm)
                    elif l.lower().startswith("disallow:"):
                        path = l.split(":", 1)[1].strip()
                        if path:
                            found.append(urljoin(f"{scheme}://{base.netloc}", path))
                found.append(robots_url)
            except Exception: continue
    return found

# ═══════════════════════════════════════════════════════════════════════════════
#  OTX & URLScan (endpoint collection)
# ═══════════════════════════════════════════════════════════════════════════════
def scan_json_for_urls(obj, out: Set[str]):
    if isinstance(obj, str):
        if obj.startswith(("http://", "https://")):
            out.add(obj)
    elif isinstance(obj, dict):
        for v in obj.values(): scan_json_for_urls(v, out)
    elif isinstance(obj, list):
        for e in obj: scan_json_for_urls(e, out)

def fetch_otx_full(domain: str, api_key: Optional[str], limit: int = 200) -> List[str]:
    urls: Set[str] = set()
    headers = {"X-OTX-API-KEY": api_key} if api_key else {}
    for ep in [f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list",
               f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general"]:
        try:
            r = httpx.get(ep, headers=headers, timeout=20)
            if r.status_code == 429: _time.sleep(2); continue
            if r.status_code != 200: continue
            scan_json_for_urls(r.json(), urls)
            _time.sleep(0.2)
        except Exception: continue
        if len(urls) >= limit: break
    return [normalize_url(u) for u in list(urls)[:limit]]

def fetch_urlscan(domain: str, api_key: Optional[str], limit: int = 200) -> List[str]:
    urls: Set[str] = set()
    headers = {"API-Key": api_key} if api_key else {}
    try:
        r = httpx.get("https://urlscan.io/api/v1/search/",
                      headers=headers, params={"q": f"domain:{domain}"}, timeout=25)
        if r.status_code == 401:
            print(Fore.YELLOW + "    [urlscan] 401 — set URLSCAN_API_KEY")
            return []
        if r.status_code != 200: return []
        for item in r.json().get("results", []):
            for u in [item.get("page", {}).get("url"), item.get("task", {}).get("url")]:
                if u: urls.add(u)
            scan_json_for_urls(item, urls)
            if len(urls) >= limit: break
    except Exception: pass
    return [normalize_url(u) for u in list(urls)[:limit]]

# ═══════════════════════════════════════════════════════════════════════════════
#  ASN ENRICHMENT
# ═══════════════════════════════════════════════════════════════════════════════
ASN_RE = re.compile(r"AS(\d+)", re.I)

def resolve_host_to_ips(host: str) -> List[str]:
    ips = set()
    try:
        for res in socket.getaddrinfo(host, None):
            ip = res[4][0]
            if ":" not in ip: ips.add(ip)
    except Exception: pass
    return list(ips)

def get_asns_from_ips(ips: List[str]) -> Set[str]:
    asns = set()
    headers = {"Authorization": f"Bearer {IPINFO_TOKEN}"} if IPINFO_TOKEN else {}
    for ip in ips:
        try:
            r = httpx.get(f"https://ipinfo.io/{ip}/json", headers=headers, timeout=8)
            if r.status_code != 200: continue
            org = r.json().get("org") or ""
            m = ASN_RE.search(org)
            if m: asns.add("AS" + m.group(1))
        except Exception: continue
    return asns

def amass_enum_for_asn(asn: str, domain: str) -> List[str]:
    if not shutil.which("amass"): return []
    found = set()
    for cmd in [
        ["amass", "enum", "-passive", "-norecursive", "-asn", asn, "-d", domain],
        ["amass", "intel", "-asn", asn],
    ]:
        out = _try_cli(cmd, retries=1, delay=0.5, timeout=90, suppress_stderr=True)
        for l in out.splitlines():
            l = l.strip()
            if l and "." in l and " " not in l: found.add(l)
    return sorted(found)

# ═══════════════════════════════════════════════════════════════════════════════
#  SENSITIVE URL DETECTION
# ═══════════════════════════════════════════════════════════════════════════════
SENSITIVE_KEYWORDS = [
    '.env','wp-config','config.php','.git','id_rsa','web.config','backup',
    '.sql','.zip','pass','cred','credentials','password','passwd','shadow',
    '.htpasswd','docker-compose.yml','kubeconfig','api','user'
]
SENSITIVE_PATH_COMPONENTS = [
    'admin','login','config','backup','db','.git','.env','wp-admin',
    'auth','token','user','database'
]

def looks_sensitive(url: str) -> Tuple[bool, str]:
    lower = url.lower()
    for kw in SENSITIVE_KEYWORDS:
        if kw in lower: return True, f"keyword:{kw}"
    try:
        p = urlparse(lower if lower.startswith("http") else ("http://" + lower))
        for comp in [c for c in p.path.split("/") if c]:
            for sk in SENSITIVE_PATH_COMPONENTS:
                if sk in comp: return True, f"path_component:{sk}"
    except Exception: pass
    return False, ""

# ═══════════════════════════════════════════════════════════════════════════════
#  ALIVE CHECKS
# ═══════════════════════════════════════════════════════════════════════════════
async def _alive_single(url: str, client: httpx.AsyncClient,
                         sem: asyncio.Semaphore, timeout: float):
    async with sem:
        try:
            try: r = await client.head(url, follow_redirects=True, timeout=timeout)
            except Exception:
                if HEAD_RETRY_TO_GET:
                    r = await client.get(url, follow_redirects=True, timeout=timeout)
                else: return url, None
            return url, r.status_code
        except Exception: return url, None

async def gather_alive(urls: List[str], concurrency: int, timeout: float):
    sem = asyncio.Semaphore(concurrency)
    limits = httpx.Limits(max_keepalive_connections=concurrency,
                          max_connections=concurrency*2)
    out = []
    async with httpx.AsyncClient(verify=False, limits=limits) as client:
        tasks = [_alive_single(u, client, sem, timeout) for u in urls]
        for f in asyncio.as_completed(tasks):
            try: out.append(await f)
            except Exception: continue
    return out

async def check_domain_light(domain: str, client: httpx.AsyncClient,
                               sem: asyncio.Semaphore, timeout: float):
    async with sem:
        for scheme in ["https://", "http://"]:
            url = scheme + domain + "/"
            try:
                try: r = await client.head(url, follow_redirects=True, timeout=timeout)
                except Exception:
                    if HEAD_RETRY_TO_GET:
                        r = await client.get(url, follow_redirects=True, timeout=timeout)
                    else: r = None
                if r is not None: return domain, r.status_code
            except Exception: continue
        return domain, None

async def gather_domains(domains: List[str], concurrency: int, timeout: float):
    sem = asyncio.Semaphore(concurrency)
    limits = httpx.Limits(max_keepalive_connections=concurrency,
                          max_connections=concurrency*2)
    results = []
    async with httpx.AsyncClient(verify=False, limits=limits) as client:
        tasks = [check_domain_light(d, client, sem, timeout) for d in domains]
        for f in asyncio.as_completed(tasks):
            try: results.append(await f)
            except Exception: continue
    return results

# ═══════════════════════════════════════════════════════════════════════════════
#  ENDPOINT COLLECTOR (per-subdomain)
# ═══════════════════════════════════════════════════════════════════════════════
def collect_for_subdomain(sub: str, args,
                           otx_key, urlscan_key
                           ) -> Tuple[Set[str], List[Tuple[str,str]], Dict[str,int]]:
    collected: Set[str] = set()
    tool_counts: Dict[str,int] = defaultdict(int)

    if not getattr(args, "no_external_tools", False):
        for name, fn in [
            ("waybackurls", lambda: fetch_waybackurls(sub)),
            ("gau",         lambda: fetch_gau(sub)),
            ("gospider",    lambda: fetch_gospider(sub)),
            ("hakrawler",   lambda: fetch_hakrawler(sub)),
            ("katana",      lambda: fetch_katana(sub)),
        ]:
            try:
                urls = fn()
                for u in urls: collected.add(normalize_url(u))
                tool_counts[name] += len(urls)
            except Exception: pass

    for name, fn in [
        ("OTX",       lambda: fetch_otx_full(sub, otx_key, args.otx_limit)),
        ("URLScan",   lambda: fetch_urlscan(sub, urlscan_key, args.urlscan_limit)),
        ("wayback_cdx", lambda: fetch_wayback_cdx(sub)),
        ("CommonCrawl", lambda: fetch_commoncrawl(sub)),
    ]:
        try:
            urls = fn()
            for u in urls:
                if u: collected.add(normalize_url(u))
            tool_counts[name] += len(urls)
        except Exception: pass

    # Robots / sitemaps
    try:
        hosts = {extract_host(u) for u in collected if u}
        rb = fetch_robots_and_sitemaps(hosts, timeout=args.timeout)
        for u in rb:
            if u: collected.add(normalize_url(u))
        tool_counts['robots_sitemaps'] += len(rb)
    except Exception: pass

    collected.discard("")

    sensitive: List[Tuple[str,str]] = []
    for u in sorted(collected):
        ok, why = looks_sensitive(u)
        if ok: sensitive.append((u, why))
    return collected, sensitive, dict(tool_counts)

# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN SUBDOMAIN DISCOVERY ENGINE
# ═══════════════════════════════════════════════════════════════════════════════
def run_subdomain_discovery(domain: str, company: str, args,
                             api_keys: Dict[str, str]) -> Set[str]:
    """
    Master subdomain discovery function.
    Runs all enabled sources and returns a deduplicated set of valid hostnames.
    """
    subdomains: Set[str] = {domain}
    source_counts: Dict[str, int] = {}

    def _add(name: str, hosts: List[str]):
        valid = [h.lower() for h in hosts if is_valid_hostname(h)]
        for h in valid: subdomains.add(h)
        source_counts[name] = len(valid)
        if valid:
            print(Fore.CYAN + f"  ✓ [{name}] added {len(valid)} subdomains")

    # ── Phase 1: CLI tools ───────────────────────────────────────────────────
    print(Fore.MAGENTA + "\n[Phase 1] CLI-based subdomain tools")

    if not args.no_amass_passive:
        _add("amass-passive", fetch_amass_passive(domain))
    if not args.no_amass_active:
        _add("amass-active", fetch_amass_active(domain))
    if not args.no_assetfinder:
        _add("assetfinder", fetch_assetfinder(domain))
    if not args.no_subfinder:
        _add("subfinder", fetch_subfinder(domain))
    _add("findomain", fetch_findomain(domain))

    # ── Phase 2: Free passive APIs ───────────────────────────────────────────
    print(Fore.MAGENTA + "\n[Phase 2] Free passive API sources")

    _add("crt.sh",         fetch_crtsh(domain))
    _add("hackertarget",   fetch_hackertarget(domain))
    _add("certspotter",    fetch_certspotter(domain))
    _add("rapiddns",       fetch_rapiddns(domain))
    _add("bufferover",     fetch_bufferover(domain))
    _add("threatminer",    fetch_threatminer(domain))
    _add("threatcrowd",    fetch_threatcrowd(domain))
    _add("alienvault-dns", fetch_alienvault_subdomains(domain, api_keys.get("otx")))
    _add("leakix",         fetch_leakix(domain, api_keys.get("leakix")))

    # ── Phase 3: API-key sources ─────────────────────────────────────────────
    print(Fore.MAGENTA + "\n[Phase 3] API-key based sources")

    if api_keys.get("shodan"):
        _add("shodan-dns", fetch_shodan_subdomains(domain, api_keys["shodan"]))
    if api_keys.get("securitytrails"):
        _add("securitytrails", fetch_securitytrails(domain, api_keys["securitytrails"]))
    if api_keys.get("virustotal"):
        _add("virustotal", fetch_virustotal(domain, api_keys["virustotal"]))
    if api_keys.get("fullhunt"):
        _add("fullhunt", fetch_fullhunt(domain, api_keys["fullhunt"]))
    if api_keys.get("binaryedge"):
        _add("binaryedge", fetch_binaryedge(domain, api_keys["binaryedge"]))
    if api_keys.get("censys_id") and api_keys.get("censys_secret"):
        _add("censys", fetch_censys_subdomains(
            domain, api_keys["censys_id"], api_keys["censys_secret"]))
    if api_keys.get("chaos"):
        _add("chaos", fetch_chaos(domain, api_keys["chaos"]))
    if api_keys.get("zoomeye"):
        _add("zoomeye", fetch_zoomeye(domain, api_keys["zoomeye"]))

    # ── Phase 4: Company name discovery ─────────────────────────────────────
    if company:
        print(Fore.MAGENTA + f"\n[Phase 4] Company-name discovery for '{company}'")
        _add("crt.sh/org",       fetch_crtsh_org(company))
        _add("reversewhois",     fetch_reversewhois_viewdns(company))
        _add("theharvester",     fetch_theharvester(domain, company))
        if api_keys.get("shodan"):
            _add("shodan/org",   fetch_shodan_org(company, api_keys["shodan"]))
        if api_keys.get("censys_id") and api_keys.get("censys_secret"):
            _add("censys/org",   fetch_censys_org(
                company, api_keys["censys_id"], api_keys["censys_secret"]))
    else:
        print(Fore.YELLOW + "\n[Phase 4] Skipped (no --company name provided)")

    # ── Phase 5: Active techniques ───────────────────────────────────────────
    print(Fore.MAGENTA + "\n[Phase 5] Active discovery techniques")

    if not getattr(args, "no_zone_transfer", False):
        zt = attempt_zone_transfer(domain)
        _add("zone-transfer", zt)

    # Wildcard detection
    wildcard_ip = detect_wildcard(domain)

    # DNS bruteforce
    if not getattr(args, "no_bruteforce", False):
        wordlist = BUILTIN_WORDLIST
        if getattr(args, "wordlist", None) and os.path.isfile(args.wordlist):
            print(Fore.CYAN + f"    [BruteForce] loading external wordlist: {args.wordlist}")
            with open(args.wordlist, "r", errors="ignore") as fh:
                external = [l.strip() for l in fh if l.strip()]
            # Merge and deduplicate
            wordlist = list(dict.fromkeys(BUILTIN_WORDLIST + external))
        bf = bruteforce_subdomains(domain, wordlist, wildcard_ip=wildcard_ip)
        _add("bruteforce", bf)
    else:
        print(Fore.YELLOW + "    [BruteForce] skipped (--no-bruteforce)")

    # ── Phase 6: ASN enrichment ──────────────────────────────────────────────
    print(Fore.MAGENTA + "\n[Phase 6] ASN enrichment")

    # Normalize before ASN so we work with clean hostnames
    subdomains = normalize_subdomain_set(subdomains, domain)

    all_ips: Set[str] = set()
    for host in sorted(subdomains):
        for ip in resolve_host_to_ips(host): all_ips.add(ip)
    if all_ips:
        print(Fore.CYAN + f"    Resolved {len(all_ips)} IPs; querying ipinfo for ASNs...")
        asns = get_asns_from_ips(list(all_ips))
        if asns:
            print(Fore.CYAN + f"    ASNs found: {', '.join(sorted(asns))}")
            for asn in sorted(asns):
                _add(f"amass/asn-{asn}", amass_enum_for_asn(asn, domain))
        else:
            print(Fore.YELLOW + "    No ASNs found (possible rate-limit)")
    else:
        print(Fore.YELLOW + "    No IPs resolved — skipping ASN enrichment")

    # ── Phase 7: Permutation scanning ───────────────────────────────────────
    if not getattr(args, "no_permutations", False):
        print(Fore.MAGENTA + "\n[Phase 7] Subdomain permutation scanning")
        subdomains = normalize_subdomain_set(subdomains, domain)
        known = [s for s in sorted(subdomains) if s != domain][:200]  # cap for speed
        perms = permutation_scan(domain, known, wildcard_ip=wildcard_ip)
        _add("permutations", perms)
    else:
        print(Fore.YELLOW + "\n[Phase 7] Permutations skipped (--no-permutations)")

    # ── Final normalization ───────────────────────────────────────────────────
    subdomains = normalize_subdomain_set(subdomains, domain)

    # ── Phase 8: DNSX verification (optional) ───────────────────────────────
    if getattr(args, "dnsx_verify", False):
        print(Fore.MAGENTA + "\n[Phase 8] DNSX verification pass")
        verified = verify_with_dnsx(sorted(subdomains))
        subdomains = set(verified)
        subdomains.add(domain)  # always keep root
    else:
        print(Fore.YELLOW + "\n[Phase 8] DNSX verification skipped (use --dnsx-verify to enable)")

    # Print source summary
    print(Fore.MAGENTA + "\n[Subdomain Source Summary]")
    for src, count in sorted(source_counts.items(), key=lambda x: -x[1]):
        bar = "█" * min(30, count // max(1, max(source_counts.values()) // 30))
        print(f"  {Fore.CYAN}{src:<25}{Style.RESET_ALL} {bar} {count}")

    return subdomains

# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════════════
def main():
    parser = argparse.ArgumentParser(
        description="EndpointGalaxy v4.0 — Maximum subdomain + endpoint discovery",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full scan with company name (finds all related domains)
  python endpoint_galaxy.py example.com --company "Example Corp" --mode both

  # Subdomain-only with API keys
  python endpoint_galaxy.py example.com --mode subdomains \\
      --shodan-key KEY --securitytrails-key KEY --virustotal-key KEY

  # Fast scan (no bruteforce, no permutations)
  python endpoint_galaxy.py example.com --no-bruteforce --no-permutations

  # Custom wordlist + DNSX verification
  python endpoint_galaxy.py example.com --wordlist /path/to/wordlist.txt --dnsx-verify

Environment variables (alternative to flags):
  SHODAN_API_KEY, SECURITYTRAILS_API_KEY, VIRUSTOTAL_API_KEY,
  FULLHUNT_API_KEY, BINARYEDGE_API_KEY, CHAOS_API_KEY,
  CENSYS_API_ID, CENSYS_API_SECRET, ZOOMEYE_API_KEY,
  OTX_API_KEY, URLSCAN_API_KEY, LEAKIX_API_KEY, IPINFO_TOKEN
"""
    )
    # Target
    parser.add_argument("domain", help="Target domain (e.g. example.com)")
    parser.add_argument("--company", default="",
                        help="Company/organization name for reverse WHOIS, CT org search, Shodan org search, etc.")
    parser.add_argument("--mode", choices=["subdomains", "endpoints", "both"],
                        default="both",
                        help="What to run: subdomains, endpoints, or both (default: both)")

    # Alive / HTTP
    parser.add_argument("--alive", action="store_true",
                        help="Probe all endpoints for HTTP status codes")
    parser.add_argument("--threads", type=int, default=THREADS_DEFAULT)
    parser.add_argument("--domain-concurrency", type=int, default=DOMAIN_CONCURRENCY_DEFAULT)
    parser.add_argument("--timeout", type=float, default=HTTP_TIMEOUT_DEFAULT)

    # Tool toggles
    parser.add_argument("--no-external-tools", action="store_true")
    parser.add_argument("--no-amass-passive", action="store_true")
    parser.add_argument("--no-amass-active", action="store_true")
    parser.add_argument("--no-assetfinder", action="store_true")
    parser.add_argument("--no-subfinder", action="store_true")

    # Active technique toggles
    parser.add_argument("--no-zone-transfer", action="store_true",
                        help="Skip DNS zone transfer attempts")
    parser.add_argument("--no-bruteforce", action="store_true",
                        help="Skip DNS bruteforce")
    parser.add_argument("--wordlist", default="",
                        help="Path to custom wordlist for DNS bruteforce "
                             "(merged with built-in 400-word list)")
    parser.add_argument("--no-permutations", action="store_true",
                        help="Skip subdomain permutation scanning")
    parser.add_argument("--dnsx-verify", action="store_true",
                        help="Run DNSX verification pass to strip dead subdomains")

    # API keys
    parser.add_argument("--otx-key",             default="", help="AlienVault OTX API key")
    parser.add_argument("--urlscan-key",          default="", help="URLScan.io API key")
    parser.add_argument("--shodan-key",           default="", help="Shodan API key")
    parser.add_argument("--securitytrails-key",   default="", help="SecurityTrails API key")
    parser.add_argument("--virustotal-key",       default="", help="VirusTotal API key (v3)")
    parser.add_argument("--fullhunt-key",         default="", help="FullHunt.io API key")
    parser.add_argument("--binaryedge-key",       default="", help="BinaryEdge API key")
    parser.add_argument("--chaos-key",            default="", help="ProjectDiscovery Chaos API key")
    parser.add_argument("--censys-id",            default="", help="Censys API ID")
    parser.add_argument("--censys-secret",        default="", help="Censys API secret")
    parser.add_argument("--zoomeye-key",          default="", help="ZoomEye API key")
    parser.add_argument("--leakix-key",           default="", help="LeakIX API key")

    # Limits
    parser.add_argument("--otx-limit",     type=int, default=200)
    parser.add_argument("--urlscan-limit", type=int, default=200)

    args = parser.parse_args()

    domain = args.domain.strip().lower()
    company = args.company.strip()
    base_out = os.path.abspath(domain)
    os.makedirs(base_out, exist_ok=True)

    # Collect API keys (flag > env var)
    api_keys = {
        "otx":             args.otx_key            or os.getenv("OTX_API_KEY", ""),
        "urlscan":         args.urlscan_key         or os.getenv("URLSCAN_API_KEY", ""),
        "shodan":          args.shodan_key          or os.getenv("SHODAN_API_KEY", ""),
        "securitytrails":  args.securitytrails_key  or os.getenv("SECURITYTRAILS_API_KEY", ""),
        "virustotal":      args.virustotal_key      or os.getenv("VIRUSTOTAL_API_KEY", ""),
        "fullhunt":        args.fullhunt_key        or os.getenv("FULLHUNT_API_KEY", ""),
        "binaryedge":      args.binaryedge_key      or os.getenv("BINARYEDGE_API_KEY", ""),
        "chaos":           args.chaos_key           or os.getenv("CHAOS_API_KEY", ""),
        "censys_id":       args.censys_id           or os.getenv("CENSYS_API_ID", ""),
        "censys_secret":   args.censys_secret       or os.getenv("CENSYS_API_SECRET", ""),
        "zoomeye":         args.zoomeye_key         or os.getenv("ZOOMEYE_API_KEY", ""),
        "leakix":          args.leakix_key          or os.getenv("LEAKIX_API_KEY", ""),
    }

    # Print which API keys are active
    active_keys = [k for k, v in api_keys.items() if v]
    if active_keys:
        print(Fore.GREEN + f"[+] Active API keys: {', '.join(active_keys)}")
    else:
        print(Fore.YELLOW + "[!] No API keys provided. Add keys for much better coverage.")

    if company:
        print(Fore.GREEN + f"[+] Company mode enabled: '{company}'")

    print(Fore.GREEN +
          f"[+] Starting EndpointGalaxy v4.0 for {domain} "
          f"at {datetime.now(timezone.utc).isoformat()}")
    print(Fore.GREEN + f"[+] Mode: {args.mode} | Output: {base_out}/\n")

    do_subdomains = args.mode in ("subdomains", "both")
    do_endpoints  = args.mode in ("endpoints",  "both")

    subdomains: Set[str] = {domain}

    # ── SUBDOMAIN DISCOVERY ───────────────────────────────────────────────────
    if do_subdomains:
        subdomains = run_subdomain_discovery(domain, company, args, api_keys)

        sd_list = sorted(subdomains)
        write_lines(os.path.join(base_out, "subdomains.txt"), sd_list)
        print(Fore.MAGENTA +
              f"\n[saved] {len(sd_list)} subdomains → "
              f"{os.path.join(base_out, 'subdomains.txt')}")

    # Subdomains-only exit
    if not do_endpoints:
        all_hosts = sorted({extract_host("http://" + s) for s in subdomains if s})
        domain_lines: List[str] = []
        if all_hosts:
            try:
                domain_results = asyncio.run(
                    gather_domains(all_hosts, args.domain_concurrency, args.timeout))
            except Exception:
                domain_results = []
            for host, code in sorted(domain_results or [], key=lambda x: x[0]):
                domain_lines.append(
                    ("ERR" if code is None else str(code)) + f"\t{host}")
            if not domain_results:
                for h in all_hosts:
                    try: domain_lines.append(f"RESOLVE:{socket.gethostbyname(h)}\t{h}")
                    except Exception: domain_lines.append(f"ERR\t{h}")
        write_lines(os.path.join(base_out, "domains.txt"), domain_lines)
        print(Fore.MAGENTA +
              f"[saved] {len(domain_lines)} hosts → "
              f"{os.path.join(base_out, 'domains.txt')}")
        print(Fore.GREEN + "[+] Subdomain-only mode complete.")
        return

    # ── ENDPOINT COLLECTION ───────────────────────────────────────────────────
    print(Fore.MAGENTA + "\n[Endpoint Collection Phase]")

    target_subs = sorted(subdomains) if do_subdomains else [domain]
    print(Fore.CYAN + f"[*] Collecting endpoints across {len(target_subs)} target(s)...")

    aggregated_endpoints: Set[str] = set()
    aggregated_sensitive: List[Tuple[str,str]] = []
    aggregated_tool_counts: Dict[str,int] = defaultdict(int)

    for sub in target_subs:
        print(Fore.BLUE + f"[>>] {sub}")
        try:
            eps, sens, counts = collect_for_subdomain(
                sub, args, api_keys.get("otx"), api_keys.get("urlscan"))
            aggregated_endpoints.update(eps)
            aggregated_sensitive.extend(sens)
            for k, v in counts.items():
                aggregated_tool_counts[k] += v
        except Exception as e:
            print(Fore.RED + f"    [!] error on {sub}: {e}")

    aggregated_endpoints.discard("")

    # Scope filter
    def _in_scope(u: str) -> bool:
        try:
            host = extract_host(u).lower()
            return host == domain or host.endswith("." + domain)
        except Exception: return False

    all_eps = sorted(aggregated_endpoints)
    in_scope  = [u for u in all_eps if _in_scope(u)]
    excluded  = [u for u in all_eps if not _in_scope(u)]

    print(Fore.CYAN +
          f"[scope] {len(in_scope)} in-scope, {len(excluded)} out-of-scope")

    write_lines(os.path.join(base_out, "all_endpoints.txt"), in_scope)
    print(Fore.MAGENTA +
          f"[saved] {len(in_scope)} endpoints → "
          f"{os.path.join(base_out, 'all_endpoints.txt')}")
    if excluded:
        write_lines(os.path.join(base_out, "excluded_endpoints.txt"), excluded)
        print(Fore.YELLOW +
              f"[excluded] {len(excluded)} → "
              f"{os.path.join(base_out, 'excluded_endpoints.txt')}")

    aggregated_sensitive = [
        (u, w) for u, w in aggregated_sensitive if _in_scope(u)]

    # domains.txt
    all_hosts = sorted({extract_host(u) for u in in_scope if u})
    print(Fore.CYAN + f"[domains] {len(all_hosts)} unique hosts from in-scope endpoints")
    domain_lines: List[str] = []
    if all_hosts:
        try:
            domain_results = asyncio.run(
                gather_domains(all_hosts, args.domain_concurrency, args.timeout))
        except Exception as e:
            print(Fore.YELLOW + f"[domains] error: {e} — falling back to DNS")
            domain_results = []
        if domain_results:
            for host, code in sorted(domain_results, key=lambda x: x[0]):
                domain_lines.append(
                    ("ERR" if code is None else str(code)) + f"\t{host}")
        else:
            for h in all_hosts:
                try: domain_lines.append(f"RESOLVE:{socket.gethostbyname(h)}\t{h}")
                except Exception: domain_lines.append(f"ERR\t{h}")
    else:
        try: domain_lines.append(f"RESOLVE:{socket.gethostbyname(domain)}\t{domain}")
        except Exception: domain_lines.append(f"ERR\t{domain}")

    write_lines(os.path.join(base_out, "domains.txt"), domain_lines)
    print(Fore.MAGENTA +
          f"[saved] {len(domain_lines)} hosts → "
          f"{os.path.join(base_out, 'domains.txt')}")

    # sensitive_files.txt
    to_probe = [(u, w) for u, w in aggregated_sensitive if not has_media_extension(u)]
    sensitive_out: List[str] = []
    if not to_probe:
        write_lines(os.path.join(base_out, "sensitive_files.txt"), [])
        print(Fore.MAGENTA + "[saved] sensitive_files.txt (0 entries)")
    else:
        max_workers = min(10, max(2, args.threads))
        probed: Dict[str, Optional[int]] = {}
        _lock = threading.Lock()
        _done = [0]
        total = len(to_probe)
        print(Fore.YELLOW + f"[sensitive] probing {total} items with {max_workers} threads...")

        def _probe(u, pause):
            try:
                with httpx.Client(verify=False, timeout=8.0, follow_redirects=True) as c:
                    try: r = c.head(u)
                    except Exception: r = None
                    if r: return r.status_code
                    try: g = c.get(u); return g.status_code if g else None
                    except Exception: return None
            except Exception: return None
            finally: _time.sleep(pause)

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
            fmap = {ex.submit(_probe, u, 0.05): u for u, _ in to_probe}
            for fut in concurrent.futures.as_completed(fmap):
                u = fmap[fut]
                try: code = fut.result()
                except Exception: code = None
                probed[u] = code
                with _lock:
                    _done[0] += 1
                    print(f"\r    [{_done[0]}/{total}]", end="", flush=True)
            print("")

        for url, why in to_probe:
            code = probed.get(url)
            sensitive_out.append(
                f"{url}\t{why}\t{'UNKNOWN' if code is None else code}")
        write_lines(os.path.join(base_out, "sensitive_files.txt"), sensitive_out)
        print(Fore.MAGENTA +
              f"[saved] sensitive_files.txt ({len(sensitive_out)})")

    # alive_endpoints.txt
    if getattr(args, "alive", False) and in_scope:
        print(Fore.YELLOW +
              f"[alive] probing {len(in_scope)} endpoints...")
        try:
            alive_results = asyncio.run(
                gather_alive(in_scope, args.threads, args.timeout))
        except Exception: alive_results = []
        alive_lines = sorted(
            [("ERR" if c is None else str(c)) + f"\t{u}"
             for u, c in alive_results],
            key=lambda x: (0 if x.startswith("ERR") else int(x.split("\t",1)[0]), x))
        write_lines(os.path.join(base_out, "alive_endpoints.txt"), alive_lines)
        print(Fore.MAGENTA +
              f"[saved] alive_endpoints.txt ({len(alive_lines)})")

    # Tool summary
    ordered = ['waybackurls','gospider','hakrawler','katana','OTX','URLScan',
               'gau','CommonCrawl','wayback_cdx','robots_sitemaps']
    parts = [f"[{t}] {aggregated_tool_counts.get(t, 0)}" for t in ordered]
    for t, v in sorted(aggregated_tool_counts.items()):
        if t not in ordered: parts.append(f"[{t}] {v}")
    print(Style.BRIGHT + Fore.GREEN + " ".join(parts))
    print(Fore.GREEN + f"\n[+] Done. All results saved under: {base_out}/")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(Fore.RED + "\n[!] Interrupted by user")
