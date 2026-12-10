#!/usr/bin/env python3
"""Backward-compatible entry point and legacy module re-exports for EndpointGalaxy."""

from __future__ import annotations

import os
import sys

_ROOT = os.path.dirname(os.path.abspath(__file__))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from endpointgalaxy.__version__ import __version__  # noqa: E402
from endpointgalaxy.cli import main  # noqa: E402
from endpointgalaxy.cli_tools import (  # noqa: E402
    amass_enum_for_asn,
    fetch_amass_active,
    fetch_amass_passive,
    fetch_assetfinder,
    fetch_findomain,
    fetch_gau,
    fetch_gau_detailed,
    fetch_gospider,
    fetch_hakrawler,
    fetch_hakrawler_detailed,
    fetch_katana,
    fetch_subfinder,
    fetch_waybackurls,
    fetch_waybackurls_detailed,
    get_asns_from_ips,
    resolve_host_to_ips,
)
from endpointgalaxy.company_discovery import (  # noqa: E402
    fetch_censys_org,
    fetch_crtsh_org,
    fetch_reversewhois_viewdns,
    fetch_shodan_org,
    fetch_theharvester,
)
from endpointgalaxy.config import (  # noqa: E402
    BUILTIN_WORDLIST,
    DOMAIN_CONCURRENCY_DEFAULT,
    HEAD_RETRY_TO_GET,
    HTTP_TIMEOUT_DEFAULT,
    IMAGE_VIDEO_EXTS,
    THREADS_DEFAULT,
)
from endpointgalaxy.dns_engine import (  # noqa: E402
    attempt_zone_transfer,
    bruteforce_subdomains,
    detect_wildcard,
    permutation_scan,
    verify_with_dnsx,
)
from endpointgalaxy.endpoints import (  # noqa: E402
    EndpointAggregator,
    collect_for_subdomain,
    fetch_commoncrawl,
    fetch_commoncrawl_detailed,
    fetch_otx_full,
    fetch_robots_and_sitemaps,
    fetch_sitemap,
    fetch_urlscan,
    fetch_wayback_cdx,
    fetch_wayback_cdx_detailed,
    gather_alive,
    gather_domains,
    has_media_extension,
    scan_json_for_urls,
)
from endpointgalaxy.engine import run_subdomain_discovery  # noqa: E402
from endpointgalaxy.preflight import run_preflight  # noqa: E402
from endpointgalaxy.sensitive import analyze_sensitive_url, looks_sensitive  # noqa: E402
from endpointgalaxy.takeover import check_subdomain_takeover, scan_takeover_candidates  # noqa: E402
from endpointgalaxy.tool_health import run_tool_health_check, update_external_tools  # noqa: E402
from endpointgalaxy.passive_sources import (  # noqa: E402
    fetch_alienvault_subdomains,
    fetch_binaryedge,
    fetch_bufferover,
    fetch_censys_subdomains,
    fetch_certspotter,
    fetch_chaos,
    fetch_crtsh,
    fetch_fullhunt,
    fetch_hackertarget,
    fetch_leakix,
    fetch_rapiddns,
    fetch_securitytrails,
    fetch_shodan_subdomains,
    fetch_threatcrowd,
    fetch_threatminer,
    fetch_virustotal,
    fetch_zoomeye,
)
from endpointgalaxy.utils import atomic_write_lines, run_subprocess_capture  # noqa: E402
from endpointgalaxy.validation import (  # noqa: E402
    extract_host,
    is_valid_hostname,
    normalize_subdomain_set,
    normalize_url,
)

write_lines = atomic_write_lines

__all__ = [
    "__version__",
    "main",
    "BUILTIN_WORDLIST",
    "THREADS_DEFAULT",
    "DOMAIN_CONCURRENCY_DEFAULT",
    "HTTP_TIMEOUT_DEFAULT",
    "HEAD_RETRY_TO_GET",
    "IMAGE_VIDEO_EXTS",
    "is_valid_hostname",
    "normalize_url",
    "extract_host",
    "normalize_subdomain_set",
    "looks_sensitive",
    "has_media_extension",
    "write_lines",
    "run_subprocess_capture",
    "run_subdomain_discovery",
    "detect_wildcard",
    "attempt_zone_transfer",
    "bruteforce_subdomains",
    "permutation_scan",
    "verify_with_dnsx",
    "collect_for_subdomain",
    "gather_alive",
    "gather_domains",
    "fetch_crtsh",
    "fetch_crtsh_org",
    "fetch_hackertarget",
    "fetch_rapiddns",
    "fetch_certspotter",
    "fetch_bufferover",
    "fetch_threatminer",
    "fetch_threatcrowd",
    "fetch_alienvault_subdomains",
    "fetch_leakix",
    "fetch_shodan_subdomains",
    "fetch_shodan_org",
    "fetch_securitytrails",
    "fetch_virustotal",
    "fetch_fullhunt",
    "fetch_binaryedge",
    "fetch_censys_subdomains",
    "fetch_censys_org",
    "fetch_chaos",
    "fetch_zoomeye",
    "fetch_reversewhois_viewdns",
    "fetch_theharvester",
    "fetch_amass_passive",
    "fetch_amass_active",
    "fetch_assetfinder",
    "fetch_subfinder",
    "fetch_findomain",
    "fetch_waybackurls",
    "fetch_gau",
    "fetch_gospider",
    "fetch_hakrawler",
    "fetch_katana",
    "fetch_wayback_cdx",
    "fetch_commoncrawl",
    "fetch_otx_full",
    "fetch_urlscan",
    "fetch_sitemap",
    "fetch_robots_and_sitemaps",
    "scan_json_for_urls",
    "resolve_host_to_ips",
    "get_asns_from_ips",
    "amass_enum_for_asn",
]

if __name__ == "__main__":
    sys.exit(main())
