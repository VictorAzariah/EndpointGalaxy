"""Command-line interface, aligned grouped help formatter, and entry point."""

from __future__ import annotations

import argparse
import importlib
import os
import shutil
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from .__version__ import APP_NAME, __version__
from .config import (
    BUILTIN_WORDLIST,
    DOMAIN_CONCURRENCY_DEFAULT,
    DNS_TIMEOUT_DEFAULT,
    HTTP_TIMEOUT_DEFAULT,
    RETRIES_DEFAULT,
    THREADS_DEFAULT,
    resolve_api_keys,
)
from .utils import COLORS, DiagnosticLogger, configure_colors, safe_print
from .validation import extract_target_domain

FULL_BANNER = r"""
███████╗███╗░░██╗██████╗░██████╗░░█████╗░██╗███╗░░██╗████████╗░██████╗░░█████╗░██╗░░░░░░█████╗░██╗░░██╗██╗░░░██╗
██╔════╝████╗░██║██╔══██╗██╔══██╗██╔══██╗██║████╗░██║╚══██╔══╝██╔════╝░██╔══██╗██║░░░░░██╔══██╗╚██╗██╔╝╚██╗░██╔╝
█████╗░░██╔██╗██║██║░░██║██████╔╝██║░░██║██║██╔██╗██║░░░██║░░░██║░░██╗░███████║██║░░░░░███████║░╚███╔╝░░╚████╔╝░
██╔══╝░░██║╚████║██║░░██║██╔═══╝░██║░░██║██║██║╚████║░░░██║░░░██║░░╚██╗██╔══██║██║░░░░░██╔══██║░██╔██╗░░░╚██╔╝░░
███████╗██║░╚███║██████╔╝██║░░░░░╚█████╔╝██║██║░╚███║░░░██║░░░╚██████╔╝██║░░██║███████╗██║░░██║██╔╝╚██╗░░░██║░░░
╚══════╝╚═╝░░╚══╝╚═════╝░╚═╝░░░░░░╚════╝░╚═╝╚═╝░░╚══╝░░░╚═╝░░░░╚═════╝░╚═╝░░╚═╝╚══════╝╚═╝░░╚═╝╚═╝░░╚═╝░░░╚═╝░░░
                        EndpointGalaxy v{version}  |  PathPlunderer Discovery Engine
"""

COMPACT_BANNER = (
    "======================================================================\n"
    "  EndpointGalaxy v{version} (pathplunderer) - Subdomain & Endpoint Recon\n"
    "======================================================================"
)


def _compute_help_layout() -> tuple[int, int]:
    """Compute clean terminal width and option column width across Windows/Linux/files."""
    is_tty = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
    if is_tty:
        cols = shutil.get_terminal_size(fallback=(100, 24)).columns
        width = max(76, min(cols, 110))
    else:
        width = 100
    max_help_pos = 34 if width >= 90 else 28
    return width, max_help_pos


class AlignedHelpFormatter(argparse.RawDescriptionHelpFormatter):
    """Consistent, aligned, clutter-free help formatter without broken wrapping."""

    def __init__(self, prog: str):
        width, max_help_pos = _compute_help_layout()
        super().__init__(prog, indent_increment=2, max_help_position=max_help_pos, width=width)

    def _format_action_invocation(self, action: argparse.Action) -> str:
        if not action.option_strings:
            default = self._get_default_metavar_for_positional(action)
            (metavar,) = self._metavar_formatter(action, default)(1)
            return metavar
        parts: List[str] = []
        if action.nargs == 0:
            parts.extend(action.option_strings)
        else:
            default = self._get_default_metavar_for_optional(action)
            args_string = self._format_args(action, default)
            # Show metavar once at the end for clean aligned short+long options
            parts.append(", ".join(action.option_strings) + " " + args_string)
        return ", ".join(parts) if len(parts) > 1 else parts[0]

    def _get_help_string(self, action: argparse.Action) -> str:
        return action.help or ""


def _resolve_prog_name(prog: Optional[str] = None) -> str:
    if prog:
        return prog
    raw = os.path.basename(sys.argv[0] or "pathplunderer")
    if raw.endswith(".exe"):
        raw = raw[:-4]
    if raw in ("__main__.py", "-m", ""):
        return "pathplunderer"
    return raw


def build_parser(prog: Optional[str] = None) -> argparse.ArgumentParser:
    """Build the CLI parser organized into 12 logical option groups."""
    prog_name = _resolve_prog_name(prog)
    epilog = f"""Examples:
  {prog_name} example.com
  {prog_name} example.com --mode both --company "Acme Corp"
  {prog_name} example.com --mode subdomains --no-bruteforce --json
  {prog_name} example.com --wordlist wordlists.txt --dnsx-verify --alive
  {prog_name} --doctor
  {prog_name} --check-update
  {prog_name} --update

Environment variables:
  SHODAN_API_KEY, SECURITYTRAILS_API_KEY, VIRUSTOTAL_API_KEY,
  FULLHUNT_API_KEY, BINARYEDGE_API_KEY, CHAOS_API_KEY, CENSYS_API_ID,
  CENSYS_API_SECRET, ZOOMEYE_API_KEY, OTX_API_KEY, URLSCAN_API_KEY,
  LEAKIX_API_KEY, IPINFO_TOKEN"""

    parser = argparse.ArgumentParser(
        prog=prog_name,
        usage=f"{prog_name} [domain] [options]",
        description=f"{APP_NAME} v{__version__} - Cross-platform subdomain and endpoint discovery.",
        formatter_class=AlignedHelpFormatter,
        add_help=False,
        epilog=epilog,
    )

    # 1. General Options
    g_general = parser.add_argument_group("1. General Options")
    g_general.add_argument("domain", nargs="?", default="", help="Target root domain (e.g. example.com)")
    g_general.add_argument("-h", "--help", action="help", help="Show this help message and exit")
    g_general.add_argument(
        "--mode",
        choices=["subdomains", "endpoints", "both"],
        default="both",
        metavar="MODE",
        help="Execution mode: subdomains, endpoints, or both (default: both)",
    )
    g_general.add_argument("-q", "--quiet", action="store_true", help="Suppress banner and non-essential output")
    g_general.add_argument("--no-color", action="store_true", help="Disable ANSI colors in terminal output")

    # 2. Target and Scope
    g_scope = parser.add_argument_group("2. Target and Scope")
    g_scope.add_argument(
        "--strict-scope",
        action="store_true",
        help="Exclude external company domains from final subdomain list",
    )
    g_scope.add_argument(
        "--include-unresolved",
        action="store_true",
        help="Include unresolved passive subdomains in subdomains.txt",
    )

    # 3. Subdomain Discovery
    g_sub = parser.add_argument_group("3. Subdomain Discovery")
    g_sub.add_argument("--no-external-tools", action="store_true", help="Skip all external CLI reconnaissance tools")
    g_sub.add_argument("--no-amass-passive", action="store_true", help="Skip Amass passive enumeration")
    g_sub.add_argument("--no-amass-active", action="store_true", help="Skip Amass active enumeration")
    g_sub.add_argument("--no-assetfinder", action="store_true", help="Skip Assetfinder")
    g_sub.add_argument("--no-subfinder", action="store_true", help="Skip Subfinder")
    g_sub.add_argument("--no-findomain", action="store_true", help="Skip Findomain")
    g_sub.add_argument("--no-passive-apis", action="store_true", help="Skip free passive API sources")

    # 4. Company and Organization Discovery
    g_company = parser.add_argument_group("4. Company and Organization Discovery")
    g_company.add_argument(
        "--company",
        default="",
        metavar="NAME",
        help="Organization name for reverse WHOIS, CT org, Shodan/Censys org",
    )

    # 5. DNS Options
    g_dns = parser.add_argument_group("5. DNS Options")
    g_dns.add_argument("--no-zone-transfer", action="store_true", help="Skip DNS zone transfer (AXFR) checks")
    g_dns.add_argument("--no-bruteforce", action="store_true", help="Skip DNS brute-force discovery")
    g_dns.add_argument("--wordlist", default="", metavar="PATH", help=f"Custom wordlist merged with built-in {len(BUILTIN_WORDLIST)}-word list")
    g_dns.add_argument("--no-permutations", action="store_true", help="Skip subdomain permutation scanning")
    g_dns.add_argument("--no-asn", action="store_true", help="Skip ASN enrichment and Amass ASN enumeration")
    g_dns.add_argument("--dnsx-verify", action="store_true", help="Run external DNSX verification pass")
    g_dns.add_argument("--no-dns-verify", action="store_true", help="Skip built-in multi-resolver DNS verification")
    g_dns.add_argument("--resolvers", default="", metavar="PATH", help="Custom DNS resolvers file (one IP per line)")

    # 6. Endpoint Discovery
    g_ep = parser.add_argument_group("6. Endpoint Discovery")
    g_ep.add_argument("--otx-limit", type=int, default=200, metavar="N", help="Max URLs per target from AlienVault OTX (default: 200)")
    g_ep.add_argument("--urlscan-limit", type=int, default=200, metavar="N", help="Max URLs per target from URLScan.io (default: 200)")
    g_ep.add_argument("--no-robots", action="store_true", help="Skip robots.txt and sitemap.xml parsing")
    g_ep.add_argument("--no-wayback", action="store_true", help="Skip Wayback Machine CDX API collection")
    g_ep.add_argument("--no-commoncrawl", action="store_true", help="Skip CommonCrawl index collection")

    # 7. HTTP Probing
    g_http = parser.add_argument_group("7. HTTP Probing")
    g_http.add_argument("--alive", action="store_true", help="Probe all in-scope endpoints for HTTP status codes")
    g_http.add_argument("--no-http-probe", action="store_true", help="Skip HTTP probing of hosts and sensitive URLs")

    # 8. API Configuration
    g_api = parser.add_argument_group("8. API Configuration")
    g_api.add_argument("--otx-key", default="", metavar="KEY", help="AlienVault OTX API key (env: OTX_API_KEY)")
    g_api.add_argument("--urlscan-key", default="", metavar="KEY", help="URLScan.io API key (env: URLSCAN_API_KEY)")
    g_api.add_argument("--shodan-key", default="", metavar="KEY", help="Shodan API key (env: SHODAN_API_KEY)")
    g_api.add_argument("--securitytrails-key", default="", metavar="KEY", help="SecurityTrails API key (env: SECURITYTRAILS_API_KEY)")
    g_api.add_argument("--virustotal-key", default="", metavar="KEY", help="VirusTotal v3 API key (env: VIRUSTOTAL_API_KEY)")
    g_api.add_argument("--fullhunt-key", default="", metavar="KEY", help="FullHunt.io API key (env: FULLHUNT_API_KEY)")
    g_api.add_argument("--binaryedge-key", default="", metavar="KEY", help="BinaryEdge API key (env: BINARYEDGE_API_KEY)")
    g_api.add_argument("--chaos-key", default="", metavar="KEY", help="ProjectDiscovery Chaos key (env: CHAOS_API_KEY)")
    g_api.add_argument("--censys-id", default="", metavar="ID", help="Censys API ID (env: CENSYS_API_ID)")
    g_api.add_argument("--censys-secret", default="", metavar="SECRET", help="Censys API secret (env: CENSYS_API_SECRET)")
    g_api.add_argument("--zoomeye-key", default="", metavar="KEY", help="ZoomEye API key (env: ZOOMEYE_API_KEY)")
    g_api.add_argument("--leakix-key", default="", metavar="KEY", help="LeakIX API key (env: LEAKIX_API_KEY)")
    g_api.add_argument("--ipinfo-token", default="", metavar="TOKEN", help="IPinfo token for ASN lookup (env: IPINFO_TOKEN)")

    # 9. Performance and Timeouts
    g_perf = parser.add_argument_group("9. Performance and Timeouts")
    g_perf.add_argument("--threads", type=int, default=THREADS_DEFAULT, metavar="N", help=f"HTTP endpoint probe concurrency (default: {THREADS_DEFAULT})")
    g_perf.add_argument("--domain-concurrency", type=int, default=DOMAIN_CONCURRENCY_DEFAULT, metavar="N", help=f"Host HTTP probe concurrency (default: {DOMAIN_CONCURRENCY_DEFAULT})")
    g_perf.add_argument("--timeout", type=float, default=HTTP_TIMEOUT_DEFAULT, metavar="SECS", help=f"HTTP timeout in seconds (default: {HTTP_TIMEOUT_DEFAULT})")
    g_perf.add_argument("--dns-timeout", type=float, default=DNS_TIMEOUT_DEFAULT, metavar="SECS", help=f"DNS query timeout in seconds (default: {DNS_TIMEOUT_DEFAULT})")
    g_perf.add_argument("--retries", type=int, default=RETRIES_DEFAULT, metavar="N", help=f"HTTP retry attempts on transient errors (default: {RETRIES_DEFAULT})")

    # 10. Output and Reporting
    g_out = parser.add_argument_group("10. Output and Reporting")
    g_out.add_argument("-o", "--output", default="", metavar="DIR", help="Output directory (default: ./<domain>)")
    g_out.add_argument("--json", action="store_true", help="Write structured JSON report (report.json)")
    g_out.add_argument("--resume", action="store_true", help="Resume an interrupted scan from scan_state.json")

    # 11. Update and Version
    g_upd = parser.add_argument_group("11. Update and Version")
    g_upd.add_argument("--version", action="store_true", help="Show installed version and exit")
    g_upd.add_argument("--check-update", action="store_true", help="Check GitHub for newer stable releases")
    g_upd.add_argument("--update", action="store_true", help="Safely update EndpointGalaxy from GitHub")
    g_upd.add_argument("--doctor", action="store_true", help="Check dependencies, tools, API keys, and connectivity")

    # 12. Debugging
    g_dbg = parser.add_argument_group("12. Debugging")
    g_dbg.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output")
    g_dbg.add_argument("--debug", action="store_true", help="Enable debug diagnostics (redacts API secrets)")
    g_dbg.add_argument("--log-file", default="", metavar="PATH", help="Write diagnostic logs to a file")
    g_dbg.add_argument("--offline", action="store_true", help="Skip live network checks during --doctor")

    return parser


def _print_banner(quiet: bool) -> None:
    if quiet or not (hasattr(sys.stdout, "isatty") and sys.stdout.isatty()):
        return
    cols = shutil.get_terminal_size(fallback=(100, 24)).columns
    if cols >= 118:
        safe_print(FULL_BANNER.format(version=__version__))
    else:
        safe_print(COMPACT_BANNER.format(version=__version__))


def _validate_numeric_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.threads < 1:
        parser.error("--threads must be >= 1")
    if args.domain_concurrency < 1:
        parser.error("--domain-concurrency must be >= 1")
    if args.timeout <= 0:
        parser.error("--timeout must be > 0")
    if args.dns_timeout <= 0:
        parser.error("--dns-timeout must be > 0")
    if args.retries < 0:
        parser.error("--retries must be >= 0")
    if args.otx_limit < 0:
        parser.error("--otx-limit must be >= 0")
    if args.urlscan_limit < 0:
        parser.error("--urlscan-limit must be >= 0")


def _check_runtime_scan_dependencies() -> List[str]:
    missing: List[str] = []
    for dist_name, imp_name in (("httpx", "httpx"), ("tldextract", "tldextract")):
        try:
            importlib.import_module(imp_name)
        except ImportError:
            missing.append(dist_name)
    return missing


def _configure_stdio_utf8() -> None:
    """Ensure stdout/stderr emit UTF-8 on Windows non-UTF-8 pipes without crashing."""
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def main(argv: Optional[Sequence[str]] = None) -> int:
    _configure_stdio_utf8()
    try:
        from .updater import cleanup_stale_launcher_backups
        cleanup_stale_launcher_backups()
    except Exception:
        pass

    parser = build_parser()
    args = parser.parse_args(argv)

    if args.no_color:
        configure_colors(False)
    else:
        configure_colors(None)

    if args.version:
        safe_print(f"{APP_NAME} {__version__}")
        return 0

    if args.doctor:
        from .doctor import run_doctor
        code, _ = run_doctor(
            output_dir=args.output or None,
            offline=args.offline,
            json_output=args.json,
        )
        return code

    if args.check_update:
        from .updater import check_for_updates
        return check_for_updates()

    if args.update:
        from .updater import run_update
        return run_update()

    _validate_numeric_args(parser, args)

    if not args.domain:
        parser.error("target domain is required unless using --version, --doctor, --check-update, or --update")

    missing_deps = _check_runtime_scan_dependencies()
    if missing_deps:
        safe_print(
            COLORS.Fore.RED
            + f"[!] Missing required Python package(s): {', '.join(missing_deps)}\n"
            + f"    Install dependencies with: {sys.executable} -m pip install -r requirements.txt",
            stream=sys.stderr,
        )
        return 2

    target_outcome = extract_target_domain(args.domain)
    if not target_outcome.is_valid:
        parser.error(
            f"invalid target domain '{args.domain}' ({target_outcome.reason}). "
            "Provide a valid domain such as 'example.com'."
        )

    domain = target_outcome.normalized
    api_keys = resolve_api_keys(args)
    logger = DiagnosticLogger(
        verbose=args.verbose,
        debug=args.debug,
        quiet=args.quiet,
        log_file=args.log_file or None,
        secrets=[v for v in api_keys.values() if v],
    )

    _print_banner(args.quiet)
    if args.domain.strip().lower().rstrip(".") != domain:
        logger.info(f"[*] Normalized target '{args.domain.strip()}' -> '{domain}'", COLORS.Fore.CYAN)

    try:
        from .engine import execute_scan
        return execute_scan(domain, args, api_keys, logger)
    except KeyboardInterrupt:
        safe_print(COLORS.Fore.RED + "\n[!] Interrupted by user", stream=sys.stderr)
        return 130
