"""Master scan orchestration, domain classification, and structured output writers."""

from __future__ import annotations

import asyncio
import os
import socket
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .__version__ import __version__
from .cli_tools import (
    amass_enum_for_asn,
    fetch_amass_active,
    fetch_amass_passive,
    fetch_assetfinder,
    fetch_findomain,
    fetch_subfinder,
    get_asns_from_ips,
    resolve_host_to_ips,
)
from .company_discovery import (
    fetch_censys_org,
    fetch_crtsh_org,
    fetch_reversewhois_viewdns,
    fetch_shodan_org,
    fetch_theharvester,
)
from .config import BUILTIN_WORDLIST, DNS_TIMEOUT_DEFAULT, MAX_PERMUTATION_BASE
from .dns_engine import (
    MultiResolver,
    WildcardDetector,
    attempt_zone_transfer,
    bruteforce_subdomains,
    load_resolvers_file,
    permutation_scan,
    verify_domains_dns,
    verify_with_dnsx,
)
from .endpoints import (
    collect_for_subdomain,
    gather_alive,
    gather_domains,
    probe_sensitive_urls,
)
from .models import (
    DnsStatus,
    DomainRecord,
    RejectedCandidate,
    ScopeType,
    ValidationCategory,
)
from .passive_sources import (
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
from .state import ScanCheckpoint
from .utils import COLORS, DiagnosticLogger, atomic_write_json, atomic_write_lines
from .validation import classify_scope, extract_host, is_in_scope, validate_and_normalize_domain


class DiscoveryCollector:
    """Collects, normalizes, validates, deduplicates, and classifies candidate domains."""

    def __init__(
        self,
        root_domain: str,
        *,
        strict_scope: bool = False,
        records: Optional[Dict[str, DomainRecord]] = None,
        rejected: Optional[Dict[str, RejectedCandidate]] = None,
        source_counts: Optional[Dict[str, int]] = None,
    ):
        self.root_domain = root_domain.lower().rstrip(".")
        self.strict_scope = strict_scope
        self.records: Dict[str, DomainRecord] = records if records is not None else {}
        self.rejected: Dict[str, RejectedCandidate] = rejected if rejected is not None else {}
        self.source_counts: Dict[str, int] = source_counts if source_counts is not None else {}

        if self.root_domain not in self.records:
            self.records[self.root_domain] = DomainRecord(
                domain=self.root_domain,
                raw_inputs={self.root_domain},
                sources={"target"},
                scope=ScopeType.TARGET_ROOT,
                validation_status="valid",
                category=ValidationCategory.VALID_UNRESOLVED,
            )

    def add_candidates(
        self,
        source_name: str,
        raw_candidates: Iterable[str],
        *,
        from_company_source: bool = False,
        allow_leading_wildcard_strip: bool = False,
        first_seen_map: Optional[Dict[str, str]] = None,
        announce: bool = True,
    ) -> int:
        valid_added: Set[str] = set()
        for raw in raw_candidates:
            raw_str = str(raw or "").strip()
            if not raw_str:
                continue
            outcome = validate_and_normalize_domain(
                raw_str,
                allow_leading_wildcard_strip=allow_leading_wildcard_strip,
            )
            if not outcome.is_valid:
                rej_key = f"{source_name}:{raw_str}"
                self.rejected[rej_key] = RejectedCandidate(
                    raw=raw_str,
                    source=source_name,
                    reason=outcome.reason,
                )
                continue

            norm = outcome.normalized
            in_target_scope = is_in_scope(norm, self.root_domain)
            if not in_target_scope and (not from_company_source or self.strict_scope):
                rej_key = f"{source_name}:{raw_str}"
                self.rejected[rej_key] = RejectedCandidate(
                    raw=raw_str,
                    source=source_name,
                    reason="out_of_scope",
                    normalized_candidate=norm,
                )
                continue

            scope_type = classify_scope(norm, self.root_domain, from_company_source=from_company_source)
            rec = self.records.get(norm)
            if rec is None:
                rec = DomainRecord(
                    domain=norm,
                    scope=scope_type,
                    validation_status="valid",
                    category=ValidationCategory.VALID_UNRESOLVED,
                )
                self.records[norm] = rec
            else:
                # Upgrade company_asset -> target_subdomain if also seen in target scope
                if in_target_scope and rec.scope == ScopeType.COMPANY_ASSET:
                    rec.scope = scope_type

            rec.raw_inputs.add(raw_str)
            rec.sources.add(source_name)
            if first_seen_map and norm in first_seen_map:
                ts = first_seen_map[norm]
                if ts and (not rec.first_seen or ts < rec.first_seen):
                    rec.first_seen = ts
            valid_added.add(norm)

        self.source_counts[source_name] = len(valid_added)
        if announce and valid_added:
            print(COLORS.Fore.CYAN + f"  ✓ [{source_name}] added {len(valid_added)} subdomains")
        return len(valid_added)


def classify_records_with_dns(
    collector: DiscoveryCollector,
    args,
    resolver: MultiResolver,
    detector: WildcardDetector,
    logger: Optional[DiagnosticLogger] = None,
) -> Dict[str, List[DomainRecord]]:
    """
    Verify syntactically valid records via DNS + Wildcard detection (+ optional DNSX)
    and separate them strictly into result categories.
    """
    valid_domains = sorted(collector.records.keys())
    run_dns = not getattr(args, "no_dns_verify", False)

    if run_dns and valid_domains:
        print(COLORS.Fore.MAGENTA + "\n[Phase 8] Multi-resolver DNS & wildcard classification")
        dns_results = verify_domains_dns(valid_domains, collector.root_domain, resolver, detector)
        for dom, (dns_res, is_wc, wc_reason) in dns_results.items():
            rec = collector.records[dom]
            rec.dns_status = dns_res.status
            rec.resolved_ips = list(dns_res.ips or dns_res.ipv6)
            rec.cname_targets = list(dns_res.cnames)
            rec.is_wildcard = is_wc
            rec.wildcard_reason = wc_reason

            if is_wc:
                rec.category = ValidationCategory.POTENTIAL_WILDCARD
            elif dns_res.status == DnsStatus.RESOLVED:
                rec.category = ValidationCategory.VALID_RESOLVED
            else:
                rec.category = ValidationCategory.VALID_UNRESOLVED
            rec.compute_confidence()

    # Optional external DNSX verification pass
    if getattr(args, "dnsx_verify", False) and valid_domains:
        print(COLORS.Fore.MAGENTA + "\n[Phase 8b] External DNSX verification pass")
        dnsx_verified = verify_with_dnsx(valid_domains, root_domain=collector.root_domain, logger=logger)
        if dnsx_verified is not None:
            dnsx_set = set(dnsx_verified)
            for dom, rec in collector.records.items():
                if dom in dnsx_set:
                    if not rec.is_wildcard:
                        rec.dns_status = DnsStatus.RESOLVED
                        rec.category = ValidationCategory.VALID_RESOLVED
                elif not run_dns:
                    # Only mark unresolved if DNSX ran standalone without built-in DNS
                    if dom != collector.root_domain:
                        rec.dns_status = DnsStatus.NXDOMAIN
                        rec.category = ValidationCategory.VALID_UNRESOLVED
                rec.compute_confidence()

    categories: Dict[str, List[DomainRecord]] = {
        ValidationCategory.VALID_RESOLVED: [],
        ValidationCategory.VALID_UNRESOLVED: [],
        ValidationCategory.POTENTIAL_WILDCARD: [],
    }
    for dom in sorted(collector.records.keys()):
        rec = collector.records[dom]
        rec.compute_confidence()
        categories.setdefault(rec.category, []).append(rec)
    return categories


def run_subdomain_discovery(
    domain: str,
    company: str,
    args,
    api_keys: Dict[str, str],
    *,
    collector: Optional[DiscoveryCollector] = None,
    checkpoint: Optional[ScanCheckpoint] = None,
    resolver: Optional[MultiResolver] = None,
    detector: Optional[WildcardDetector] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> Set[str]:
    """
    Master 8-phase subdomain discovery engine.
    Returns a deduplicated set of validated subdomains (legacy-compatible return type),
    while populating `collector` with full validation/DNS/wildcard/source metadata.
    """
    if collector is None:
        collector = DiscoveryCollector(domain, strict_scope=getattr(args, "strict_scope", False))

    custom_resolvers = load_resolvers_file(getattr(args, "resolvers", None))
    if resolver is None:
        resolver = MultiResolver(
            resolvers=custom_resolvers or None,
            timeout=float(getattr(args, "dns_timeout", DNS_TIMEOUT_DEFAULT) or DNS_TIMEOUT_DEFAULT),
        )
    if detector is None:
        detector = WildcardDetector(resolver)

    timeout = float(getattr(args, "timeout", 12.0) or 12.0)
    retries = int(getattr(args, "retries", 2) or 2)
    first_seen_meta: Dict[str, str] = {}

    def _sync_cp(phase_id: str):
        if checkpoint is not None:
            checkpoint.records = collector.records
            checkpoint.rejected = collector.rejected
            checkpoint.source_counts = collector.source_counts
            checkpoint.mark_phase_done(phase_id)

    # ── Phase 1: CLI tools ───────────────────────────────────────────────────
    if checkpoint and checkpoint.is_phase_done("phase1_cli"):
        print(COLORS.Fore.YELLOW + "\n[Phase 1] Resumed (already completed)")
    else:
        print(COLORS.Fore.MAGENTA + "\n[Phase 1] CLI-based subdomain tools")
        if not getattr(args, "no_external_tools", False):
            if not getattr(args, "no_amass_passive", False):
                collector.add_candidates("amass-passive", fetch_amass_passive(domain, logger=logger))
            if not getattr(args, "no_amass_active", False):
                collector.add_candidates("amass-active", fetch_amass_active(domain, logger=logger))
            if not getattr(args, "no_assetfinder", False):
                collector.add_candidates("assetfinder", fetch_assetfinder(domain, logger=logger))
            if not getattr(args, "no_subfinder", False):
                collector.add_candidates("subfinder", fetch_subfinder(domain, logger=logger))
            if not getattr(args, "no_findomain", False):
                collector.add_candidates("findomain", fetch_findomain(domain, logger=logger))
        else:
            print(COLORS.Fore.YELLOW + "    [CLI] skipped (--no-external-tools)")
        _sync_cp("phase1_cli")

    # ── Phase 2: Free passive APIs ───────────────────────────────────────────
    if checkpoint and checkpoint.is_phase_done("phase2_passive"):
        print(COLORS.Fore.YELLOW + "\n[Phase 2] Resumed (already completed)")
    else:
        print(COLORS.Fore.MAGENTA + "\n[Phase 2] Free passive API sources")
        if not getattr(args, "no_passive_apis", False):
            collector.add_candidates(
                "crt.sh",
                fetch_crtsh(domain, timeout=max(timeout, 20.0), retries=retries, logger=logger, first_seen_out=first_seen_meta),
                first_seen_map=first_seen_meta,
            )
            collector.add_candidates("hackertarget", fetch_hackertarget(domain, timeout=max(timeout, 20.0), retries=retries, logger=logger))
            collector.add_candidates(
                "certspotter",
                fetch_certspotter(domain, timeout=max(timeout, 20.0), retries=retries, logger=logger, first_seen_out=first_seen_meta),
                first_seen_map=first_seen_meta,
            )
            collector.add_candidates("rapiddns", fetch_rapiddns(domain, timeout=max(timeout, 20.0), retries=retries, logger=logger))
            collector.add_candidates("bufferover", fetch_bufferover(domain, timeout=max(timeout, 15.0), retries=min(retries, 1), logger=logger))
            collector.add_candidates("threatminer", fetch_threatminer(domain, timeout=max(timeout, 20.0), retries=min(retries, 1), logger=logger))
            collector.add_candidates("threatcrowd", fetch_threatcrowd(domain, timeout=max(timeout, 15.0), retries=min(retries, 1), logger=logger))
            collector.add_candidates(
                "alienvault-dns",
                fetch_alienvault_subdomains(domain, api_keys.get("otx"), timeout=max(timeout, 20.0), retries=retries, logger=logger, first_seen_out=first_seen_meta),
                first_seen_map=first_seen_meta,
            )
            collector.add_candidates(
                "leakix",
                fetch_leakix(domain, api_keys.get("leakix"), timeout=max(timeout, 20.0), retries=retries, logger=logger, first_seen_out=first_seen_meta),
                first_seen_map=first_seen_meta,
            )
        else:
            print(COLORS.Fore.YELLOW + "    [Passive APIs] skipped (--no-passive-apis)")
        _sync_cp("phase2_passive")

    # ── Phase 3: API-key sources ─────────────────────────────────────────────
    if checkpoint and checkpoint.is_phase_done("phase3_apikeys"):
        print(COLORS.Fore.YELLOW + "\n[Phase 3] Resumed (already completed)")
    else:
        print(COLORS.Fore.MAGENTA + "\n[Phase 3] API-key based sources")
        if api_keys.get("shodan"):
            collector.add_candidates("shodan-dns", fetch_shodan_subdomains(domain, api_keys["shodan"], timeout=max(timeout, 20.0), retries=retries, logger=logger))
        if api_keys.get("securitytrails"):
            collector.add_candidates("securitytrails", fetch_securitytrails(domain, api_keys["securitytrails"], timeout=max(timeout, 20.0), retries=retries, logger=logger))
        if api_keys.get("virustotal"):
            collector.add_candidates(
                "virustotal",
                fetch_virustotal(domain, api_keys["virustotal"], timeout=max(timeout, 20.0), retries=retries, logger=logger, first_seen_out=first_seen_meta),
                first_seen_map=first_seen_meta,
            )
        if api_keys.get("fullhunt"):
            collector.add_candidates("fullhunt", fetch_fullhunt(domain, api_keys["fullhunt"], timeout=max(timeout, 20.0), retries=retries, logger=logger))
        if api_keys.get("binaryedge"):
            collector.add_candidates("binaryedge", fetch_binaryedge(domain, api_keys["binaryedge"], timeout=max(timeout, 20.0), retries=retries, logger=logger))
        if api_keys.get("censys_id") and api_keys.get("censys_secret"):
            collector.add_candidates("censys", fetch_censys_subdomains(domain, api_keys["censys_id"], api_keys["censys_secret"], timeout=max(timeout, 25.0), retries=retries, logger=logger))
        if api_keys.get("chaos"):
            collector.add_candidates("chaos", fetch_chaos(domain, api_keys["chaos"], timeout=max(timeout, 20.0), retries=retries, logger=logger))
        if api_keys.get("zoomeye"):
            collector.add_candidates("zoomeye", fetch_zoomeye(domain, api_keys["zoomeye"], timeout=max(timeout, 20.0), retries=retries, logger=logger))
        _sync_cp("phase3_apikeys")

    # ── Phase 4: Company name discovery ─────────────────────────────────────
    if checkpoint and checkpoint.is_phase_done("phase4_company"):
        print(COLORS.Fore.YELLOW + "\n[Phase 4] Resumed (already completed)")
    else:
        if company:
            print(COLORS.Fore.MAGENTA + f"\n[Phase 4] Company-name discovery for '{company}'")
            collector.add_candidates(
                "crt.sh/org",
                fetch_crtsh_org(company, timeout=max(timeout, 25.0), retries=retries, logger=logger, first_seen_out=first_seen_meta),
                from_company_source=True,
                first_seen_map=first_seen_meta,
            )
            collector.add_candidates(
                "reversewhois",
                fetch_reversewhois_viewdns(company, timeout=max(timeout, 20.0), retries=retries, logger=logger),
                from_company_source=True,
            )
            if not getattr(args, "no_external_tools", False):
                collector.add_candidates(
                    "theharvester",
                    fetch_theharvester(domain, company, logger=logger),
                    from_company_source=True,
                )
            if api_keys.get("shodan"):
                collector.add_candidates(
                    "shodan/org",
                    fetch_shodan_org(company, api_keys["shodan"], timeout=max(timeout, 25.0), retries=retries, logger=logger),
                    from_company_source=True,
                )
            if api_keys.get("censys_id") and api_keys.get("censys_secret"):
                collector.add_candidates(
                    "censys/org",
                    fetch_censys_org(company, api_keys["censys_id"], api_keys["censys_secret"], timeout=max(timeout, 25.0), retries=retries, logger=logger),
                    from_company_source=True,
                )
        else:
            print(COLORS.Fore.YELLOW + "\n[Phase 4] Skipped (no --company name provided)")
        _sync_cp("phase4_company")

    # ── Phase 5: Active techniques ───────────────────────────────────────────
    wc_sig = detector.probe_zone(domain)
    if wc_sig["active"]:
        first_wc = sorted(wc_sig["ips"])[:1] or sorted(wc_sig["ipv6"])[:1] or sorted(wc_sig["cnames"])[:1]
        print(COLORS.Fore.YELLOW + f"    [Wildcard] active on {domain} -> {first_wc[0] if first_wc else 'detected'}")

    if checkpoint and checkpoint.is_phase_done("phase5_active"):
        print(COLORS.Fore.YELLOW + "\n[Phase 5] Resumed (already completed)")
    else:
        print(COLORS.Fore.MAGENTA + "\n[Phase 5] Active discovery techniques")
        if not getattr(args, "no_zone_transfer", False):
            zt = attempt_zone_transfer(domain, logger=logger)
            collector.add_candidates("zone-transfer", zt)
        else:
            print(COLORS.Fore.YELLOW + "    [ZoneTransfer] skipped (--no-zone-transfer)")

        if not getattr(args, "no_bruteforce", False):
            wordlist = list(BUILTIN_WORDLIST)
            wl_path = getattr(args, "wordlist", "")
            if wl_path and os.path.isfile(wl_path):
                print(COLORS.Fore.CYAN + f"    [BruteForce] loading external wordlist: {wl_path}")
                with open(wl_path, "r", encoding="utf-8", errors="ignore") as fh:
                    external = [line.strip() for line in fh if line.strip()]
                wordlist = list(dict.fromkeys(wordlist + external))
            elif wl_path:
                print(COLORS.Fore.YELLOW + f"    [BruteForce] wordlist not found ({wl_path}); using built-in list")

            bf = bruteforce_subdomains(
                domain,
                wordlist,
                resolver=resolver,
                resolvers_list=custom_resolvers or None,
                allow_external_tools=not getattr(args, "no_external_tools", False),
                logger=logger,
            )
            collector.add_candidates("bruteforce", bf)
        else:
            print(COLORS.Fore.YELLOW + "    [BruteForce] skipped (--no-bruteforce)")
        _sync_cp("phase5_active")

    # ── Phase 6: ASN enrichment ──────────────────────────────────────────────
    if checkpoint and checkpoint.is_phase_done("phase6_asn"):
        print(COLORS.Fore.YELLOW + "\n[Phase 6] Resumed (already completed)")
    else:
        print(COLORS.Fore.MAGENTA + "\n[Phase 6] ASN enrichment")
        if not getattr(args, "no_asn", False):
            all_ips: Set[str] = set()
            for host in sorted(collector.records.keys()):
                if is_in_scope(host, domain):
                    for ip in resolve_host_to_ips(host):
                        all_ips.add(ip)
            if all_ips:
                print(COLORS.Fore.CYAN + f"    Resolved {len(all_ips)} IPs; querying ipinfo for ASNs...")
                asns = get_asns_from_ips(
                    sorted(all_ips)[:50],
                    ipinfo_token=api_keys.get("ipinfo", ""),
                    logger=logger,
                )
                if asns:
                    print(COLORS.Fore.CYAN + f"    ASNs found: {', '.join(sorted(asns))}")
                    if not getattr(args, "no_external_tools", False):
                        for asn in sorted(asns):
                            collector.add_candidates(f"amass/asn-{asn}", amass_enum_for_asn(asn, domain, logger=logger))
                else:
                    print(COLORS.Fore.YELLOW + "    No ASNs found (possible rate-limit)")
            else:
                print(COLORS.Fore.YELLOW + "    No IPs resolved — skipping ASN enrichment")
        else:
            print(COLORS.Fore.YELLOW + "    [ASN] skipped (--no-asn)")
        _sync_cp("phase6_asn")

    # ── Phase 7: Permutation scanning ───────────────────────────────────────
    if checkpoint and checkpoint.is_phase_done("phase7_permutations"):
        print(COLORS.Fore.YELLOW + "\n[Phase 7] Resumed (already completed)")
    else:
        if not getattr(args, "no_permutations", False):
            print(COLORS.Fore.MAGENTA + "\n[Phase 7] Subdomain permutation scanning")
            known = [
                s for s in sorted(collector.records.keys())
                if s != domain and is_in_scope(s, domain)
            ][:MAX_PERMUTATION_BASE]
            perms = permutation_scan(
                domain,
                known,
                resolver=resolver,
                resolvers_list=custom_resolvers or None,
                allow_external_tools=not getattr(args, "no_external_tools", False),
                logger=logger,
            )
            collector.add_candidates("permutations", perms)
        else:
            print(COLORS.Fore.YELLOW + "\n[Phase 7] Permutations skipped (--no-permutations)")
        _sync_cp("phase7_permutations")

    # ── Phase 8: Multi-resolver DNS & wildcard classification ───────────────
    categories = classify_records_with_dns(collector, args, resolver, detector, logger=logger)
    _sync_cp("phase8_dns")

    # Print transparent summary
    print(COLORS.Fore.MAGENTA + "\n[Validation & Classification Summary]")
    print(f"  Valid & DNS-resolved : {len(categories.get(ValidationCategory.VALID_RESOLVED, []))}")
    print(f"  Valid (unresolved)   : {len(categories.get(ValidationCategory.VALID_UNRESOLVED, []))}")
    print(f"  Potential wildcard   : {len(categories.get(ValidationCategory.POTENTIAL_WILDCARD, []))}")
    print(f"  Rejected candidates  : {len(collector.rejected)}")

    if collector.source_counts:
        print(COLORS.Fore.MAGENTA + "\n[Subdomain Source Summary]")
        max_val = max(collector.source_counts.values()) or 1
        for src, count in sorted(collector.source_counts.items(), key=lambda x: -x[1]):
            bar = "#" * min(30, int(count * 30 / max_val)) if count > 0 else ""
            print(f"  {COLORS.Fore.CYAN}{src:<25}{COLORS.Style.RESET_ALL} {bar} {count}")

    include_unresolved = getattr(args, "include_unresolved", False) or getattr(args, "no_dns_verify", False)
    selected: Set[str] = {domain}
    for rec in categories.get(ValidationCategory.VALID_RESOLVED, []):
        selected.add(rec.domain)
    if include_unresolved:
        for rec in categories.get(ValidationCategory.VALID_UNRESOLVED, []):
            selected.add(rec.domain)
    return selected


def execute_scan(domain: str, args, api_keys: Dict[str, str], logger: DiagnosticLogger) -> int:
    """Run full scan pipeline (subdomains, endpoints, probing, categorized outputs, JSON report)."""
    company = (getattr(args, "company", "") or "").strip()
    out_dir_arg = (getattr(args, "output", "") or "").strip()
    base_out = Path(out_dir_arg).expanduser().resolve() if out_dir_arg else Path(domain).resolve()
    base_out.mkdir(parents=True, exist_ok=True)

    state_path = base_out / "scan_state.json"
    checkpoint: Optional[ScanCheckpoint] = None
    if getattr(args, "resume", False):
        try:
            loaded = ScanCheckpoint.load(state_path, domain)
            if loaded is not None:
                checkpoint = loaded
                logger.info(f"[+] Resuming scan from checkpoint: {state_path}", COLORS.Fore.GREEN)
            else:
                checkpoint = ScanCheckpoint(state_path, domain, args.mode, company)
        except ValueError as exc:
            logger.error(f"[!] {exc}")
            return 2
    else:
        checkpoint = ScanCheckpoint(state_path, domain, args.mode, company)

    collector = DiscoveryCollector(
        domain,
        strict_scope=getattr(args, "strict_scope", False),
        records=checkpoint.records,
        rejected=checkpoint.rejected,
        source_counts=checkpoint.source_counts,
    )

    custom_resolvers = load_resolvers_file(getattr(args, "resolvers", None))
    resolver = MultiResolver(
        resolvers=custom_resolvers or None,
        timeout=float(getattr(args, "dns_timeout", DNS_TIMEOUT_DEFAULT) or DNS_TIMEOUT_DEFAULT),
    )
    detector = WildcardDetector(resolver)

    active_keys = [k for k, v in api_keys.items() if v]
    if active_keys:
        logger.info(f"[+] Active API keys: {', '.join(active_keys)}", COLORS.Fore.GREEN)
    else:
        logger.warn("[!] No API keys provided. Add keys for much better coverage.")
    if company:
        logger.info(f"[+] Company mode enabled: '{company}'", COLORS.Fore.GREEN)

    logger.info(
        f"[+] Starting EndpointGalaxy v{__version__} for {domain} at {datetime.now(timezone.utc).isoformat()}",
        COLORS.Fore.GREEN,
    )
    logger.info(f"[+] Mode: {args.mode} | Output: {base_out}\n", COLORS.Fore.GREEN)

    do_subdomains = args.mode in ("subdomains", "both")
    do_endpoints = args.mode in ("endpoints", "both")

    subdomains: Set[str] = {domain}
    if do_subdomains:
        subdomains = run_subdomain_discovery(
            domain,
            company,
            args,
            api_keys,
            collector=collector,
            checkpoint=checkpoint,
            resolver=resolver,
            detector=detector,
            logger=logger,
        )
        sd_list = sorted(subdomains)
        atomic_write_lines(base_out / "subdomains.txt", sd_list)

        # Write transparent separated category files
        resolved_list = sorted(
            r.domain for r in collector.records.values() if r.category == ValidationCategory.VALID_RESOLVED
        )
        unresolved_list = sorted(
            r.domain for r in collector.records.values() if r.category == ValidationCategory.VALID_UNRESOLVED
        )
        wildcard_list = sorted(
            r.domain for r in collector.records.values() if r.category == ValidationCategory.POTENTIAL_WILDCARD
        )
        rejected_lines = sorted(
            f"{rej.raw}\t{rej.source}\t{rej.reason}" for rej in collector.rejected.values()
        )
        atomic_write_lines(base_out / "validated_subdomains.txt", resolved_list)
        atomic_write_lines(base_out / "unresolved_subdomains.txt", unresolved_list)
        atomic_write_lines(base_out / "wildcard_subdomains.txt", wildcard_list)
        atomic_write_lines(base_out / "rejected_candidates.txt", rejected_lines)
        logger.info(f"\n[saved] {len(sd_list)} subdomains -> {base_out / 'subdomains.txt'}", COLORS.Fore.MAGENTA)
    else:
        # Endpoints-only mode: still verify target root DNS status for metadata
        classify_records_with_dns(collector, args, resolver, detector, logger=logger)

    # Probe hosts (and finish early if subdomains-only mode)
    in_scope_endpoints: List[str] = []
    excluded_endpoints: List[str] = []
    sensitive_out: List[str] = []
    alive_lines: List[str] = []
    tool_counts: Dict[str, int] = defaultdict(int)

    if not do_endpoints:
        all_hosts = sorted(subdomains)
        domain_lines: List[str] = []
        if all_hosts and not getattr(args, "no_http_probe", False):
            try:
                domain_results = asyncio.run(gather_domains(all_hosts, args.domain_concurrency, args.timeout))
            except Exception:
                domain_results = []
            for host, code in sorted(domain_results or [], key=lambda x: x[0]):
                if host in collector.records:
                    collector.records[host].http_status = code
                    collector.records[host].compute_confidence()
                domain_lines.append(("ERR" if code is None else str(code)) + f"\t{host}")
        if not domain_lines:
            for h in all_hosts:
                rec = collector.records.get(h)
                if rec and rec.resolved_ips:
                    domain_lines.append(f"RESOLVE:{rec.resolved_ips[0]}\t{h}")
                else:
                    domain_lines.append(f"ERR\t{h}")
        atomic_write_lines(base_out / "domains.txt", domain_lines)
        logger.info(f"[saved] {len(domain_lines)} hosts -> {base_out / 'domains.txt'}", COLORS.Fore.MAGENTA)
    else:
        logger.info("\n[Endpoint Collection Phase]", COLORS.Fore.MAGENTA)
        # Collect archive endpoints across all valid non-wildcard subdomains, but run active crawlers only on DNS-resolved ones
        target_subs = sorted(
            {domain}
            | {
                r.domain
                for r in collector.records.values()
                if r.category in (ValidationCategory.VALID_RESOLVED, ValidationCategory.VALID_UNRESOLVED)
                and (is_in_scope(r.domain, domain) or r.scope == ScopeType.COMPANY_ASSET)
            }
        ) if do_subdomains else [domain]

        logger.info(f"[*] Collecting endpoints across {len(target_subs)} target(s)...", COLORS.Fore.CYAN)
        aggregated_endpoints: Set[str] = set(checkpoint.endpoints)
        aggregated_sensitive: Dict[str, str] = dict(checkpoint.sensitive)
        for k, v in checkpoint.tool_counts.items():
            tool_counts[k] = v

        for sub in target_subs:
            if sub in checkpoint.completed_endpoint_subs:
                logger.detail(f"[resume] skipping completed endpoint target: {sub}", COLORS.Fore.YELLOW)
                continue
            rec = collector.records.get(sub)
            is_live_dns = True if rec is None else (rec.dns_status == DnsStatus.RESOLVED or not do_subdomains)
            logger.info(f"[>>] {sub}", COLORS.Fore.BLUE)
            try:
                eps, sens, counts = collect_for_subdomain(
                    sub,
                    args,
                    api_keys.get("otx"),
                    api_keys.get("urlscan"),
                    scope_root=domain,
                    is_live_dns=is_live_dns,
                    logger=logger,
                )
                aggregated_endpoints.update(eps)
                for su, why in sens:
                    aggregated_sensitive[su] = why
                for k, v in counts.items():
                    tool_counts[k] += v
                checkpoint.completed_endpoint_subs.add(sub)
                checkpoint.endpoints = aggregated_endpoints
                checkpoint.sensitive = aggregated_sensitive
                checkpoint.tool_counts = dict(tool_counts)
                checkpoint.save()
            except Exception as exc:
                logger.error(f"    [!] error on {sub}: {exc}")

        aggregated_endpoints.discard("")
        all_eps = sorted(aggregated_endpoints)
        in_scope_endpoints = [u for u in all_eps if is_in_scope(extract_host(u), domain)]
        excluded_endpoints = [u for u in all_eps if not is_in_scope(extract_host(u), domain)]

        logger.info(f"[scope] {len(in_scope_endpoints)} in-scope, {len(excluded_endpoints)} out-of-scope", COLORS.Fore.CYAN)
        atomic_write_lines(base_out / "all_endpoints.txt", in_scope_endpoints)
        logger.info(f"[saved] {len(in_scope_endpoints)} endpoints -> {base_out / 'all_endpoints.txt'}", COLORS.Fore.MAGENTA)
        if excluded_endpoints:
            atomic_write_lines(base_out / "excluded_endpoints.txt", excluded_endpoints)
            logger.warn(f"[excluded] {len(excluded_endpoints)} -> {base_out / 'excluded_endpoints.txt'}")

        # Build domains.txt from validated subdomains union in-scope endpoint hosts
        endpoint_hosts = {extract_host(u) for u in in_scope_endpoints if u}
        validated_hosts = {
            r.domain for r in collector.records.values()
            if r.category == ValidationCategory.VALID_RESOLVED
        }
        all_hosts = sorted({h for h in (endpoint_hosts | validated_hosts) if h and validate_and_normalize_domain(h).is_valid})
        logger.info(f"[domains] {len(all_hosts)} unique hosts", COLORS.Fore.CYAN)

        domain_lines = []
        if all_hosts and not getattr(args, "no_http_probe", False):
            try:
                domain_results = asyncio.run(gather_domains(all_hosts, args.domain_concurrency, args.timeout))
            except Exception as exc:
                logger.warn(f"[domains] HTTP probe error: {exc} — falling back to DNS")
                domain_results = []
            for host, code in sorted(domain_results or [], key=lambda x: x[0]):
                if host in collector.records:
                    collector.records[host].http_status = code
                    collector.records[host].compute_confidence()
                domain_lines.append(("ERR" if code is None else str(code)) + f"\t{host}")
        if not domain_lines:
            for h in all_hosts or [domain]:
                res = resolver.resolve(h)
                if res.status == DnsStatus.RESOLVED and res.ips:
                    domain_lines.append(f"RESOLVE:{res.ips[0]}\t{h}")
                else:
                    domain_lines.append(f"ERR\t{h}")

        atomic_write_lines(base_out / "domains.txt", domain_lines)
        logger.info(f"[saved] {len(domain_lines)} hosts -> {base_out / 'domains.txt'}", COLORS.Fore.MAGENTA)

        # Sensitive files probing
        from .endpoints import has_media_extension
        to_probe = [
            (u, why)
            for u, why in sorted(aggregated_sensitive.items())
            if is_in_scope(extract_host(u), domain) and not has_media_extension(u)
        ]
        if not to_probe:
            atomic_write_lines(base_out / "sensitive_files.txt", [])
            logger.info("[saved] sensitive_files.txt (0 entries)", COLORS.Fore.MAGENTA)
        else:
            if getattr(args, "no_http_probe", False):
                sensitive_out = [f"{url}\t{why}\tSKIPPED" for url, why in to_probe]
            else:
                logger.warn(f"[sensitive] probing {len(to_probe)} items...")
                probed = probe_sensitive_urls(
                    to_probe,
                    threads=args.threads,
                    timeout=min(float(args.timeout), 8.0),
                    quiet=getattr(args, "quiet", False),
                )
                for url, why in to_probe:
                    code = probed.get(url)
                    sensitive_out.append(f"{url}\t{why}\t{'UNKNOWN' if code is None else code}")
            atomic_write_lines(base_out / "sensitive_files.txt", sensitive_out)
            logger.info(f"[saved] sensitive_files.txt ({len(sensitive_out)})", COLORS.Fore.MAGENTA)

        # Alive endpoints probing
        if getattr(args, "alive", False) and in_scope_endpoints and not getattr(args, "no_http_probe", False):
            logger.warn(f"[alive] probing {len(in_scope_endpoints)} endpoints...")
            try:
                alive_results = asyncio.run(gather_alive(in_scope_endpoints, args.threads, args.timeout))
            except Exception:
                alive_results = []
            alive_lines = sorted(
                [("ERR" if c is None else str(c)) + f"\t{u}" for u, c in alive_results],
                key=lambda x: (0 if x.startswith("ERR") else int(x.split("\t", 1)[0]), x),
            )
            atomic_write_lines(base_out / "alive_endpoints.txt", alive_lines)
            logger.info(f"[saved] alive_endpoints.txt ({len(alive_lines)})", COLORS.Fore.MAGENTA)

        # Tool summary
        ordered = [
            "waybackurls", "gospider", "hakrawler", "katana", "OTX",
            "URLScan", "gau", "CommonCrawl", "wayback_cdx", "robots_sitemaps",
        ]
        parts = [f"[{t}] {tool_counts.get(t, 0)}" for t in ordered]
        for t, v in sorted(tool_counts.items()):
            if t not in ordered:
                parts.append(f"[{t}] {v}")
        logger.info(" ".join(parts), COLORS.Style.BRIGHT + COLORS.Fore.GREEN)

    # Write detailed subdomain metadata TSV and optional structured JSON report
    detail_lines = [
        "domain\tcategory\tdns_status\tis_wildcard\tconfidence\thttp_status\tfirst_seen\tsources\tresolved_ips"
    ]
    for dom in sorted(collector.records.keys()):
        rec = collector.records[dom]
        rec.compute_confidence()
        detail_lines.append(
            "\t".join([
                rec.domain,
                rec.category,
                rec.dns_status,
                str(rec.is_wildcard).lower(),
                rec.confidence,
                "" if rec.http_status is None else str(rec.http_status),
                rec.first_seen,
                ",".join(sorted(rec.sources)),
                ",".join(rec.resolved_ips),
            ])
        )
    atomic_write_lines(base_out / "subdomains_detailed.tsv", detail_lines)

    if getattr(args, "json", False):
        report_payload = {
            "tool": "EndpointGalaxy",
            "version": __version__,
            "target": domain,
            "company": company,
            "mode": args.mode,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "valid_resolved": sum(
                    1 for r in collector.records.values() if r.category == ValidationCategory.VALID_RESOLVED
                ),
                "valid_unresolved": sum(
                    1 for r in collector.records.values() if r.category == ValidationCategory.VALID_UNRESOLVED
                ),
                "potential_wildcard": sum(
                    1 for r in collector.records.values() if r.category == ValidationCategory.POTENTIAL_WILDCARD
                ),
                "rejected_candidates": len(collector.rejected),
                "in_scope_endpoints": len(in_scope_endpoints),
                "excluded_endpoints": len(excluded_endpoints),
                "sensitive_files": len(sensitive_out),
            },
            "subdomains": {
                ValidationCategory.VALID_RESOLVED: [
                    r.to_dict() for r in sorted(collector.records.values(), key=lambda x: x.domain)
                    if r.category == ValidationCategory.VALID_RESOLVED
                ],
                ValidationCategory.VALID_UNRESOLVED: [
                    r.to_dict() for r in sorted(collector.records.values(), key=lambda x: x.domain)
                    if r.category == ValidationCategory.VALID_UNRESOLVED
                ],
                ValidationCategory.POTENTIAL_WILDCARD: [
                    r.to_dict() for r in sorted(collector.records.values(), key=lambda x: x.domain)
                    if r.category == ValidationCategory.POTENTIAL_WILDCARD
                ],
                ValidationCategory.REJECTED: [
                    rej.to_dict() for rej in sorted(collector.rejected.values(), key=lambda x: x.raw)
                ],
            },
            "endpoints": {
                "in_scope": in_scope_endpoints,
                "excluded": excluded_endpoints,
                "sensitive": sensitive_out,
                "alive": alive_lines,
                "tool_counts": dict(tool_counts),
            },
        }
        atomic_write_json(base_out / "report.json", report_payload)
        logger.info(f"[saved] structured JSON report -> {base_out / 'report.json'}", COLORS.Fore.MAGENTA)

    logger.info(f"\n[+] Done. All results saved under: {base_out}", COLORS.Fore.GREEN)
    return 0
