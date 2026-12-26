"""Multi-resolver DNS verification, wildcard detection, AXFR, bruteforce, permutations, DNSX."""

from __future__ import annotations

import concurrent.futures
import os
import secrets
import socket
import tempfile
import threading
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .config import (
    DEFAULT_RESOLVERS,
    DNS_TIMEOUT_DEFAULT,
    MAX_PERMUTATION_CANDIDATES,
)
from .models import DnsCheckResult, DnsStatus
from .utils import COLORS, DiagnosticLogger, find_executable, run_subprocess_capture
from .validation import is_in_scope, validate_and_normalize_domain

try:
    import dns.exception
    import dns.query
    import dns.resolver
    import dns.zone
    _DNSPYTHON_AVAILABLE = True
except ImportError:
    _DNSPYTHON_AVAILABLE = False


def load_resolvers_file(path: Optional[str]) -> List[str]:
    """Load valid IPv4/IPv6 resolver addresses from a file."""
    if not path:
        return []
    p = Path(path)
    if not p.is_file():
        return []
    resolvers: List[str] = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        item = line.strip().split("#", 1)[0].strip()
        if item:
            resolvers.append(item)
    return list(dict.fromkeys(resolvers))


class MultiResolver:
    """
    Reliable DNS resolver that queries A/AAAA/CNAME and retries across multiple
    resolvers on SERVFAIL or timeout so transient resolver failures do not drop valid hosts.
    """

    def __init__(
        self,
        resolvers: Optional[Sequence[str]] = None,
        timeout: float = DNS_TIMEOUT_DEFAULT,
        use_system_first: bool = True,
        query_fn: Optional[Callable[[str, str, Optional[str], float], Tuple[str, List[str]]]] = None,
    ):
        self.timeout = max(0.5, float(timeout))
        self.custom_resolvers = list(resolvers) if resolvers else list(DEFAULT_RESOLVERS)
        self.use_system_first = use_system_first
        self._query_fn = query_fn

    def _resolver_chain(self) -> List[Optional[str]]:
        chain: List[Optional[str]] = []
        if self.use_system_first:
            chain.append(None)  # None = OS/system configured dnspython resolver
        for r in self.custom_resolvers:
            if r not in chain:
                chain.append(r)
        return chain or [None]

    def _dnspython_query(
        self, hostname: str, rdtype: str, nameserver: Optional[str], timeout: float
    ) -> Tuple[str, List[str]]:
        if not _DNSPYTHON_AVAILABLE:
            if rdtype == "A":
                try:
                    infos = socket.getaddrinfo(hostname, None, socket.AF_INET)
                    ips = sorted({info[4][0] for info in infos})
                    return (DnsStatus.RESOLVED, ips) if ips else (DnsStatus.NO_DATA, [])
                except socket.gaierror as exc:
                    err_no = getattr(exc, "errno", 0)
                    # EAI_NONAME / WSAHOST_NOT_FOUND
                    if err_no in (11001, -2, 8):
                        return DnsStatus.NXDOMAIN, []
                    return DnsStatus.DNS_ERROR, []
            return DnsStatus.NO_DATA, []

        resolver = dns.resolver.Resolver(configure=(nameserver is None))
        if nameserver is not None:
            resolver.nameservers = [nameserver]
        resolver.timeout = timeout
        resolver.lifetime = timeout
        try:
            answer = resolver.resolve(hostname, rdtype, raise_on_no_answer=True)
            values = [str(rdata).rstrip(".").lower() for rdata in answer]
            return DnsStatus.RESOLVED, values
        except dns.resolver.NXDOMAIN:
            return DnsStatus.NXDOMAIN, []
        except dns.resolver.NoAnswer:
            return DnsStatus.NO_DATA, []
        except dns.resolver.YXDOMAIN:
            return DnsStatus.NXDOMAIN, []
        except (dns.exception.Timeout, dns.resolver.NoNameservers):
            return DnsStatus.DNS_ERROR, []
        except dns.exception.DNSException:
            return DnsStatus.DNS_ERROR, []

    def resolve(self, hostname: str) -> DnsCheckResult:
        """Resolve A, AAAA, and CNAME records across the fallback resolver chain."""
        query = self._query_fn or self._dnspython_query
        chain = self._resolver_chain()
        last_error = ""

        for ns in chain:
            ns_label = ns or "system"
            try:
                status_a, ips_a = query(hostname, "A", ns, self.timeout)
            except Exception as exc:
                last_error = str(exc)
                continue

            if status_a == DnsStatus.DNS_ERROR:
                last_error = f"resolver {ns_label} failed or timed out"
                continue

            if status_a == DnsStatus.NXDOMAIN:
                return DnsCheckResult(
                    domain=hostname,
                    status=DnsStatus.NXDOMAIN,
                    resolver_used=ns_label,
                )

            # Either RESOLVED or NO_DATA on A; inspect AAAA & CNAME on same working resolver
            ips_aaaa: List[str] = []
            cnames: List[str] = []
            try:
                st6, vals6 = query(hostname, "AAAA", ns, self.timeout)
                if st6 == DnsStatus.RESOLVED:
                    ips_aaaa = vals6
            except Exception:
                pass
            try:
                stc, valsc = query(hostname, "CNAME", ns, self.timeout)
                if stc == DnsStatus.RESOLVED:
                    cnames = valsc
            except Exception:
                pass

            if ips_a or ips_aaaa or cnames:
                return DnsCheckResult(
                    domain=hostname,
                    status=DnsStatus.RESOLVED,
                    ips=sorted(set(ips_a)),
                    ipv6=sorted(set(ips_aaaa)),
                    cnames=sorted(set(cnames)),
                    resolver_used=ns_label,
                )

            return DnsCheckResult(
                domain=hostname,
                status=DnsStatus.NO_DATA,
                resolver_used=ns_label,
            )

        return DnsCheckResult(
            domain=hostname,
            status=DnsStatus.DNS_ERROR,
            error=last_error or "all resolvers failed",
        )

    def query_records(self, hostname: str, rdtype: str) -> Tuple[str, List[str]]:
        """Query arbitrary DNS record type (CNAME/NS/MX/TXT/SRV/A/AAAA) with fallback chain."""
        query = self._query_fn or self._dnspython_query
        for ns in self._resolver_chain():
            try:
                status, vals = query(hostname, rdtype, ns, self.timeout)
            except Exception:
                continue
            if status == DnsStatus.DNS_ERROR:
                continue
            return status, list(vals or [])
        return DnsStatus.DNS_ERROR, []

    def resolve_cname_chain(self, hostname: str, max_hops: int = 8) -> Tuple[List[str], str]:
        """
        Follow CNAME hops even when A queries return NXDOMAIN/NO_DATA (crucial for
        dangling CNAME takeover detection). Returns `(chain_targets, terminal_a_status)`.
        """
        norm_start = (hostname or "").strip().lower().rstrip(".")
        if not norm_start:
            return [], DnsStatus.NO_DATA
        chain: List[str] = []
        seen: Set[str] = {norm_start}
        current = norm_start

        for _ in range(max(1, int(max_hops))):
            st_c, vals_c = self.query_records(current, "CNAME")
            if st_c != DnsStatus.RESOLVED or not vals_c:
                break
            next_hop = ""
            for raw in vals_c:
                cand = str(raw or "").strip().lower().rstrip(".")
                out = validate_and_normalize_domain(cand)
                if out.is_valid and out.normalized not in seen:
                    next_hop = out.normalized
                    break
            if not next_hop:
                break
            seen.add(next_hop)
            chain.append(next_hop)
            current = next_hop

        if not chain:
            return [], DnsStatus.NO_DATA
        terminal_res = self.resolve(chain[-1])
        return chain, terminal_res.status


class WildcardDetector:
    """
    Detects wildcard DNS on root and sub-zones using multiple random probes
    and checks A, AAAA, and CNAME records to handle round-robin wildcards.
    """

    def __init__(self, resolver: MultiResolver, probe_count: int = 3):
        self.resolver = resolver
        self.probe_count = max(2, probe_count)
        self._lock = threading.Lock()
        self._zone_cache: Dict[str, Dict[str, Set[str]]] = {}

    def probe_zone(self, zone: str) -> Dict[str, Set[str]]:
        """Probe a parent zone for wildcard responses and cache the signature."""
        norm_zone = (zone or "").strip().rstrip(".").lower()
        with self._lock:
            if norm_zone in self._zone_cache:
                return self._zone_cache[norm_zone]

        ips: Set[str] = set()
        ipv6: Set[str] = set()
        cnames: Set[str] = set()
        wildcard_hits = 0

        for _ in range(self.probe_count):
            label = f"egwc-{secrets.token_hex(6)}"
            probe_host = f"{label}.{norm_zone}"
            res = self.resolver.resolve(probe_host)
            if res.status == DnsStatus.RESOLVED:
                wildcard_hits += 1
                ips.update(res.ips)
                ipv6.update(res.ipv6)
                cnames.update(res.cnames)

        signature = {
            "active": {"1"} if wildcard_hits >= 1 else set(),
            "ips": ips,
            "ipv6": ipv6,
            "cnames": cnames,
        }
        with self._lock:
            self._zone_cache[norm_zone] = signature
        return signature

    def match_candidate(self, dns_res: DnsCheckResult, root_domain: str) -> Tuple[bool, str]:
        """Check whether a resolved host matches wildcard DNS on root or immediate parent."""
        if dns_res.status != DnsStatus.RESOLVED:
            return False, ""

        zones_to_check: List[str] = [root_domain]
        parts = dns_res.domain.split(".")
        if len(parts) > len(root_domain.split(".")) + 1:
            parent_zone = ".".join(parts[1:])
            if parent_zone != root_domain and is_in_scope(parent_zone, root_domain):
                zones_to_check.append(parent_zone)

        for zone in zones_to_check:
            sig = self.probe_zone(zone)
            if not sig["active"]:
                continue

            cand_ips = set(dns_res.ips)
            cand_v6 = set(dns_res.ipv6)
            cand_cnames = set(dns_res.cnames)

            if cand_ips and sig["ips"] and cand_ips.issubset(sig["ips"]):
                return True, f"matches_wildcard_ips({zone}:{','.join(sorted(cand_ips))})"
            if cand_v6 and sig["ipv6"] and cand_v6.issubset(sig["ipv6"]):
                return True, f"matches_wildcard_ipv6({zone})"
            if cand_cnames and sig["cnames"] and cand_cnames.issubset(sig["cnames"]):
                return True, f"matches_wildcard_cname({zone})"

            # Round-robin wildcard fallback: probe a fresh random sibling under same parent
            parent = ".".join(dns_res.domain.split(".")[1:]) if "." in dns_res.domain else zone
            sibling_res = self.resolver.resolve(f"egwc-{secrets.token_hex(6)}.{parent}")
            if sibling_res.status == DnsStatus.RESOLVED:
                if cand_ips and sibling_res.ips and (cand_ips & set(sibling_res.ips)):
                    return True, f"matches_rotating_wildcard({parent})"
                if not cand_ips and not cand_v6 and cand_cnames and sibling_res.cnames:
                    return True, f"matches_rotating_wildcard_cname({parent})"

        return False, ""


def detect_wildcard(domain: str, resolver: Optional[MultiResolver] = None) -> Optional[str]:
    """Legacy-compatible wildcard check returning a wildcard IP (or CNAME) or None."""
    res_obj = resolver or MultiResolver()
    detector = WildcardDetector(res_obj)
    sig = detector.probe_zone(domain)
    if sig["active"]:
        first = sorted(sig["ips"])[:1] or sorted(sig["ipv6"])[:1] or sorted(sig["cnames"])[:1]
        val = first[0] if first else "wildcard"
        print(COLORS.Fore.YELLOW + f"    [Wildcard] detected! {domain} -> {val} (wildcard DNS active)")
        return val
    return None


def _resolve_ns_ips(
    ns_host: str,
    resolver: Optional[MultiResolver] = None,
) -> Tuple[List[str], str]:
    """Resolve an authoritative nameserver hostname to IPv4/IPv6 addresses."""
    if resolver is not None:
        try:
            res = resolver.resolve(ns_host)
            if res.status == DnsStatus.RESOLVED:
                ips = sorted(set((res.ips or []) + (res.ipv6 or [])))
                return ips, "resolved"
            if res.status == DnsStatus.NXDOMAIN:
                return [], "nxdomain"
            if res.status == DnsStatus.NO_DATA:
                return [], "no_data"
            return [], "dns_error"
        except Exception:
            pass
    try:
        infos = socket.getaddrinfo(ns_host, None)
        ips = sorted({str(info[4][0]) for info in infos if info and info[4]})
        return (ips, "resolved") if ips else ([], "no_data")
    except socket.gaierror as exc:
        err_no = getattr(exc, "errno", 0)
        if err_no in (11001, -2, 8):
            return [], "nxdomain"
        return [], "dns_error"
    except Exception:
        return [], "dns_error"


def discover_nameservers(
    domain: str,
    *,
    resolver: Optional[MultiResolver] = None,
    extra_nameservers: Iterable[str] = (),
    allow_external_tools: bool = True,
    timeout: float = 8.0,
    logger: Optional[DiagnosticLogger] = None,
) -> List[Dict[str, object]]:
    """
    Discover ALL authoritative nameservers for `domain` by aggregating:
      1. MultiResolver NS query across the fallback chain
      2. dnspython NS query (when available)
      3. `dig +short NS <domain>` (when installed & external tools enabled)
      4. `extra_nameservers` (e.g., WHOIS / RDAP delegated nameservers)
    Returns normalized, deduplicated entries with resolved IPs and source attribution.
    """
    norm_dom_out = validate_and_normalize_domain(domain)
    norm_domain = norm_dom_out.normalized if norm_dom_out.is_valid else (domain or "").strip().lower().rstrip(".")
    ns_sources: Dict[str, Set[str]] = {}

    def _add(raw_ns: str, src: str) -> None:
        cleaned = str(raw_ns or "").strip().rstrip(".").lower()
        out = validate_and_normalize_domain(cleaned)
        if out.is_valid:
            ns_sources.setdefault(out.normalized, set()).add(src)

    # 1. MultiResolver fallback chain (also supports mocked query_fn cleanly)
    if resolver is not None:
        query_fn = resolver._query_fn or resolver._dnspython_query
        for ns_server in resolver._resolver_chain():
            try:
                st, vals = query_fn(norm_domain, "NS", ns_server, min(resolver.timeout, timeout))
                if st == DnsStatus.RESOLVED and vals:
                    for val in vals:
                        _add(val, "dns:ns")
                    break
                if st == DnsStatus.NXDOMAIN:
                    break
            except Exception:
                continue

    # 2. Direct dnspython NS query (skipped if custom mock query_fn was supplied to resolver)
    if _DNSPYTHON_AVAILABLE and (resolver is None or resolver._query_fn is None):
        try:
            res = dns.resolver.Resolver()
            res.timeout = min(timeout, 5.0)
            res.lifetime = min(timeout, 8.0)
            for rdata in res.resolve(norm_domain, "NS"):
                _add(str(rdata.target), "dnspython:ns")
        except Exception:
            pass

    # 3. `dig +short NS <domain>` fallback/corroboration
    if allow_external_tools and (resolver is None or resolver._query_fn is None):
        dig_bin = find_executable(["dig"])
        if dig_bin:
            ns_out = run_subprocess_capture([dig_bin, "+short", "NS", norm_domain], timeout=max(5, int(timeout)), logger=logger)
            for line in (ns_out or "").splitlines():
                _add(line, "dig:ns")

    # 4. WHOIS / RDAP delegated nameservers (or caller-provided NS hints)
    for raw_ns in extra_nameservers or ():
        _add(str(raw_ns), "whois/rdap")

    entries: List[Dict[str, object]] = []
    for ns_host in sorted(ns_sources.keys()):
        ips, status = _resolve_ns_ips(ns_host, resolver=resolver)
        entries.append({
            "nameserver": ns_host,
            "ips": ips,
            "status": status,
            "resolvable": status == "resolved" and bool(ips),
            "sources": sorted(ns_sources[ns_host]),
        })
    return entries


def _classify_axfr_error(exc: Exception) -> Tuple[str, str]:
    txt = str(exc or "").strip()
    low = txt.lower()
    if any(k in low for k in ("timed out", "timeout")):
        return "timeout", txt[:120] or "AXFR query timed out"
    if any(k in low for k in ("refused", "notauth", "notimp", "servfail", "transfer failed", "xfr error", "transfererror", "expected rcode", "formerr")):
        return "refused", txt[:120] or "zone transfer refused"
    return "error", txt[:120] or exc.__class__.__name__


def attempt_zone_transfer_detailed(
    domain: str,
    *,
    resolver: Optional[MultiResolver] = None,
    extra_nameservers: Iterable[str] = (),
    allow_external_tools: bool = True,
    timeout: float = 10.0,
    logger: Optional[DiagnosticLogger] = None,
) -> Dict[str, object]:
    """
    Discover ALL authoritative nameservers for `domain` and test DNS zone transfer (AXFR)
    against every discovered nameserver, recording per-NS results and extracted records.
    """
    norm_dom_out = validate_and_normalize_domain(domain)
    norm_domain = norm_dom_out.normalized if norm_dom_out.is_valid else (domain or "").strip().lower().rstrip(".")

    msg = f"    [ZoneTransfer] discovering all NS records for {norm_domain}..."
    if logger:
        logger.info(msg, COLORS.Fore.CYAN)
    else:
        print(COLORS.Fore.CYAN + msg)

    ns_entries = discover_nameservers(
        norm_domain,
        resolver=resolver,
        extra_nameservers=extra_nameservers,
        allow_external_tools=allow_external_tools,
        timeout=timeout,
        logger=logger,
    )

    if ns_entries:
        ns_preview = ", ".join(
            f"{e['nameserver']} ({','.join(e['ips'][:2])})" if e["ips"] else f"{e['nameserver']} ({e['status']})"
            for e in ns_entries[:8]
        )
        more_s = f" (+{len(ns_entries) - 8} more)" if len(ns_entries) > 8 else ""
        found_msg = f"    [ZoneTransfer] found {len(ns_entries)} nameserver(s) for {norm_domain}: {ns_preview}{more_s}"
        if logger:
            logger.info(found_msg, COLORS.Fore.CYAN)
        else:
            print(COLORS.Fore.CYAN + found_msg)
    else:
        none_msg = f"    [ZoneTransfer] no nameservers discovered for {norm_domain}"
        if logger:
            logger.warn(none_msg)
        else:
            print(COLORS.Fore.YELLOW + none_msg)

    dig_bin = find_executable(["dig"]) if allow_external_tools else None
    found_hosts: Set[str] = set()
    sample_records: List[Dict[str, str]] = []
    seen_records: Set[Tuple[str, str, str]] = set()
    attempts: List[Dict[str, object]] = []
    vuln_servers: List[str] = []
    total_records = 0

    for entry in ns_entries:
        ns_host = str(entry["nameserver"])
        ips = list(entry["ips"])
        ns_status = str(entry["status"])

        if ns_status == "nxdomain":
            attempts.append({
                "nameserver": ns_host,
                "ips": [],
                "method": "dns",
                "status": "unresolvable",
                "record_count": 0,
                "detail": "nameserver hostname returned NXDOMAIN (dangling NS check recommended)",
            })
            if logger:
                logger.warn(f"    [ZoneTransfer] {ns_host}: unresolvable (NXDOMAIN)")
            continue

        ns_hosts_found: Set[str] = set()
        ns_rec_count = 0
        axfr_status = "error"
        axfr_detail = "no AXFR client available (install dnspython or dig)"
        method_used = "none"

        # 1. Try dnspython AXFR against resolved IP(s) first, then hostname fallback
        if _DNSPYTHON_AVAILABLE:
            method_used = "dnspython"
            xfr_targets = ips[:2] if ips else [ns_host]
            for target_addr in xfr_targets:
                try:
                    z = dns.zone.from_xfr(dns.query.xfr(target_addr, norm_domain, timeout=timeout))
                    for name, node in z.nodes.items():
                        raw_name = str(name).strip()
                        is_abs = raw_name.endswith(".")
                        n = raw_name.rstrip(".")
                        if n == "@":
                            fqdn = norm_domain
                        elif is_abs:
                            fqdn = n
                        else:
                            fqdn = n if is_in_scope(n, norm_domain) else f"{n}.{norm_domain}"
                        outcome = validate_and_normalize_domain(fqdn)
                        if outcome.is_valid and is_in_scope(outcome.normalized, norm_domain):
                            ns_hosts_found.add(outcome.normalized)
                        for rdataset in node.rdatasets:
                            rtype = dns.rdatatype.to_text(rdataset.rdtype)
                            for rdata in rdataset:
                                val = str(rdata).strip()
                                ns_rec_count += 1
                                rec_key = (fqdn.lower(), rtype, val[:120])
                                if rec_key not in seen_records and len(sample_records) < 50:
                                    seen_records.add(rec_key)
                                    sample_records.append({"name": fqdn.lower(), "type": rtype, "value": val[:160]})
                    if ns_rec_count > 0 or ns_hosts_found:
                        axfr_status = "vulnerable"
                        axfr_detail = f"AXFR allowed via {target_addr} ({ns_rec_count} record(s), {len(ns_hosts_found)} host(s))"
                        break
                    axfr_status = "refused"
                    axfr_detail = f"empty zone transfer response from {target_addr}"
                except Exception as exc:
                    axfr_status, axfr_detail = _classify_axfr_error(exc)
                    if axfr_status == "refused":
                        break

        # 2. Fallback to `dig AXFR` if dnspython unavailable or failed with non-refusal error
        if axfr_status not in ("vulnerable", "refused") and dig_bin:
            method_used = "dig"
            axfr_raw = run_subprocess_capture([dig_bin, "AXFR", norm_domain, f"@{ns_host}"], timeout=max(10, int(timeout) + 5), logger=logger)
            low_raw = (axfr_raw or "").lower()
            dig_recs = 0
            dig_hosts: Set[str] = set()
            for line in (axfr_raw or "").splitlines():
                ls = line.strip()
                if not ls or ls.startswith(";"):
                    continue
                parts = ls.split()
                if len(parts) >= 5 and parts[2].upper() == "IN":
                    outcome = validate_and_normalize_domain(parts[0])
                    if outcome.is_valid and is_in_scope(outcome.normalized, norm_domain):
                        dig_hosts.add(outcome.normalized)
                    dig_recs += 1
                    rec_key = (parts[0].rstrip(".").lower(), parts[3].upper(), " ".join(parts[4:])[:120])
                    if rec_key not in seen_records and len(sample_records) < 50:
                        seen_records.add(rec_key)
                        sample_records.append({
                            "name": parts[0].rstrip(".").lower(),
                            "type": parts[3].upper(),
                            "value": " ".join(parts[4:])[:160],
                        })
            if dig_recs > 0:
                axfr_status = "vulnerable"
                ns_rec_count = dig_recs
                ns_hosts_found.update(dig_hosts)
                axfr_detail = f"AXFR allowed via dig ({dig_recs} record(s), {len(dig_hosts)} host(s))"
            elif any(k in low_raw for k in ("transfer failed", "refused", "notauth", "notimp", "servfail")):
                axfr_status = "refused"
                axfr_detail = "zone transfer refused (dig)"
            elif "timed out" in low_raw or "no servers could be reached" in low_raw:
                axfr_status = "timeout"
                axfr_detail = "dig AXFR timed out / unreachable"
            elif not axfr_raw.strip() and axfr_status == "error":
                axfr_detail = "empty dig AXFR response"

        found_hosts.update(ns_hosts_found)
        total_records += ns_rec_count
        if axfr_status == "vulnerable":
            vuln_servers.append(ns_host)
            win_msg = f"    [ZoneTransfer] VULNERABLE on {ns_host} ({norm_domain}): {ns_rec_count} record(s), {len(ns_hosts_found)} host(s)"
            if logger:
                logger.warn(win_msg)
            else:
                print(COLORS.Fore.RED + win_msg)
        elif logger:
            tone = COLORS.Fore.GREEN if axfr_status == "refused" else COLORS.Fore.YELLOW
            logger.info(f"    [ZoneTransfer] {norm_domain} @ {ns_host}: {axfr_status} ({axfr_detail})", tone)

        attempts.append({
            "nameserver": ns_host,
            "ips": ips,
            "method": method_used,
            "status": axfr_status,
            "record_count": ns_rec_count,
            "detail": axfr_detail,
        })

    if not vuln_servers and ns_entries:
        ok_msg = f"    [ZoneTransfer] no zone transfer succeeded on {norm_domain} across {len(ns_entries)} NS (expected)"
        if logger:
            logger.info(ok_msg, COLORS.Fore.GREEN)
        else:
            print(COLORS.Fore.YELLOW + ok_msg)

    return {
        "domain": norm_domain,
        "nameservers": ns_entries,
        "attempts": attempts,
        "vulnerable": bool(vuln_servers),
        "vulnerable_servers": vuln_servers,
        "discovered_hosts": sorted(found_hosts),
        "records_count": total_records,
        "sample_records": sample_records,
    }


def attempt_zone_transfer(
    domain: str,
    logger: Optional[DiagnosticLogger] = None,
    timeout: float = 10.0,
) -> List[str]:
    """Attempt DNS zone transfer (AXFR) against all authoritative NS servers (legacy List[str] API)."""
    res = attempt_zone_transfer_detailed(domain, logger=logger, timeout=timeout)
    return list(res["discovered_hosts"])


def _python_resolve_candidates(
    domain: str,
    candidates: Sequence[str],
    resolver: MultiResolver,
    detector: Optional[WildcardDetector] = None,
    max_workers: int = 80,
) -> List[str]:
    """Resolve candidate FQDNs in parallel using MultiResolver and filter wildcards."""
    unique_cands: List[str] = []
    seen: Set[str] = set()
    for raw in candidates:
        outcome = validate_and_normalize_domain(raw)
        if outcome.is_valid and is_in_scope(outcome.normalized, domain) and outcome.normalized not in seen:
            seen.add(outcome.normalized)
            unique_cands.append(outcome.normalized)

    if not unique_cands:
        return []

    det = detector or WildcardDetector(resolver)
    det.probe_zone(domain)
    found: List[str] = []

    def _check(fqdn: str) -> Optional[str]:
        res = resolver.resolve(fqdn)
        if res.status != DnsStatus.RESOLVED:
            return None
        is_wc, _ = det.match_candidate(res, domain)
        return None if is_wc else fqdn

    workers = min(max_workers, max(1, len(unique_cands)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for res_host in pool.map(_check, unique_cands):
            if res_host:
                found.append(res_host)
    return sorted(set(found))


def bruteforce_subdomains(
    domain: str,
    wordlist: Sequence[str],
    wildcard_ip: Optional[str] = None,
    *,
    resolver: Optional[MultiResolver] = None,
    resolvers_list: Optional[Sequence[str]] = None,
    allow_external_tools: bool = True,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """
    DNS bruteforce using puredns/shuffledns/massdns when available, or MultiResolver fallback.
    """
    clean_words: List[str] = []
    seen_words: Set[str] = set()
    for w in wordlist:
        w_clean = (w or "").strip().lower().strip(".")
        if not w_clean or w_clean in seen_words:
            continue
        fqdn = f"{w_clean}.{domain}"
        if validate_and_normalize_domain(fqdn).is_valid:
            seen_words.add(w_clean)
            clean_words.append(w_clean)

    print(COLORS.Fore.CYAN + f"    [BruteForce] {len(clean_words)} words against {domain}...")
    if not clean_words:
        return []

    found: List[str] = []
    wl_file: Optional[str] = None
    resolvers_file: Optional[str] = None
    candidates_file: Optional[str] = None

    try:
        puredns_bin = find_executable(["puredns"]) if allow_external_tools else None
        shuffledns_bin = find_executable(["shuffledns"]) if allow_external_tools else None
        massdns_bin = find_executable(["massdns"]) if allow_external_tools else None

        if puredns_bin or shuffledns_bin or massdns_bin:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".txt", delete=False) as tf:
                for word in clean_words:
                    tf.write(word + "\n")
                wl_file = tf.name

        if puredns_bin and wl_file:
            cmd = [puredns_bin, "bruteforce", wl_file, domain, "--quiet"]
            out = run_subprocess_capture(cmd, timeout=300, logger=logger)
            for line in out.splitlines():
                outcome = validate_and_normalize_domain(line)
                if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                    found.append(outcome.normalized)
            print(COLORS.Fore.CYAN + f"    [puredns] {len(found)} subdomains")

        elif shuffledns_bin and wl_file:
            res_ips = list(resolvers_list) if resolvers_list else list(DEFAULT_RESOLVERS)
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".txt", delete=False) as rf:
                rf.write("\n".join(res_ips) + "\n")
                resolvers_file = rf.name
            out = run_subprocess_capture(
                [shuffledns_bin, "-d", domain, "-w", wl_file, "-r", resolvers_file, "-silent"],
                timeout=300,
                logger=logger,
            )
            for line in out.splitlines():
                outcome = validate_and_normalize_domain(line)
                if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                    found.append(outcome.normalized)
            print(COLORS.Fore.CYAN + f"    [shuffledns] {len(found)} subdomains")

        elif massdns_bin and wl_file:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".txt", delete=False) as cf:
                for w in clean_words:
                    cf.write(f"{w}.{domain}\n")
                candidates_file = cf.name
            res_ips = list(resolvers_list) if resolvers_list else list(DEFAULT_RESOLVERS)
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".txt", delete=False) as rf:
                rf.write("\n".join(res_ips) + "\n")
                resolvers_file = rf.name
            out = run_subprocess_capture(
                [massdns_bin, "-r", resolvers_file, "-t", "A", "-o", "S", "-w", "-", candidates_file],
                timeout=300,
                logger=logger,
            )
            for line in out.splitlines():
                parts = line.split()
                if parts:
                    outcome = validate_and_normalize_domain(parts[0])
                    if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                        found.append(outcome.normalized)
            print(COLORS.Fore.CYAN + f"    [massdns] {len(found)} subdomains")

        else:
            print(COLORS.Fore.YELLOW + "    [BruteForce] using built-in multi-resolver engine...")
            res_obj = resolver or MultiResolver(resolvers=resolvers_list)
            det = WildcardDetector(res_obj)
            candidates = [f"{w}.{domain}" for w in clean_words]
            found = _python_resolve_candidates(domain, candidates, res_obj, det)
            print(COLORS.Fore.CYAN + f"    [BruteForce/Python] {len(found)} subdomains")

    finally:
        for fp in (wl_file, resolvers_file, candidates_file):
            if fp and os.path.exists(fp):
                try:
                    os.unlink(fp)
                except OSError:
                    pass

    return sorted(set(found))


def _find_altdns_wordlist() -> Optional[str]:
    candidates = [
        Path("/usr/share/altdns/words.txt"),
        Path("/usr/share/endpointgalaxy/altdns-words.txt"),
        Path.home() / ".endpointgalaxy" / "words.txt",
    ]
    for p in candidates:
        if p.is_file():
            return str(p)
    return None


def permutation_scan(
    domain: str,
    known_subs: Sequence[str],
    wildcard_ip: Optional[str] = None,
    *,
    resolver: Optional[MultiResolver] = None,
    resolvers_list: Optional[Sequence[str]] = None,
    allow_external_tools: bool = True,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Generate and resolve subdomain permutations using dnsgen, altdns, or Python fallback."""
    print(COLORS.Fore.CYAN + f"    [Permutations] generating from {len(known_subs)} known subdomains...")
    if not known_subs:
        return []

    subs_file: Optional[str] = None
    out_file: Optional[str] = None
    perm_candidates: Set[str] = set()
    known_set = {s.lower().rstrip(".") for s in known_subs}

    try:
        dnsgen_bin = find_executable(["dnsgen"]) if allow_external_tools else None
        altdns_bin = find_executable(["altdns"]) if allow_external_tools else None
        altdns_words = _find_altdns_wordlist() if altdns_bin else None

        if dnsgen_bin or (altdns_bin and altdns_words):
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".txt", delete=False) as tf:
                for s in known_subs:
                    tf.write(s + "\n")
                subs_file = tf.name

        if dnsgen_bin and subs_file:
            out = run_subprocess_capture([dnsgen_bin, subs_file], timeout=120, logger=logger)
            for line in out.splitlines():
                outcome = validate_and_normalize_domain(line)
                if (
                    outcome.is_valid
                    and is_in_scope(outcome.normalized, domain)
                    and outcome.normalized not in known_set
                ):
                    perm_candidates.add(outcome.normalized)
                    if len(perm_candidates) >= MAX_PERMUTATION_CANDIDATES:
                        break
            print(COLORS.Fore.CYAN + f"    [dnsgen] {len(perm_candidates)} permutations")

        elif altdns_bin and altdns_words and subs_file:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".txt", delete=False) as of:
                out_file = of.name
            run_subprocess_capture(
                [altdns_bin, "-i", subs_file, "-o", out_file, "-w", altdns_words],
                timeout=120,
                logger=logger,
            )
            if os.path.exists(out_file):
                with open(out_file, "r", encoding="utf-8", errors="ignore") as fh:
                    for line in fh:
                        outcome = validate_and_normalize_domain(line)
                        if (
                            outcome.is_valid
                            and is_in_scope(outcome.normalized, domain)
                            and outcome.normalized not in known_set
                        ):
                            perm_candidates.add(outcome.normalized)
                            if len(perm_candidates) >= MAX_PERMUTATION_CANDIDATES:
                                break
            print(COLORS.Fore.CYAN + f"    [altdns] {len(perm_candidates)} permutations")

        else:
            mutation_words = [
                "dev", "staging", "test", "prod", "api", "v1", "v2", "new", "old",
                "beta", "alpha", "admin", "internal", "corp", "us", "eu", "ap",
                "backup", "cdn", "static", "cloud", "secure", "vpn", "app", "web",
                "2", "3", "0", "old2", "backup2", "demo", "uat", "qa", "sandbox",
            ]
            suffix_dot = "." + domain
            for sub in known_subs:
                s_norm = sub.lower().rstrip(".")
                if not s_norm.endswith(suffix_dot):
                    continue
                sub_part = s_norm[: -len(suffix_dot)]
                if not sub_part:
                    continue
                parts = sub_part.split(".")
                for word in mutation_words:
                    for cand in (
                        f"{sub_part}-{word}.{domain}",
                        f"{word}-{sub_part}.{domain}",
                        f"{sub_part}{word}.{domain}",
                        f"{word}.{parts[-1]}.{domain}" if len(parts) > 1 else "",
                    ):
                        if cand and cand not in known_set and validate_and_normalize_domain(cand).is_valid:
                            perm_candidates.add(cand)
                            if len(perm_candidates) >= MAX_PERMUTATION_CANDIDATES:
                                break
                    if len(perm_candidates) >= MAX_PERMUTATION_CANDIDATES:
                        break
                if len(perm_candidates) >= MAX_PERMUTATION_CANDIDATES:
                    break
            print(COLORS.Fore.CYAN + f"    [Permutations/Python] {len(perm_candidates)} candidates")

        if not perm_candidates:
            return []

        res_obj = resolver or MultiResolver(resolvers=resolvers_list)
        det = WildcardDetector(res_obj)
        found = _python_resolve_candidates(domain, sorted(perm_candidates), res_obj, det)
        print(COLORS.Fore.CYAN + f"    [Permutations] {len(found)} new subdomains resolved")
        return found
    finally:
        for fp in (subs_file, out_file):
            if fp and os.path.exists(fp):
                try:
                    os.unlink(fp)
                except OSError:
                    pass


def verify_with_dnsx(
    subdomains: Sequence[str],
    *,
    root_domain: Optional[str] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> Optional[List[str]]:
    """
    Use dnsx to verify which subdomains resolve.
    Returns verified list when dnsx executed cleanly, or None if dnsx is unavailable/failed.
    """
    dnsx_bin = find_executable(["dnsx"])
    if not dnsx_bin:
        print(COLORS.Fore.YELLOW + "    [DNSX] not installed — skipping external DNSX pass")
        return None
    if not subdomains:
        return []

    tmpfile: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".txt", delete=False) as tf:
            for s in subdomains:
                tf.write(s + "\n")
            tmpfile = tf.name

        out = run_subprocess_capture(
            [dnsx_bin, "-l", tmpfile, "-silent", "-nc", "-a", "-resp"],
            timeout=180,
            logger=logger,
        )
        resolved: List[str] = []
        seen: Set[str] = set()
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            token = line.split()[0]
            outcome = validate_and_normalize_domain(token)
            if not outcome.is_valid:
                continue
            if root_domain and not is_in_scope(outcome.normalized, root_domain):
                continue
            if outcome.normalized not in seen:
                seen.add(outcome.normalized)
                resolved.append(outcome.normalized)

        print(COLORS.Fore.CYAN + f"    [DNSX] {len(resolved)}/{len(subdomains)} subdomains verified")
        return resolved
    except Exception as exc:
        print(COLORS.Fore.YELLOW + f"    [DNSX] error: {exc}")
        return None
    finally:
        if tmpfile and os.path.exists(tmpfile):
            try:
                os.unlink(tmpfile)
            except OSError:
                pass


def verify_domains_dns(
    domains: Sequence[str],
    root_domain: str,
    resolver: MultiResolver,
    detector: WildcardDetector,
    *,
    max_workers: int = 30,
) -> Dict[str, Tuple[DnsCheckResult, bool, str]]:
    """
    Verify a batch of validated hostnames via MultiResolver + WildcardDetector.
    Returns {domain: (DnsCheckResult, is_wildcard, wildcard_reason)}.
    """
    if not domains:
        return {}

    detector.probe_zone(root_domain)
    results: Dict[str, Tuple[DnsCheckResult, bool, str]] = {}

    def _check(dom: str) -> Tuple[str, DnsCheckResult, bool, str]:
        dns_res = resolver.resolve(dom)
        is_wc = False
        wc_reason = ""
        if dns_res.status == DnsStatus.RESOLVED:
            parent_root = root_domain if is_in_scope(dom, root_domain) else dom
            if is_in_scope(dom, root_domain) and dom != root_domain:
                is_wc, wc_reason = detector.match_candidate(dns_res, root_domain)
            elif parent_root != dom:
                is_wc, wc_reason = detector.match_candidate(dns_res, parent_root)
        return dom, dns_res, is_wc, wc_reason

    workers = min(max_workers, max(1, len(domains)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for dom, dns_res, is_wc, wc_reason in pool.map(_check, domains):
            results[dom] = (dns_res, is_wc, wc_reason)

    return results
