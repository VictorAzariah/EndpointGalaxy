"""Optional Nuclei template-based vulnerability scanner runner for alive domains."""

from __future__ import annotations

import json
import os
import tempfile
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

from .utils import (
    COLORS,
    DiagnosticLogger,
    SubprocessOutcome,
    find_executable,
    mask_secret,
    run_subprocess_detailed,
)
from .validation import is_in_scope, normalize_url, validate_and_normalize_domain

DEFAULT_EXCLUDED_TAGS = "dos,fuzz,intrusive"
VALID_NUCLEI_SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
_SEVERITY_RANK: Dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "unknown": 5,
}


def _host_allowed(
    host: str,
    scope_root: str,
    company_domains: Optional[Set[str]] = None,
    strict_scope: bool = False,
) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return False
    if is_in_scope(h, scope_root):
        return True
    if not strict_scope and company_domains and h in company_domains:
        return True
    return False


def _normalize_str_list(value: Any) -> List[str]:
    if isinstance(value, str):
        return [x.strip() for x in value.split(",") if x.strip()]
    if isinstance(value, (list, tuple)):
        return [str(x).strip() for x in value if str(x).strip()]
    return []


def select_alive_domains_for_nuclei(
    domain_hosts: Iterable[Dict[str, Any]],
    host_http_map: Dict[str, Tuple[Optional[int], str]],
    scope_root: str,
    *,
    known_schemes: Optional[Dict[str, str]] = None,
    company_domains: Optional[Iterable[str]] = None,
    strict_scope: bool = False,
    max_targets: int = 50,
) -> List[str]:
    """
    Collect and deduplicate alive, in-scope HTTP/HTTPS domains (`100 <= status < 600`)
    for optional Nuclei scanning. Hosts that timed out, failed TLS/connect, or were
    never HTTP-probed are excluded.
    """
    schemes = {k.lower(): v for k, v in (known_schemes or {}).items() if v in ("http", "https")}
    comp_set = {
        validate_and_normalize_domain(d).normalized
        for d in (company_domains or ())
        if validate_and_normalize_domain(d).is_valid
    }

    candidates: List[Tuple[str, int]] = []
    for host, (code, p_status) in sorted((host_http_map or {}).items()):
        if code is None or not (100 <= int(code) < 600):
            continue
        if str(p_status or "").lower() in ("timeout", "tls_error", "connection_error", "not_tested"):
            continue
        candidates.append((str(host), int(code)))
    for row in domain_hosts or ():
        if not isinstance(row, dict):
            continue
        h = str(row.get("host") or "").strip()
        code = row.get("http_status")
        p_status = str(row.get("probe_status") or "").lower()
        if not h or code is None or not (100 <= int(code) < 600):
            continue
        if p_status in ("timeout", "tls_error", "connection_error", "not_tested"):
            continue
        candidates.append((h, int(code)))

    seen_hosts: Set[str] = set()
    targets: List[str] = []
    cap = max(1, int(max_targets))
    for raw_host, _code in candidates:
        outcome = validate_and_normalize_domain(raw_host)
        if not outcome.is_valid:
            continue
        host = outcome.normalized
        if host in seen_hosts:
            continue
        if not _host_allowed(host, scope_root, comp_set, strict_scope):
            continue
        seen_hosts.add(host)
        scheme = schemes.get(host, "https")
        targets.append(f"{scheme}://{host}")
        if len(targets) >= cap:
            break
    return targets


def _extract_host_from_item(obj: Dict[str, Any]) -> str:
    for key in ("matched-at", "url", "host"):
        val = str(obj.get(key) or "").strip()
        if not val:
            continue
        if "://" in val:
            parsed = urlparse(val)
            if parsed.hostname:
                return parsed.hostname.lower().rstrip(".")
        else:
            host_only = val.split("/", 1)[0].split(":", 1)[0]
            outcome = validate_and_normalize_domain(host_only)
            if outcome.is_valid:
                return outcome.normalized
    return ""


def parse_nuclei_jsonl(
    raw_jsonl: str,
    scope_root: str,
    *,
    company_domains: Optional[Iterable[str]] = None,
    strict_scope: bool = False,
) -> List[Dict[str, Any]]:
    """
    Parse Nuclei JSONL output safely into scoped, deduplicated, severity-sorted findings.
    Raw `curl-command` strings are omitted and `extracted-results` values are masked.
    """
    comp_set = {
        validate_and_normalize_domain(d).normalized
        for d in (company_domains or ())
        if validate_and_normalize_domain(d).is_valid
    }
    findings: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str, str]] = set()

    for line in (raw_jsonl or "").splitlines():
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue

        host = _extract_host_from_item(obj)
        if not _host_allowed(host, scope_root, comp_set, strict_scope):
            continue

        info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
        classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}

        template_id = str(obj.get("template-id") or obj.get("templateID") or obj.get("template") or "unknown").strip()
        name = str(info.get("name") or template_id).strip()
        severity = str(info.get("severity") or "unknown").strip().lower()
        if severity not in _SEVERITY_RANK:
            severity = "unknown"

        raw_matched = str(obj.get("matched-at") or obj.get("url") or obj.get("host") or host).strip()
        matched_at = normalize_url(raw_matched) if "://" in raw_matched else raw_matched
        if not matched_at:
            matched_at = host
        matcher_name = str(obj.get("matcher-name") or "").strip()

        dedup_key = (template_id.lower(), matched_at.lower(), matcher_name.lower())
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        raw_extracted = obj.get("extracted-results")
        masked_extracted: List[str] = []
        if isinstance(raw_extracted, list):
            for entry in raw_extracted[:5]:
                val = str(entry or "").strip()
                if val:
                    masked_extracted.append(mask_secret(val) if len(val) > 8 else "***")

        cve_ids = _normalize_str_list(classification.get("cve-id"))
        cwe_ids = _normalize_str_list(classification.get("cwe-id"))
        cvss_score = classification.get("cvss-score")
        refs = _normalize_str_list(info.get("reference"))[:5]

        findings.append({
            "template_id": template_id,
            "name": name,
            "severity": severity,
            "type": str(obj.get("type") or "").strip(),
            "host": host,
            "matched_at": matched_at,
            "matcher_name": matcher_name,
            "description": str(info.get("description") or "").strip()[:300],
            "tags": _normalize_str_list(info.get("tags")),
            "cve_ids": cve_ids,
            "cwe_ids": cwe_ids,
            "cvss_score": cvss_score if isinstance(cvss_score, (int, float)) else None,
            "references": refs,
            "extracted_masked": masked_extracted,
        })

    findings.sort(
        key=lambda f: (
            _SEVERITY_RANK.get(str(f.get("severity") or "unknown"), 5),
            str(f.get("template_id") or "").lower(),
            str(f.get("matched_at") or "").lower(),
        )
    )
    return findings


def _count_severities(findings: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts = {k: 0 for k in VALID_NUCLEI_SEVERITIES}
    for f in findings:
        sev = str(f.get("severity") or "unknown").lower()
        if sev in counts:
            counts[sev] += 1
        else:
            counts["unknown"] += 1
    return counts


def run_nuclei_scan(
    domain_hosts: Iterable[Dict[str, Any]],
    host_http_map: Dict[str, Tuple[Optional[int], str]],
    scope_root: str,
    *,
    enabled: bool = False,
    known_schemes: Optional[Dict[str, str]] = None,
    company_domains: Optional[Iterable[str]] = None,
    strict_scope: bool = False,
    severity: str = "",
    tags: str = "",
    exclude_tags: str = DEFAULT_EXCLUDED_TAGS,
    templates: str = "",
    rate_limit: int = 50,
    concurrency: int = 10,
    max_targets: int = 50,
    timeout: Optional[int] = 600,
    allow_external_tools: bool = True,
    find_exe_fn: Optional[Callable[[Sequence[str]], Optional[str]]] = None,
    subproc_fn: Optional[Callable[..., SubprocessOutcome]] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> Dict[str, Any]:
    """
    Optionally run an installed `nuclei` binary against alive, in-scope domains.
    Defaults exclude disruptive tags (`dos,fuzz,intrusive`) and disable interactsh (`-ni`).
    """
    if not enabled:
        return {
            "enabled": False,
            "tool_used": "",
            "status": "disabled",
            "detail": "",
            "targets_scanned": [],
            "findings": [],
            "severity_counts": _count_severities([]),
            "errors": [],
            "timed_out": False,
        }

    if not allow_external_tools:
        return {
            "enabled": True,
            "tool_used": "",
            "status": "skipped",
            "detail": "external tools disabled (--no-external-tools)",
            "targets_scanned": [],
            "findings": [],
            "severity_counts": _count_severities([]),
            "errors": [],
            "timed_out": False,
        }

    finder = find_exe_fn or find_executable
    exe = finder(["nuclei"])
    if not exe:
        return {
            "enabled": True,
            "tool_used": "",
            "status": "missing",
            "detail": "nuclei executable not found in PATH or managed tools dir",
            "targets_scanned": [],
            "findings": [],
            "severity_counts": _count_severities([]),
            "errors": [],
            "timed_out": False,
        }

    targets = select_alive_domains_for_nuclei(
        domain_hosts,
        host_http_map,
        scope_root,
        known_schemes=known_schemes,
        company_domains=company_domains,
        strict_scope=strict_scope,
        max_targets=max_targets,
    )
    if not targets:
        return {
            "enabled": True,
            "tool_used": "nuclei",
            "status": "skipped",
            "detail": "no alive in-scope domains available for Nuclei scanning",
            "targets_scanned": [],
            "findings": [],
            "severity_counts": _count_severities([]),
            "errors": [],
            "timed_out": False,
        }

    errors: List[str] = []
    eff_templates = templates.strip()
    if eff_templates and not os.path.exists(eff_templates):
        msg = f"custom templates path not found ({eff_templates}); using default Nuclei templates"
        errors.append(msg)
        if logger:
            logger.warn(f"    [nuclei] {msg}")
        eff_templates = ""

    eff_timeout: Optional[int] = None if (timeout is None or int(timeout) <= 0) else int(timeout)
    run_cmd = subproc_fn or run_subprocess_detailed

    with tempfile.TemporaryDirectory(prefix="eg_nuclei_") as tmpdir:
        targets_file = os.path.join(tmpdir, "targets.txt")
        out_file = os.path.join(tmpdir, "nuclei_out.jsonl")
        with open(targets_file, "w", encoding="utf-8") as fh:
            fh.write("\n".join(targets) + "\n")

        cmd = [
            exe,
            "-l", targets_file,
            "-jsonl",
            "-o", out_file,
            "-silent",
            "-nc",
            "-duc",
            "-ni",
            "-rl", str(max(1, int(rate_limit))),
            "-c", str(max(1, min(int(concurrency), 50))),
        ]
        if severity.strip():
            cmd.extend(["-severity", severity.strip().lower()])
        if tags.strip():
            cmd.extend(["-tags", tags.strip()])
        if exclude_tags.strip():
            cmd.extend(["-etags", exclude_tags.strip()])
        if eff_templates:
            cmd.extend(["-t", eff_templates])

        t_note = "no timeout" if eff_timeout is None else f"timeout={eff_timeout}s"
        if logger:
            logger.info(
                f"    [nuclei] scanning {len(targets)} alive domain(s) ({t_note}, rl={max(1, int(rate_limit))})...",
                COLORS.Fore.CYAN,
            )

        res = run_cmd(cmd, timeout=eff_timeout, logger=logger)
        raw_parts: List[str] = []
        if os.path.isfile(out_file):
            try:
                with open(out_file, "r", encoding="utf-8", errors="ignore") as fh:
                    raw_parts.append(fh.read())
            except Exception:
                pass
        if res.stdout:
            raw_parts.append(res.stdout)

        findings = parse_nuclei_jsonl(
            "\n".join(raw_parts),
            scope_root,
            company_domains=company_domains,
            strict_scope=strict_scope,
        )
        if res.timed_out:
            errors.append(f"nuclei timed out after {eff_timeout}s")
        elif res.returncode != 0 and not findings:
            detail_err = (res.stderr or res.error or "").strip()[:160]
            errors.append(f"nuclei exit {res.returncode}" + (f" ({detail_err})" if detail_err else ""))

    sev_counts = _count_severities(findings)
    return {
        "enabled": True,
        "tool_used": "nuclei",
        "status": "completed",
        "detail": f"scanned {len(targets)} alive domain(s) via nuclei ({len(findings)} finding(s))",
        "targets_scanned": targets,
        "findings": findings,
        "severity_counts": sev_counts,
        "errors": errors,
        "timed_out": bool(res.timed_out),
    }
