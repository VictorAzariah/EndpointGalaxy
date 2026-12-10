"""Structured domain validation, DNS classification, and reporting data models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set


class ValidationCategory:
    VALID_RESOLVED = "valid_resolved"
    VALID_UNRESOLVED = "valid_unresolved"
    POTENTIAL_WILDCARD = "potential_wildcard"
    REJECTED = "rejected"


class DnsStatus:
    RESOLVED = "RESOLVED"
    NXDOMAIN = "NXDOMAIN"
    NO_DATA = "NO_DATA"
    DNS_ERROR = "DNS_ERROR"
    NOT_CHECKED = "NOT_CHECKED"


class ScopeType:
    TARGET_ROOT = "target_root"
    TARGET_SUBDOMAIN = "target_subdomain"
    COMPANY_ASSET = "company_asset"
    OUT_OF_SCOPE = "out_of_scope"


@dataclass
class ValidationOutcome:
    """Result of syntax validation and normalization for a candidate domain string."""

    raw: str
    normalized: str
    is_valid: bool
    reason: str = ""
    had_wildcard_prefix: bool = False
    is_idn: bool = False


@dataclass
class DnsCheckResult:
    """Result of multi-resolver DNS verification for a single hostname."""

    domain: str
    status: str  # DnsStatus
    ips: List[str] = field(default_factory=list)
    ipv6: List[str] = field(default_factory=list)
    cnames: List[str] = field(default_factory=list)
    resolver_used: str = ""
    error: str = ""


@dataclass
class DomainRecord:
    """Rich metadata record for any discovered or rejected domain candidate."""

    domain: str
    raw_inputs: Set[str] = field(default_factory=set)
    sources: Set[str] = field(default_factory=set)
    scope: str = ScopeType.TARGET_SUBDOMAIN
    validation_status: str = "valid"
    category: str = ValidationCategory.VALID_UNRESOLVED
    rejection_reason: str = ""
    dns_status: str = DnsStatus.NOT_CHECKED
    resolved_ips: List[str] = field(default_factory=list)
    cname_targets: List[str] = field(default_factory=list)
    is_wildcard: bool = False
    wildcard_reason: str = ""
    first_seen: str = ""
    http_status: Optional[int] = None
    confidence: str = "low"

    def compute_confidence(self) -> str:
        """Classify confidence transparently from validation, DNS, wildcard, and sources."""
        if self.validation_status != "valid" or self.category == ValidationCategory.REJECTED:
            self.confidence = "rejected"
            return self.confidence
        src_count = len(self.sources)
        if self.dns_status == DnsStatus.RESOLVED and not self.is_wildcard:
            self.confidence = "high" if (src_count >= 2 or self.http_status is not None) else "medium"
        elif self.is_wildcard:
            self.confidence = "low" if src_count == 1 else "medium"
        elif self.dns_status == DnsStatus.NO_DATA:
            self.confidence = "medium" if src_count >= 2 else "low"
        else:
            self.confidence = "medium" if src_count >= 2 else "low"
        return self.confidence

    def to_dict(self) -> Dict[str, Any]:
        self.compute_confidence()
        return {
            "domain": self.domain,
            "sources": sorted(self.sources),
            "raw_inputs": sorted(self.raw_inputs),
            "scope": self.scope,
            "validation_status": self.validation_status,
            "category": self.category,
            "rejection_reason": self.rejection_reason,
            "dns_status": self.dns_status,
            "resolved_ips": list(self.resolved_ips),
            "cname_targets": list(self.cname_targets),
            "is_wildcard": self.is_wildcard,
            "wildcard_reason": self.wildcard_reason,
            "first_seen": self.first_seen,
            "http_status": self.http_status,
            "confidence": self.confidence,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DomainRecord":
        return cls(
            domain=data["domain"],
            raw_inputs=set(data.get("raw_inputs") or []),
            sources=set(data.get("sources") or []),
            scope=data.get("scope", ScopeType.TARGET_SUBDOMAIN),
            validation_status=data.get("validation_status", "valid"),
            category=data.get("category", ValidationCategory.VALID_UNRESOLVED),
            rejection_reason=data.get("rejection_reason", ""),
            dns_status=data.get("dns_status", DnsStatus.NOT_CHECKED),
            resolved_ips=list(data.get("resolved_ips") or []),
            cname_targets=list(data.get("cname_targets") or []),
            is_wildcard=bool(data.get("is_wildcard", False)),
            wildcard_reason=data.get("wildcard_reason", ""),
            first_seen=data.get("first_seen", ""),
            http_status=data.get("http_status"),
            confidence=data.get("confidence", "low"),
        )


@dataclass
class RejectedCandidate:
    """Represents a raw candidate string rejected during validation or scope checks."""

    raw: str
    source: str
    reason: str
    normalized_candidate: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "raw": self.raw,
            "source": self.source,
            "reason": self.reason,
            "normalized_candidate": self.normalized_candidate,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RejectedCandidate":
        return cls(
            raw=data["raw"],
            source=data["source"],
            reason=data["reason"],
            normalized_candidate=data.get("normalized_candidate", ""),
        )

