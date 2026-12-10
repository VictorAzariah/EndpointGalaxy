"""Scan checkpoint persistence for reliable phase-level resumption."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .__version__ import __version__
from .models import DomainRecord, RejectedCandidate
from .utils import atomic_write_json


class ScanCheckpoint:
    """Atomic JSON checkpoint tracking completed discovery phases and domain metadata."""

    def __init__(
        self,
        path: Path,
        target_domain: str,
        mode: str,
        company: str = "",
    ):
        self.path = Path(path)
        self.target_domain = target_domain
        self.mode = mode
        self.company = company
        self.completed_phases: Set[str] = set()
        self.completed_endpoint_subs: Set[str] = set()
        self.records: Dict[str, DomainRecord] = {}
        self.rejected: Dict[str, RejectedCandidate] = {}
        self.source_counts: Dict[str, int] = {}
        self.endpoints: Set[str] = set()
        self.sensitive: Dict[str, str] = {}
        self.tool_counts: Dict[str, int] = {}

    def is_phase_done(self, phase_id: str) -> bool:
        return phase_id in self.completed_phases

    def mark_phase_done(self, phase_id: str) -> None:
        self.completed_phases.add(phase_id)
        self.save()

    def save(self) -> None:
        payload: Dict[str, Any] = {
            "version": __version__,
            "target_domain": self.target_domain,
            "mode": self.mode,
            "company": self.company,
            "completed_phases": sorted(self.completed_phases),
            "completed_endpoint_subs": sorted(self.completed_endpoint_subs),
            "source_counts": dict(self.source_counts),
            "records": {k: v.to_dict() for k, v in self.records.items()},
            "rejected": {k: v.to_dict() for k, v in self.rejected.items()},
            "endpoints": sorted(self.endpoints),
            "sensitive": dict(self.sensitive),
            "tool_counts": dict(self.tool_counts),
        }
        atomic_write_json(self.path, payload)

    @classmethod
    def load(cls, path: Path, expected_domain: str) -> Optional["ScanCheckpoint"]:
        if not path.is_file():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        saved_domain = (data.get("target_domain") or "").lower().strip()
        if saved_domain != expected_domain.lower().strip():
            raise ValueError(
                f"Checkpoint domain mismatch: state file is for '{saved_domain}', "
                f"but current target is '{expected_domain}'."
            )
        cp = cls(
            path=path,
            target_domain=saved_domain,
            mode=data.get("mode", "both"),
            company=data.get("company", ""),
        )
        cp.completed_phases = set(data.get("completed_phases") or [])
        cp.completed_endpoint_subs = set(data.get("completed_endpoint_subs") or [])
        cp.source_counts = dict(data.get("source_counts") or {})
        cp.records = {
            k: DomainRecord.from_dict(v)
            for k, v in (data.get("records") or {}).items()
            if isinstance(v, dict) and "domain" in v
        }
        cp.rejected = {
            k: RejectedCandidate.from_dict(v)
            for k, v in (data.get("rejected") or {}).items()
            if isinstance(v, dict) and "raw" in v
        }
        cp.endpoints = set(data.get("endpoints") or [])
        cp.sensitive = dict(data.get("sensitive") or {})
        cp.tool_counts = dict(data.get("tool_counts") or {})
        return cp
