"""Shared pytest fixtures for EndpointGalaxy tests."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture
def clean_env(monkeypatch):
    """Clear EndpointGalaxy API-key env vars for isolated tests."""
    env_vars = [
        "OTX_API_KEY", "URLSCAN_API_KEY", "SHODAN_API_KEY", "SECURITYTRAILS_API_KEY",
        "VIRUSTOTAL_API_KEY", "FULLHUNT_API_KEY", "BINARYEDGE_API_KEY", "CHAOS_API_KEY",
        "CENSYS_API_ID", "CENSYS_API_SECRET", "ZOOMEYE_API_KEY", "LEAKIX_API_KEY",
        "IPINFO_TOKEN",
    ]
    for k in env_vars:
        monkeypatch.delenv(k, raising=False)
