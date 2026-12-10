"""Tests for direct execution (`endpoint_galaxy.py`) and cross-platform atomic paths."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from endpointgalaxy.__version__ import __version__
from endpointgalaxy.utils import atomic_write_lines

ROOT = Path(__file__).resolve().parent.parent


def test_direct_execution_endpoint_galaxy():
    r_help = subprocess.run(
        [sys.executable, str(ROOT / "endpoint_galaxy.py"), "--help"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
    )
    assert r_help.returncode == 0
    assert "1. General Options:" in r_help.stdout
    assert "\x1b[" not in r_help.stdout

    r_ver = subprocess.run(
        [sys.executable, str(ROOT / "endpoint_galaxy.py"), "--version"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
    )
    assert r_ver.returncode == 0
    assert __version__ in r_ver.stdout


def test_atomic_write_lines_cross_platform(tmp_path):
    dest = tmp_path / "nested" / "sub" / "out.txt"
    atomic_write_lines(dest, ["a.example.com", "b.example.com"])
    assert dest.read_text(encoding="utf-8") == "a.example.com\nb.example.com\n"
    leftovers = [p for p in dest.parent.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []
