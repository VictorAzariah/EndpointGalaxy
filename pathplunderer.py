#!/usr/bin/env python3
"""Direct execution entry point for PathPlunderer / EndpointGalaxy."""

from __future__ import annotations

import os
import sys

# Ensure direct execution (`python pathplunderer.py ...`) resolves local package first
_ROOT = os.path.dirname(os.path.abspath(__file__))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from endpointgalaxy.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
