#!/usr/bin/env python3
"""Compatibility wrapper around scripts/owner_breach_monitor.py.

The weekly monitor no longer requires a Have I Been Pwned API key.
HIBP_API_KEY remains an optional upgrade. See owner_breach_monitor.py.
"""
from __future__ import annotations

import runpy
import sys
from pathlib import Path

TARGET = Path(__file__).with_name("owner_breach_monitor.py")
sys.argv[0] = str(TARGET)
runpy.run_path(str(TARGET), run_name="__main__")
