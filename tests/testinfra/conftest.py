"""Conftest for the top-level testinfra suite.

Puts the shared helpers from molecule/shared/testinfra (pqc_assert.py)
on sys.path so tests here can `from pqc_assert import ...` exactly like
the per-role molecule suites do.
"""
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "molecule" / "shared" / "testinfra"))
