"""Shared conftest — puts pqc_assert.py on sys.path for every role's
molecule scenario. Symlink or copy this directory into each role's
molecule/<scenario>/testinfra/ (or set MOLECULE_TESTINFRA_DIR)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
