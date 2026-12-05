"""Pytest bootstrap: make the src-layout package importable without PYTHONPATH.

The documented unittest entry point uses ``PYTHONPATH=src``; this conftest additionally
lets a bare ``pytest`` invocation from the repository root collect the src-layout tests.
It is inert for ``python -m unittest`` discovery.
"""

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))
