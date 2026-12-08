"""Locate unchanged cryptographic primitives from the registered source snapshot."""
from pathlib import Path
import sys

VENDOR = Path(__file__).resolve().parent / 'vendor'
for path in (VENDOR, VENDOR / 'baseline'):
    sys.path.insert(0, str(path))

