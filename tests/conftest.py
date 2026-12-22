"""Shared setup for the tests.

Tests run offline: no Groq key, no local model, and a throwaway log
database. These must be set before scanners is imported (it reads .env,
but never overwrites a variable that's already set).
"""
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

os.environ["GROQ_API_KEY"] = ""
os.environ["GATEWAY_LOCAL_FALLBACK"] = "0"
os.environ["GATEWAY_LOG_DB"] = str(Path(tempfile.mkdtemp()) / "test_log.db")
os.environ.pop("GATEWAY_ALLOWLIST", None)
os.environ.pop("GATEWAY_DOWNSTREAM_URL", None)
os.environ.pop("GATEWAY_DOWNSTREAM_CMD", None)
