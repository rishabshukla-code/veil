import os
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Isolated, deterministic settings for every test run (set before any veil import reads them).
os.environ["VEIL_ENV"] = "dev"
os.environ["VEIL_DATA_DIR"] = tempfile.mkdtemp(prefix="veil-test-")
os.environ["VEIL_API_KEYS"] = ("alice:operator:alice-test-key-000001,"
                               "sam:approver:sam-test-key-0000000002,"
                               "root:admin:root-test-key-000000003")
os.environ["VEIL_LOG_LEVEL"] = "WARNING"

KEYS = {"alice": "alice-test-key-000001", "sam": "sam-test-key-0000000002", "root": "root-test-key-000000003"}


@pytest.fixture(autouse=True)
def _clean_egress():
    from veil import tools
    tools.reset_egress()
    yield
    tools.reset_egress()
