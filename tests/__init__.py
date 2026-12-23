"""AgentBox tests. Run from the repo root:

    python3 -m unittest discover -s tests -t .
"""

import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

# Every temporary folder the tests (and the programs they start) make goes in
# one folder, removed when the run ends, so a test run leaves nothing in /tmp.
_TMP = tempfile.mkdtemp(prefix="agentbox-tests-")
tempfile.tempdir = os.environ["TMPDIR"] = _TMP
atexit.register(shutil.rmtree, _TMP, True)
