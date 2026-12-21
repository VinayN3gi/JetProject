import time

# A run's time budget counts from here, so loading Python modules, the task
# and the policy is paid for out of max_seconds, not added on top of it.
STARTED = time.monotonic()

import sys  # noqa: E402

from agentbox.cli import main  # noqa: E402

sys.exit(main(started=STARTED))
