"""A tiny run of every fuzzer in tests/fuzz.py, so the fuzzer itself keeps working.

The full campaign (python3 tests/fuzz.py all) is far bigger; see
docs/SECURITY_TESTING.md. The runtime and loader parts run everywhere; the
shell and path oracles need Docker and the sandbox image.
"""

import random
import unittest

from tests import fuzz
from tests.test_docker_sandbox import docker_ready

SCALE = 0.01


def problems(report: dict, name: str) -> list:
    part = report[name]
    found = []
    for key in ("policy_crashes", "slow_checks", "crashes", "non_canonical_accepted",
                "oracle_failures", "failures"):
        found += part.get(key, [])
    return found


class FuzzSmokeTest(unittest.TestCase):
    def run_fuzzer(self, name: str) -> dict:
        report: dict = {}
        fuzz.FUZZERS[name](random.Random(f"smoke-{name}"), SCALE, report)
        self.assertEqual(problems(report, name), [])
        return report[name]

    def test_runtime(self):
        self.assertGreaterEqual(self.run_fuzzer("runtime")["runs"], 100)

    def test_loaders(self):
        self.assertGreaterEqual(self.run_fuzzer("loaders")["files"], 100)

    @unittest.skipUnless(docker_ready(), "Docker or the sandbox image is not available")
    def test_shell(self):
        part = self.run_fuzzer("shell")
        self.assertGreaterEqual(part["distinct_allowed_lines_executed"], 100)
        # The oracle must flag every known-bad line, or a clean result means nothing.
        self.assertEqual(part["oracle_selftest"]["missed"], [])

    @unittest.skipUnless(docker_ready(), "Docker or the sandbox image is not available")
    def test_paths(self):
        self.assertGreater(self.run_fuzzer("paths")["distinct_accepted_run_through_fsops"], 0)


if __name__ == "__main__":
    unittest.main()
