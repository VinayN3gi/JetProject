"""The batch runner's bookkeeping, with fake child processes (no Docker)."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agentbox import batch
from agentbox.errors import RunStopped


def finished_proc() -> mock.Mock:
    return mock.Mock(poll=mock.Mock(return_value=0))


class BatchTest(unittest.TestCase):
    def setUp(self):
        self.out = Path(tempfile.mkdtemp())

    def run_batch(self, tasks: list[str]) -> tuple[int, str]:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = batch.run_batch(tasks, "policy.yaml", str(self.out))
        return code, err.getvalue()

    def test_the_same_task_twice_is_reported_per_run(self):
        # Two runs of one task file end differently: each line shows its own run.
        def fake_start(job, policy, sandbox):
            status = "completed" if job.out.name == "t.trace.json" else "error"
            job.out.write_text(json.dumps({"status": status}), encoding="utf-8")
            job.proc = finished_proc()

        with mock.patch.object(batch, "start", fake_start):
            code, err = self.run_batch(["t.json", "t.json"])
        lines = [line.split()[0] for line in err.splitlines() if line.startswith("  ")]
        self.assertEqual(lines, ["completed", "error"])
        self.assertEqual(code, 1)

    def test_an_old_trace_is_never_read_as_a_new_run(self):
        (self.out / "t.trace.json").write_text('{"status": "completed"}', encoding="utf-8")
        with mock.patch.object(batch.subprocess, "Popen", return_value=finished_proc()):
            code, err = self.run_batch(["t.json"])  # the child "exits" without a trace
        self.assertIn("no trace", err)
        self.assertEqual(code, 1)

    def test_a_run_stopped_before_it_started_still_gets_a_trace(self):
        # The stop reaches a child before it could install its own signal handler.
        proc = mock.Mock(poll=mock.Mock(side_effect=RunStopped("stopped by signal SIGTERM")))
        with mock.patch.object(batch.subprocess, "Popen", return_value=proc):
            code, err = self.run_batch(["t.json"])
        doc = json.loads((self.out / "t.trace.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["status"], "stopped")
        self.assertIn("stopped", err)
        self.assertEqual(code, 0)


    def test_runs_that_never_started_still_get_a_trace(self):
        # One at a time: the stop arrives while the first runs, so two never start.
        def fake_start(job, policy, sandbox):
            job.out.write_text(json.dumps({"status": "stopped"}), encoding="utf-8")
            job.proc = mock.Mock(poll=mock.Mock(side_effect=RunStopped("stopped by signal SIGTERM")))

        err = io.StringIO()
        with mock.patch.object(batch, "start", fake_start), contextlib.redirect_stderr(err):
            batch.run_batch(["a.json", "b.json", "c.json"], "policy.yaml", str(self.out),
                            max_parallel=1)
        for name in ("a", "b", "c"):
            doc = json.loads((self.out / f"{name}.trace.json").read_text(encoding="utf-8"))
            self.assertEqual(doc["status"], "stopped", name)
        self.assertNotIn("not started", err.getvalue())


if __name__ == "__main__":
    unittest.main()
