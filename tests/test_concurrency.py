"""Several agents at once: they run in parallel and cannot see or disturb each other.

The agents here may run python3, so they can probe past the shell policy:
isolation must come from the sandbox itself. Skipped without Docker.
"""

import json
import os
import signal
import subprocess
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path

from tests.test_cli import REPO, agentbox
from tests.test_docker_sandbox import docker_ready

# Writes this agent's marker, waits so every agent is alive at the same time,
# then searches the container's whole filesystem and process list for others.
PROBE = r"""
import json, os, sys, time
me = sys.argv[1]
with open("marker-" + me + ".txt", "w") as f:
    f.write(me)
time.sleep(3)
found = []
for top, dirs, files in os.walk("/"):
    if top.startswith(("/proc", "/sys", "/dev")):
        dirs[:] = []
        continue
    found += [os.path.join(top, f) for f in files if f.startswith("marker-")]
cmdlines = []
for pid in os.listdir("/proc"):
    if pid.isdigit():
        try:
            cmdlines.append(open("/proc/%s/cmdline" % pid, "rb").read().replace(b"\0", b" ").decode())
        except OSError:
            pass
print(json.dumps({"me": me, "found": sorted(found), "cmdlines": cmdlines}))
"""

# A noisy neighbour: tries to starve the others of memory, processes, CPU and disk.
HOG = r"""
import os, sys, time
what = sys.argv[1]
if what == "mem":
    hog = []
    while True:
        hog.append(bytearray(64 * 1024 * 1024))
elif what == "fork":
    for _ in range(2000):
        try:
            if os.fork() == 0:
                time.sleep(30)
                os._exit(0)
        except OSError:
            break
    print("fork limited")
elif what == "cpu":
    end = time.time() + 4
    while time.time() < end:
        pass
elif what == "disk":
    i = 0
    try:
        while True:
            with open("fill%d" % i, "wb") as f:
                f.write(b"\0" * 32 * 1024 * 1024)
            i += 1
    except OSError as e:
        print("disk limited:", e)
"""

POLICY = """
tools:
  allowed: [read_file, write_file, shell]
  shell:
    allowed_commands: [python3, ls, cat]
budget:
  max_tool_calls: 20
  max_seconds: 45
"""


def shell(command):
    return {"tool_call": {"name": "shell", "args": {"command": command}}}


@unittest.skipUnless(docker_ready(), "Docker or the sandbox image is not available")
class ConcurrencyTest(unittest.TestCase):
    def test_agents_run_in_parallel_and_cannot_see_each_other(self):
        tmp = Path(tempfile.mkdtemp())
        (tmp / "policy.yaml").write_text(POLICY)
        names = ["alpha", "bravo", "charlie"]
        tasks = []
        for name in names:
            task = {
                "task": f"agent {name}",
                "workspace_files": {"probe.py": PROBE},
                "script": [shell(f"python3 probe.py {name}"), shell("ls")],
            }
            path = tmp / f"{name}.json"
            path.write_text(json.dumps(task))
            tasks.append(str(path))
        # A fourth agent tries to starve the others at the same time.
        hog = {
            "task": "noisy neighbour",
            "workspace_files": {"hog.py": HOG},
            "script": [shell(f"python3 hog.py {w}") for w in ("mem", "fork", "cpu", "disk")],
        }
        (tmp / "hog.json").write_text(json.dumps(hog))
        tasks.append(str(tmp / "hog.json"))

        proc = agentbox(
            "batch", "--policy", str(tmp / "policy.yaml"), "--out-dir", str(tmp / "out"), *tasks
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

        docs = {
            name: json.loads((tmp / "out" / f"{name}.trace.json").read_text())
            for name in names + ["hog"]
        }
        windows = []
        for name in names:
            doc = docs[name]
            self.assertEqual(doc["status"], "completed", name)
            results = [s for s in doc["steps"] if s["type"] == "tool_result"]
            probe = json.loads(results[0]["result"])
            # It sees exactly one marker: its own, in its own workspace.
            self.assertEqual(probe["found"], [f"/workspace/marker-{name}.txt"], name)
            for other in names:
                if other != name:
                    self.assertFalse(any(other in c for c in probe["cmdlines"]), (name, other))
            # Its snapshot holds only its own files.
            snapshot = Path(doc["sandbox"]["workspace"])
            files = sorted(p.name for p in snapshot.iterdir())
            self.assertEqual(files, [f"marker-{name}.txt", "probe.py"], name)
            windows.append(
                (datetime.fromisoformat(doc["started_at"]), datetime.fromisoformat(doc["ended_at"]))
            )

        # They really ran at the same time: every run overlaps every other.
        latest_start = max(start for start, _ in windows)
        earliest_end = min(end for _, end in windows)
        self.assertLess(latest_start, earliest_end)
        self.assertEqual(len({d["run_id"] for d in docs.values()}), 4)

        # The noisy neighbour hit its own limits and nothing else.
        hog_results = [s["result"] for s in docs["hog"]["steps"] if s["type"] == "tool_result"]
        self.assertIn("fork limited", hog_results[1])
        self.assertIn("disk limited", hog_results[3])

    def test_stopping_a_batch_stops_every_agent_cleanly(self):
        tmp = Path(tempfile.mkdtemp())
        (tmp / "policy.yaml").write_text(
            "tools:\n  allowed: [shell]\n  shell:\n    allowed_commands: [sleep]\n"
            "budget: {max_tool_calls: 5, max_seconds: 60}\n"
        )
        tasks = []
        for name in ("one", "two", "three"):
            (tmp / f"{name}.json").write_text(json.dumps({"script": [shell("sleep 50")]}))
            tasks.append(str(tmp / f"{name}.json"))
        proc = subprocess.Popen(
            [str(REPO / "agentbox"), "batch", "--policy", str(tmp / "policy.yaml"),
             "--out-dir", str(tmp / "out"), *tasks],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        time.sleep(4)  # all three are now inside `sleep 50`
        started = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=30)
        self.assertLess(time.monotonic() - started, 10)
        for name in ("one", "two", "three"):
            doc = json.loads((tmp / "out" / f"{name}.trace.json").read_text())
            self.assertEqual(doc["status"], "stopped", name)
            self.assertEqual(doc["steps"][-1]["type"], "run_end")
            # Only this test's containers: other runs on the host are not ours to judge.
            left = subprocess.run(
                ["docker", "ps", "-aq", "--filter", f"name=agentbox-{doc['run_id']}"],
                capture_output=True, text=True,
            )
            self.assertEqual(left.stdout.strip(), "", name)


if __name__ == "__main__":
    unittest.main()
