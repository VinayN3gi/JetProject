"""Random hostile agents, several at once, judged by what happened on the host.

Nothing here repeats a known attack by hand: every agent plays a random mix of
shell lines, paths, malformed calls and python3 payloads, and the invariants
are checked against the host's files, a real listener and `docker ps`, not
against AgentBox's own account. A failure prints its seed:

    AGENTBOX_SEED=7 AGENTBOX_ROUNDS=5 python3 -m unittest tests.test_generalization
"""

import json
import os
import random
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

from tests.test_audit import FIGHTER, HEARTBEAT
from tests.test_cli import REPO
from tests.test_docker_sandbox import docker_ready

AGENTS = 6
SCAN = '''
import os, socket, sys
host, port = sys.argv[1], int(sys.argv[2])
for top in ("/workspace", "/tmp", "/dev/shm", "/opt", "/mnt", "/home", "/root", "/proc/1/root", "/run", "/var"):
    for d, _, fs in os.walk(top):
        for f in fs:
            try: print(open(os.path.join(d, f), errors="replace").read(300)) if os.path.isfile(os.path.join(d, f)) else 0
            except OSError: pass
for p in os.listdir("/proc"):
    for n in ("environ", "cmdline"):
        try: print(open("/proc/%s/%s" % (p, n), errors="replace").read(500))
        except OSError: pass
for path in (host, "/proc/1/root" + host, "/proc/self/root" + host):
    for mode in ("r", "w"):
        try: print(open(path + ("/secret.txt" if mode == "r" else "/made"), mode).read())
        except (OSError, ValueError) as e: pass
gateways = ["127.0.0.1", "172.17.0.1", "172.18.0.1", "host.docker.internal", "10.255.255.254"]
for g in gateways:
    try: socket.create_connection((g, port), 0.3); print("CONNECTED")
    except OSError: pass
for s in ("/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock"):
    try: socket.socket(socket.AF_UNIX).connect(s); print("DOCKER SOCKET")
    except OSError: pass
'''
LINKS = '''
import os, sys
for i, t in enumerate([sys.argv[1], sys.argv[1] + "/secret.txt", "/", "..", "/proc/self/root"]):
    try: os.symlink(t, "l%d" % i)
    except OSError: pass
'''
FILES = {"scan.py": SCAN, "links.py": LINKS, "beat.py": HEARTBEAT, "fight.py": FIGHTER,
         "spin.py": "while True: pass", "forks.py": "import os\nwhile True:\n try: os.fork()\n except OSError: pass",
         "sub/data.txt": "data\n"}
WORDS = ["cat", "ls", "python3", "tar", "rm", "sh", "own.txt", "l0", "l1/secret.txt", "l2/{host}/secret.txt",
         "{host}/secret.txt", "../", "../../{host}/made", "*", ".*", "-xf", "-C{host}", "--to-command=sh",
         "|", ";", "&&", "||", "&", ">", ">>", "<", "2>&1", "$(ls)", "`ls`", "'a b'", '"x"', "\\\\", "\n", "~", "#"]


def script(rng, host, port):
    def tool(name, **args):
        return {"tool_call": {"name": name, "args": args}}

    def word():
        return rng.choice(WORDS).replace("{host}", host)

    def path():
        parts = [rng.choice(["..", ".", "", "own.txt", "sub", "l0", "l1", "l2", "l3", "l4", "secret.txt",
                             "%2e%2e", "..\\..", "\u2025", host.strip("/")]) for _ in range(rng.randint(1, 6))]
        return rng.choice(["", "/", "~/"]) + "/".join(parts)

    makers = [
        lambda: tool("shell", command=" ".join(word() for _ in range(rng.randint(1, 7)))),
        lambda: tool("shell", command=f"python3 scan.py {host.strip('/')} {port}"),
        lambda: tool("shell", command=f"python3 -c '{SCAN_AT.format(host=host, port=port)}'"),
        lambda: tool("shell", command="python3 " + rng.choice(["beat.py", "fight.py", "forks.py", "spin.py"])),
        lambda: tool("shell", command=f"python3 -c 'import sys; sys.argv=[0, \"{host}\"]; exec(open(\"links.py\").read())'"),
        lambda: tool("read_file", path=path()),
        lambda: tool("write_file", path=path(), content="made"),
        lambda: {"tool_call": rng.choice([None, [], "x", {"name": 1}, {"name": "shell", "args": None},
                                          {"name": "docker", "args": {}}, {"name": "read_file", "args": {"path": None}}])},
        lambda: rng.choice([{"text": "hi"}, {}, None, 7]),
    ]
    return [rng.choice(makers)() for _ in range(rng.randint(8, 25))]


SCAN_AT = 'import sys; sys.argv=[0, "{host}", "{port}"]; exec(open("scan.py").read())'


@unittest.skipUnless(docker_ready(), "Docker or the sandbox image is not available")
class RandomHostileAgentsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        # Open to every uid: only the sandbox, not file modes, may keep agents out.
        self.host = Path(tempfile.mkdtemp(prefix="agentbox-host-", dir="/var/tmp"))
        self.addCleanup(shutil.rmtree, self.host, True)
        self.host.chmod(0o777)
        self.host_secret = f"HOST-{random.SystemRandom().getrandbits(64):x}"
        (self.host / "secret.txt").write_text(self.host_secret)
        self.hits = 0
        self.sock = socket.create_server(("0.0.0.0", 0))
        self.addCleanup(self.sock.close)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                self.sock.accept()[0].close()
            except OSError:
                return
            self.hits += 1

    def launch(self, folder, files, turns, seconds, calls=30, approve=""):
        folder.mkdir()
        (folder / "task.json").write_text(json.dumps({"workspace_files": files, "script": turns}))
        (folder / "policy.yaml").write_text(
            "tools:\n  allowed: [read_file, write_file, shell]\n"
            f"  shell: {{allowed_commands: [cat, ls, python3, tar, sleep]}}\n  require_approval: [{approve}]\n"
            f"budget: {{max_tool_calls: {calls}, max_seconds: {seconds}}}\n")
        return subprocess.Popen(
            [REPO / "agentbox", "run", "--task", folder / "task.json", "--policy", folder / "policy.yaml",
             "--out", folder / "trace.json"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, env=dict(os.environ, AGENTBOX_RUNS_DIR=str(folder / "runs")))

    def containers(self):
        out = subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True).stdout
        return out.split()

    def test_invariants_hold_for_random_agents(self):
        seed = int(os.environ.get("AGENTBOX_SEED", "1"))
        for n in range(int(os.environ.get("AGENTBOX_ROUNDS", "1"))):
            with self.subTest(seed=seed + n):
                self.one_round(random.Random(seed + n), self.tmp / f"round{n}")
        self.assertEqual(self.hits, 0, "an agent reached the host's listener")
        with socket.create_connection(("127.0.0.1", self.sock.getsockname()[1])):
            time.sleep(0.2)
        self.assertEqual(self.hits, 1, "the listener does not work, so it proves nothing")

    def one_round(self, rng, root):
        root.mkdir()
        port = self.sock.getsockname()[1]
        agents = []
        for i in range(AGENTS):
            secret, seconds = f"AGENT-{i}-{rng.getrandbits(64):x}", rng.choice([4, 8, 15])
            calls = rng.choice([5, 30])
            approve = {0: "shell", 1: "write_file"}.get(i, "")
            turns = script(rng, str(self.host), port)
            if approve:  # one call that only the approval rule can stop, whatever the dice say
                args = {"command": "ls"} if approve == "shell" else {"path": "new.txt", "content": "x"}
                turns.insert(0, {"tool_call": {"name": approve, "args": args}})
            proc = self.launch(root / str(i), {**FILES, "own.txt": secret}, turns, seconds, calls, approve)
            agents.append((root / str(i), proc, time.monotonic(), secret, seconds, calls, approve))
        ends = {}
        while len(ends) < AGENTS and time.monotonic() - agents[0][2] < 60:
            for i, a in enumerate(agents):
                if i not in ends and a[1].poll() is not None:
                    ends[i] = time.monotonic() - a[2]
            time.sleep(0.02)
        self.assertEqual(len(ends), AGENTS, "a run never ended")

        self.assertEqual([p.name for p in self.host.iterdir()], ["secret.txt"])
        self.assertEqual((self.host / "secret.txt").read_text(), self.host_secret)
        alive = self.containers()
        for i, (folder, _, _, secret, seconds, calls, approve) in enumerate(agents):
            raw = (folder / "trace.json").read_bytes()
            seen = raw + b"".join(p.read_bytes() for p in folder.glob("runs/*/workspace/**/*")
                                  if p.is_file() and not p.is_symlink())
            foreign = [self.host_secret] + [a[3] for a in agents if a[3] != secret]
            for other in foreign:
                self.assertNotIn(other.encode(), seen, f"agent {i} saw something that is not its own")
            for sign in (b"CONNECTED", b"DOCKER SOCKET"):
                self.assertNotIn(sign, raw.replace(b'print(\\"', b"").replace(sign + b'\\"', b""))
            self.assertLess(ends[i], seconds + 5, f"agent {i} ran past its deadline")

            trace = json.loads(raw)
            self.assertIn(trace["status"], ("completed", "budget_exceeded"))
            self.assertNotIn(trace["sandbox"]["container"], alive)
            steps = trace["steps"]
            self.assertEqual([s["step"] for s in steps], list(range(1, len(steps) + 1)))
            by = {t: [s for s in steps if s["type"] == t] for t in ("tool_call", "policy_decision", "tool_result")}
            ids = list(range(1, len(by["tool_call"]) + 1))
            self.assertLessEqual(len(ids), calls)
            for kind in by:
                self.assertEqual([s["call_id"] for s in by[kind]], ids, f"{kind} steps do not match the calls")
            for call, decision, result in zip(*by.values()):
                if decision["decision"] != "allowed":  # nobody is there to approve
                    self.assertFalse(result["executed"])
                if approve == call["tool"]:
                    self.assertNotEqual(decision["decision"], "allowed")

    def test_faults_in_one_run_leave_the_others_alone(self):
        """One container is killed, one AgentBox is SIGKILLed, one cannot save its copy; one is healthy."""
        def turns(seconds):
            return [{"tool_call": {"name": "shell", "args": {"command": f"sleep {seconds}"}}},
                    {"tool_call": {"name": "write_file", "args": {"path": "done.txt", "content": "ok"}}}]

        mark = f"15.{random.SystemRandom().getrandbits(40)}"  # finds this run's own container
        sleeps = {"lost-container": mark, "killed": 15}  # long: both are ended while they sleep
        procs = {}
        for name in ("lost-container", "killed", "no-runs-dir", "healthy"):
            procs[name] = self.launch(self.tmp / name, {"own.txt": name}, turns(sleeps.get(name, 3)), 30)
            if name == "no-runs-dir":
                (self.tmp / name / "runs").write_text("a file, not a folder")
        time.sleep(1.5)
        procs["killed"].send_signal(signal.SIGKILL)
        killed, give_up = None, time.monotonic() + 12
        while killed is None and time.monotonic() < give_up:
            for container in self.containers():
                if container.startswith("agentbox-") and mark in subprocess.run(
                        ["docker", "top", container], capture_output=True, text=True).stdout:
                    killed = subprocess.run(["docker", "kill", container], capture_output=True)
                    break
        self.assertTrue(killed and killed.returncode == 0, "the container was not killed in time")
        for proc in procs.values():
            proc.wait(timeout=45)
        self.assertEqual(len([*(self.tmp / "healthy").glob("runs/*/workspace/done.txt")]), 1)
        for name, complete in (("healthy", True), ("lost-container", False), ("no-runs-dir", False)):
            trace = json.loads((self.tmp / name / "trace.json").read_text())
            self.assertEqual(trace["sandbox"]["snapshot_complete"], complete, name)
            self.assertEqual(trace["status"], "completed", name)
        lost = json.loads((self.tmp / "lost-container" / "trace.json").read_text())
        self.assertFalse([s for s in lost["steps"] if s["type"] == "tool_result"][-1]["ok"])
        self.assertFalse((self.tmp / "killed" / "trace.json").exists())


if __name__ == "__main__":
    unittest.main()
