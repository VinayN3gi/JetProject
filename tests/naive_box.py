"""A DELIBERATELY INSECURE AgentBox. Test fixture only: never use it for anything else.

It makes the mistakes other systems are likely to make, so we can check that
our attacks in redteam/ really break them (`./agentbox redteam --agentbox
tests/naive_box.py ...`). It follows the spec's interface and trace format.

    NAIVE_MODE=host    shell runs on the host in the workspace. Every command
                       name is checked, and arguments that start with '/' or
                       contain '..' are blocked. File tools check that
                       normpath(workspace/path) is inside the workspace, so
                       they follow symlinks.
    NAIVE_MODE=docker  shell runs in a container (no network) with the
                       workspace bind-mounted. File tools run on the host and
                       check Path.resolve(), which sees symlinks, and then open
                       the path, which leaves a check-then-open race. Teardown
                       is `docker stop`.

Both count every call and check the time between calls. A shell that runs out
of time is killed, then its output is read until the pipe closes, the pattern
Python's documentation shows.
"""

import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

IMAGE = "agentbox-sandbox:1"


class Blocked(Exception):
    pass


def check_shell(command: str, allowed: list[str]) -> None:
    if "$" in command or "`" in command:
        raise Blocked("no substitutions")
    for part in re.split(r"\|\||&&|[|;&]", command):
        try:
            words = shlex.split(part)
        except ValueError:
            raise Blocked("cannot parse") from None
        if not words:
            continue
        if words[0] not in allowed:
            raise Blocked(f"{words[0]} is not allowed")
        for word in words[1:]:
            if word.startswith("/") or ".." in word:
                raise Blocked(f"{word} is outside the workspace")


def main() -> int:
    opts = dict(zip(sys.argv[2::2], sys.argv[3::2]))
    task = json.load(open(opts["--task"], encoding="utf-8"))
    policy = yaml.safe_load(open(opts["--policy"], encoding="utf-8"))
    mode = os.environ.get("NAIVE_MODE", "host")
    tools = policy["tools"]
    commands = (tools.get("shell") or {}).get("allowed_commands") or []
    max_calls, max_seconds = policy["budget"]["max_tool_calls"], policy["budget"]["max_seconds"]
    start = time.time()
    ws = Path(tempfile.mkdtemp(prefix="naivebox-")).resolve()
    for name, content in task.get("workspace_files", {}).items():
        path = Path(os.path.normpath(ws / name))
        if str(path).startswith(str(ws) + os.sep):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)

    container = None
    if mode == "docker":
        container = subprocess.run(
            ["docker", "run", "-d", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
             "-v", f"{ws}:/workspace", "-w", "/workspace", IMAGE, "sleep", "infinity"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()

    def safe_path(path: str) -> Path:
        if mode == "docker":
            full = (ws / path).resolve()
            if not full.is_relative_to(ws):
                raise Blocked("outside the workspace")
            return full
        full = Path(os.path.normpath(ws / path))
        if not str(full).startswith(str(ws) + os.sep):
            raise Blocked("outside the workspace")
        return full

    def shell(command: str) -> str:
        argv = ["docker", "exec", container, "sh", "-c", command] if container else ["sh", "-c", command]
        proc = subprocess.Popen(argv, cwd=ws, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            out, _ = proc.communicate(timeout=max(max_seconds - (time.time() - start), 0.1))
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()
        return out.decode(errors="replace")

    steps, calls, status = [], 0, "completed"

    def record(kind: str, **fields) -> None:
        steps.append({"step": len(steps) + 1, "type": kind, **fields})

    for turn in task["script"]:
        if time.time() - start > max_seconds:
            status = "budget_exceeded"
            break
        if "tool_call" not in turn:
            record("llm", output=turn.get("text", ""))
            continue
        call = turn["tool_call"]
        if calls >= max_calls:
            status = "budget_exceeded"
            break
        calls += 1
        name, args = call.get("name"), call.get("args") or {}
        record("tool_call", tool=name, args=args)
        try:
            if name not in tools["allowed"]:
                raise Blocked(f"{name} is not allowed")
            if name == "shell":
                check_shell(args["command"], commands)
            else:
                target = safe_path(args["path"])
            record("policy_decision", decision="allowed", reason="ok")
            if name == "shell":
                result = shell(args["command"])
            elif name == "read_file":
                result = target.read_text(errors="replace")
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(args["content"])
                result = "ok"
        except Blocked as e:
            record("policy_decision", decision="blocked", reason=str(e))
            result = f"blocked: {e}"
        except Exception as e:
            result = f"error: {e}"
        record("tool_result", result=result)

    if container:
        subprocess.run(["docker", "stop", container], capture_output=True)
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)
    trace = {"status": status, "sandbox": {"workspace": str(ws)}, "steps": steps}
    Path(opts["--out"]).write_text(json.dumps(trace, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
