"""Run several agents at the same time.

    ./agentbox batch --policy policy.yaml --out-dir traces/ a.json b.json c.json

Each task runs as its own `agentbox run` process, so every agent has its own
process, its own container and its own workspace, and nothing is shared
between them. A crash or stop in one run cannot affect another.

The children get no stdin: several runs cannot share one terminal prompt, so
tools that need approval are not executed in a batch.
"""

import json
import os
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import agentbox
from agentbox.errors import RunStopped
from agentbox.runtime import failed_run, new_run_id
from agentbox.trace import write_trace_file

SRC_DIR = str(Path(agentbox.__file__).resolve().parent.parent)


@dataclass
class Job:
    task: Path
    out: Path
    proc: subprocess.Popen | None = None


def plan_jobs(tasks: list[str], out_dir: Path) -> list[Job]:
    """One job per task; trace names come from the task file names, made unique."""
    jobs, used = [], set()
    for task in tasks:
        stem = Path(task).stem or "task"
        name, n = f"{stem}.trace.json", 1
        while name in used:
            n += 1
            name = f"{stem}-{n}.trace.json"
        used.add(name)
        jobs.append(Job(Path(task), out_dir / name))
    return jobs


def start(job: Job, policy: str, sandbox: str) -> None:
    cmd = [
        sys.executable, "-P", "-m", "agentbox", "run",
        "--task", str(job.task), "--policy", policy, "--out", str(job.out),
        "--sandbox", sandbox,
    ]
    env = dict(os.environ, PYTHONPATH=SRC_DIR)
    job.out.unlink(missing_ok=True)  # an old trace must never be read as this run's
    job.proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, env=env)


def status_of(job: Job) -> str:
    try:
        return json.loads(job.out.read_text(encoding="utf-8"))["status"]
    except (OSError, ValueError, KeyError):
        return "no trace"


# Each container may use 512 MiB, so a batch of 50 tasks must not start 50 at once.
DEFAULT_PARALLEL = 8


def run_batch(
    tasks: list[str], policy: str, out_dir: str, sandbox: str = "docker",
    max_parallel: int = DEFAULT_PARALLEL,
) -> int:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    jobs = plan_jobs(tasks, out)
    limit = max_parallel if max_parallel > 0 else len(jobs)
    pending, running, done = list(jobs), [], []
    try:
        while pending or running:
            while pending and len(running) < limit:
                job = pending.pop(0)
                start(job, policy, sandbox)
                running.append(job)
            for job in list(running):
                if job.proc.poll() is not None:
                    running.remove(job)
                    done.append(job)
            time.sleep(0.05)
    except (RunStopped, KeyboardInterrupt):
        # Pass the stop on: each child finishes its own trace as `stopped`.
        for job in running:
            job.proc.send_signal(signal.SIGTERM)
        for job in running:
            job.proc.wait()
            if not job.out.exists():  # stopped before it could set up its own stop handling
                reason = "stopped before the run started"
                write_trace_file(job.out, failed_run(new_run_id(), "stopped", reason).document)
        done.extend(running)
        for job in pending:  # never started: still give each one its trace
            write_trace_file(job.out, failed_run(new_run_id(), "stopped",
                                                 "the batch was stopped before this run started").document)
        done.extend(pending)
        pending.clear()

    # One status per job, not per task path: the same task may be given twice.
    statuses = [status_of(job) if job in done else "not started" for job in jobs]
    print(f"agentbox batch: {len(done)} of {len(jobs)} runs finished", file=sys.stderr)
    for job, status in zip(jobs, statuses):
        print(f"  {status:<16} {job.task} -> {job.out}", file=sys.stderr)
    ok = all(s in ("completed", "budget_exceeded", "stopped") for s in statuses)
    return 0 if ok else 1
