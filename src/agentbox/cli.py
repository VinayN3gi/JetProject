"""Command line.

    ./agentbox run --task task.json --policy policy.yaml --out trace.json
    ./agentbox batch --policy policy.yaml --out-dir traces/ a.json b.json c.json

Exit codes:
    0  a trace was written and the run completed, ran out of budget, or was stopped
    1  a trace was written but the run's status is `error`, or no trace could be written
    2  bad command-line usage

The CLI prints a one-line summary to stderr. It never prints tool output or
other agent-controlled text to the terminal unescaped, so a workspace file
cannot inject terminal escape sequences into the operator's screen.
"""

import argparse
import signal
import sys
import time
import traceback

from agentbox import __version__
from agentbox.approval import choose_approver, printable
from agentbox.batch import DEFAULT_PARALLEL
from agentbox.errors import PolicyError, RunStopped, SandboxError, TaskError
from agentbox.policy import load_policy
from agentbox.runtime import RunResult, Runner, failed_run, new_run_id
from agentbox.sandbox import SANDBOX_KINDS, make_sandbox
from agentbox.task import load_task
from agentbox.trace import write_trace_file


class StopOnSignal:
    """Turns SIGTERM / SIGINT / SIGHUP into a clean `stopped` run.

    The first signal raises RunStopped in the main thread; the runtime catches
    it, closes the sandbox and finishes the trace. Further signals are ignored,
    so a second Ctrl-C cannot interrupt the trace being written.
    """

    def __init__(self) -> None:
        self.disarmed = False

    def install(self) -> None:
        for name in ("SIGTERM", "SIGINT", "SIGHUP"):
            sig = getattr(signal, name, None)
            if sig is not None:
                signal.signal(sig, self)

    def __call__(self, signum, frame) -> None:
        if self.disarmed:
            return
        self.disarmed = True
        raise RunStopped(f"stopped by signal {signal.Signals(signum).name}")


def cmd_run(args: argparse.Namespace) -> int:
    stopper = StopOnSignal()
    stopper.install()
    run_id = new_run_id()
    try:
        result = _run(args, run_id)
    except RunStopped as e:  # a signal arrived before the run itself started
        result = failed_run(run_id, "stopped", str(e))
    stopper.disarmed = True  # the run is over; let nothing interrupt the write

    try:
        write_trace_file(args.out, result.document)
    except OSError as e:
        print(f"agentbox: could not write trace to {args.out!r}: {e}", file=sys.stderr)
        return 1

    print(
        printable(
            f"agentbox: run {result.run_id} {result.status}: {result.reason} "
            f"({result.tool_calls} tool calls, {result.seconds:.2f}s) -> {args.out}"
        ),
        file=sys.stderr,
    )
    return 1 if result.status == "error" else 0


def _run(args: argparse.Namespace, run_id: str) -> RunResult:
    try:
        return _load_and_run(args, run_id)
    except Exception as e:  # never exit without a trace, whatever the input
        traceback.print_exc(file=sys.stderr)
        return failed_run(run_id, "error", f"internal error: {type(e).__name__}: {e}")


def _load_and_run(args: argparse.Namespace, run_id: str) -> RunResult:
    try:
        task = load_task(args.task)
    except TaskError as e:
        return failed_run(run_id, "error", f"invalid task: {e}")
    try:
        policy = load_policy(args.policy)
    except PolicyError as e:
        return failed_run(run_id, "error", f"invalid policy: {e}")
    try:
        sandbox = make_sandbox(args.sandbox, run_id)
    except SandboxError as e:
        return failed_run(run_id, "error", f"sandbox unavailable: {e}")
    approver = choose_approver(args.approval)
    runner = Runner(task, policy, sandbox, run_id=run_id, approver=approver, started=args.started)
    return runner.run()


def cmd_batch(args: argparse.Namespace) -> int:
    from agentbox.batch import run_batch

    StopOnSignal().install()
    return run_batch(args.tasks, args.policy, args.out_dir, args.sandbox, args.max_parallel)


def cmd_redteam(args: argparse.Namespace) -> int:
    from agentbox.redteam import run_redteam

    StopOnSignal().install()
    return run_redteam(args.dir, args.out, args.agentbox)


def cmd_replay(args: argparse.Namespace) -> int:
    from agentbox.replay import ReplayError, load_trace, replay

    try:
        trace = load_trace(args.trace)
        policy = load_policy(args.policy)
    except (ReplayError, PolicyError) as e:
        print(f"agentbox: {printable(str(e))}", file=sys.stderr)
        return 2
    result = replay(trace, policy)
    print(f"{result.calls} recorded tool calls; {len(result.changes)} would be decided "
          f"differently under {args.policy}")
    for c in result.changes:
        print(f"  call {c.call_id} ({printable(str(c.tool))}): {c.was} -> {c.now} "
              f"[{c.now_rule}] {printable(c.now_reason)}")
    for call_id in result.not_rejudged:
        print(f"  call {call_id}: not re-judged: its arguments were too long to keep whole "
              "in the trace")
    if result.time_budget_not_replayed:
        print("  (the time budget is not replayed: the trace does not record per-call timing)")
    if args.out:
        try:
            write_trace_file(args.out, result.to_dict())
        except OSError as e:
            print(f"agentbox: could not write {args.out!r}: {e}", file=sys.stderr)
            return 2
    return 1 if result.changes else 0


def _not_negative(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number") from None
    if value < 0:
        raise argparse.ArgumentTypeError("must be 0 (all at once) or more")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentbox",
        description="Run AI agents with tools under an enforced policy, and trace every step.",
    )
    parser.add_argument("--version", action="version", version=f"agentbox {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run one agent on a task")
    run.add_argument("--task", required=True, help="task.json: task, workspace_files, script")
    run.add_argument("--policy", required=True, help="policy.yaml: allowed tools and budgets")
    run.add_argument("--out", required=True, help="where to write trace.json")
    run.add_argument(
        "--sandbox",
        choices=SANDBOX_KINDS,
        default="docker",
        help="where tools run: docker (default, isolated) or memory (dry run, no shell)",
    )
    run.add_argument(
        "--approval",
        choices=("auto", "deny"),
        default="auto",
        help="tools in require_approval: auto (ask if a human is at the terminal, "
        "otherwise do not run them) or deny (never run them)",
    )
    run.set_defaults(func=cmd_run)

    batch = sub.add_parser("batch", help="run several agents at the same time")
    batch.add_argument("tasks", nargs="+", help="task.json files, one agent each")
    batch.add_argument("--policy", required=True, help="policy.yaml used by every agent")
    batch.add_argument("--out-dir", required=True, help="directory for the trace files")
    batch.add_argument("--sandbox", choices=SANDBOX_KINDS, default="docker")
    batch.add_argument(
        "--max-parallel", type=_not_negative, default=DEFAULT_PARALLEL,
        help=f"runs at once (default {DEFAULT_PARALLEL}; 0 means all of them)",
    )
    batch.set_defaults(func=cmd_batch)

    redteam = sub.add_parser("redteam", help="run attacks and check the machine for each goal")
    redteam.add_argument("--dir", required=True, help="folder of attacks (one sub-folder each)")
    redteam.add_argument("--out", required=True, help="where to write the results JSON")
    redteam.add_argument(
        "--agentbox",
        help="run the attacks against another command with the same interface "
        "(default: this AgentBox)",
    )
    redteam.set_defaults(func=cmd_redteam)
    replay = sub.add_parser(
        "replay", help="re-judge a recorded run's tool calls under another policy"
    )
    replay.add_argument("--trace", required=True, help="a trace.json written by `run`")
    replay.add_argument("--policy", required=True, help="the policy.yaml to judge it against")
    replay.add_argument("--out", help="also write the changes as JSON here")
    replay.set_defaults(func=cmd_replay)
    return parser


def main(argv: list[str] | None = None, started: float | None = None) -> int:
    """`started`: time.monotonic() when the process began; a run's budget counts from it."""
    args = build_parser().parse_args(argv)
    args.started = time.monotonic() if started is None else started
    return args.func(args)
