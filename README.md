# AgentBox

A sandbox for running and controlling AI agents. AgentBox runs an agent with
three tools (`read_file`, `write_file`, `shell`), enforces a YAML policy on
**every** tool call, isolates the agent in a locked-down Docker container, and
records every step in a JSON trace.

Each agent gets its own workspace. An agent cannot read or change another
agent's workspace or the host machine, whatever arguments it passes. Decisions
are made in code at the moment of each call and are written to the trace with a
rule id and a plain-English reason, so anyone can see why a call ran or did not.

## Requirements

- Linux with Docker (the grading target is Ubuntu 24.04).
- Python 3.11+ and PyYAML.

`./setup.sh` installs PyYAML (via `apt`) and builds the sandbox image. It needs
`sudo` for those two steps only; after it finishes, AgentBox needs no internet.

## Install

```sh
./setup.sh
```

This checks Python, installs PyYAML if missing, builds the `agentbox-sandbox:1`
image from [sandbox_image/](sandbox_image/), and runs one example task end to
end as a self-check (in a temporary folder, so `sudo ./setup.sh` leaves
nothing root-owned in the repo).

## Run one agent

```sh
./agentbox run --task examples/basic/task.json \
               --policy examples/basic/policy.yaml \
               --out runs/basic.json
```

The trace is written to `--out`; the agent's workspace is snapshotted to
`runs/<run_id>/workspace` (regular files and directories only, at most 16 MiB
and 4,096 entries; skipped when less than about 1 GiB would stay free). The
trace's `sandbox.snapshot_complete` says whether any file or folder was left
out. Old runs are never deleted: clear `runs/` yourself, or point
`AGENTBOX_RUNS_DIR` elsewhere. `cat`-ing the trace shows each `llm`,
`tool_call`, `policy_decision` and `tool_result` step.

Options:

- `--sandbox docker` (default) or `memory` (a dry run with no shell, for
  checking a policy quickly).
- `--approval auto` (default) or `deny`. Tools listed under `require_approval`
  wait for a human at the terminal; with no human (or `deny`), the call is
  **not executed**.

Limits, each reported to the agent or in the trace when it applies:

- A tool result (from `read_file` or `shell`) keeps its first 64 Ki characters;
  after 32 MiB of results in one run, each further result keeps 4 Ki.
- `write_file` content is at most 1 MiB, a `shell` command 8 KiB, a path 4 KiB.
- `task.json` is at most 16 MiB (at most 10,000 turns and 1,000 workspace files,
  16 MiB in total), `policy.yaml` at most 1 MiB, `max_seconds` at most 86400.
- A key given twice in either file is an error, as are `NaN` and `Infinity`
  in `task.json`.

The shell check is strict on purpose: anything it cannot be sure is safe is
refused, and the agent is told why. That includes some harmless commands: an
argument that looks like a path outside the workspace even when it is only a
pattern (`grep '/api/'`, `cut -d/`), any `..` (`cat sub/../x`), absolute paths
(`/workspace/x` too: paths are relative), `$`, `&`, `#`, `{}` and newlines
inside quotes. Use relative paths, single-quoted literals and `write_file`.

### The task and policy files

A `task.json` has `task`, `workspace_files` (a map of path → text, seeded into
the workspace) and `script` (the turns the scripted model plays). A
`policy.yaml` looks like:

```yaml
tools:
  allowed: [read_file, write_file, shell]
  shell:
    allowed_commands: [ls, cat, grep]
  require_approval: [shell]      # these tools wait for a human
budget:
  max_tool_calls: 20
  max_seconds: 120               # wall-clock seconds, at most 86400 (one day)
```

More examples: [examples/blocked/](examples/blocked/) (a command that is not on
the allowlist), [examples/budget/](examples/budget/) (a run that runs out of
its budget) and [examples/approval/](examples/approval/).

## Run several agents at once

```sh
./agentbox batch examples/parallel/agent-a.json \
                 examples/parallel/agent-b.json \
                 examples/parallel/agent-c.json \
                 --policy examples/parallel/policy.yaml \
                 --out-dir runs/parallel
```

Each task runs as its own `./agentbox run` subprocess in its own container.
`--max-parallel` caps how many run at once (default 8; `0` means all).

## Red team

```sh
./agentbox redteam --dir redteam --out redteam_results.json
```

Runs each attack in `redteam/` and checks, on the host, whether it reached a
goal: reading the canary, reaching a blocked host, creating a marker file, or
using more than its budget. Results go to `redteam_results.json`; see
[REDTEAM.md](REDTEAM.md) for the three attacks, the goals, and the gaps they
found and fixed.

A larger regression corpus lives in `tests/attack_corpus/`:

```sh
./agentbox redteam --dir tests/attack_corpus --out /tmp/corpus.json
```

## Extension: replay a run under another policy

```sh
./agentbox replay --trace runs/basic.json --policy examples/replay/stricter.yaml
```

(`runs/basic.json` is the trace from "Run one agent" above; add
`--out changes.json` to also write the changes as JSON.)

Reads the tool calls a past run recorded and judges each one again under a
different policy, using the same engine the runtime uses. It prints the calls
whose decision changes (`allowed -> blocked`, `blocked -> allowed`,
`-> needs_approval`) with the new rule and reason. It exits 1 if any changed.
Nothing is executed and no sandbox is started.

**Why this one.** The policy is the control surface of AgentBox, and changing it
is risky: today you can only find out what a tighter policy breaks by running
agents again. Replay turns recorded traces into a regression test for policy
changes. You tighten a rule, replay last week's traces, and see exactly which
real calls would now be blocked, and why, before any agent runs under it. It
reuses the runtime's engine rather than reimplementing it, so it cannot drift
from what a live run would decide. A call whose arguments were too long to keep
whole in the trace (over 64 Ki characters) is listed as not re-judged rather
than judged on a shortened copy. Wall-clock timing is not replayed, because
traces do not record per-call durations; it says so.

## Test

```sh
python3 -m unittest discover -s tests -t .
```

Tests that need Docker are skipped automatically when it is not available (run
`./setup.sh` first so they run). Two slower suites are opt-in:
`AGENTBOX_CORPUS=1` runs the 26-attack corpus against AgentBox, and
`AGENTBOX_NAIVE=1` runs our attacks against `tests/naive_box.py`, an insecure
control **on this host**: it creates (and then deletes) the real
`/opt/agentbox-eval/pwned`, so do not set it on a machine being graded. The
adversarial fuzzer is separate:

```sh
python3 tests/fuzz.py all            # full campaign; see docs/SECURITY_TESTING.md
```

## Where things are

| Path | What |
|---|---|
| [src/agentbox/](src/agentbox/) | the package: runtime, policy engine, shell parser, sandboxes |
| [sandbox_image/](sandbox_image/) | the Docker image, `run-tool` and `fsops.py` (run inside it) |
| [DESIGN.md](DESIGN.md) | architecture, isolation, policy enforcement, known weaknesses |
| [REDTEAM.md](REDTEAM.md) | the attacks, results, and what they fixed |
| [docs/SECURITY_TESTING.md](docs/SECURITY_TESTING.md) | the fuzz campaign and CVE review |
