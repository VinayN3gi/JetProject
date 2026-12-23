# AgentBox design

## Architecture

AgentBox runs a tool-using agent, enforces a policy on every tool call in code,
isolates the agent in a Docker container, and writes a complete trace. The
guiding rule is **fail closed**: anything AgentBox does not understand — an
unknown tool, an unparsable command, a bad path, a parser bug — is refused, and
every run still produces a trace.

One run is a loop in [runtime.py](src/agentbox/runtime.py): ask the model for a
turn, execute it, append the result to the history, repeat until the script or
a budget ends. The model sits behind a
small `Model` protocol (`next_turn(history)`); the shipped `ScriptedModel`
replays a task's `script`, so a real LLM is a drop-in replacement and tests are
deterministic.

A turn is text or a tool call. Each tool call passes four stages, each its own
module:

- **Model** ([model.py](src/agentbox/model.py)) — turns the script into
  `TextTurn` / `ToolCallTurn` values.
- **Policy engine** ([engine.py](src/agentbox/engine.py)) — an ordered list of
  checks; the first that objects returns a `Decision(verdict, rule, reason)`.
  Checks may rewrite the call into a canonical form (a normalized path, a
  re-emitted command), and that canonical form is what runs — so what is checked
  is exactly what executes.
- **Sandbox** ([sandbox/](src/agentbox/sandbox/)) — `DockerSandbox` for real
  runs, `MemorySandbox` for dry runs and tests. The runtime never touches
  Docker directly.
- **Trace** ([trace.py](src/agentbox/trace.py)) — appends a step for every
  `llm` (or `model_error`), `tool_call`, `policy_decision`, `approval`,
  `tool_result`, `sandbox_start`/`sandbox_stop`, and the `run_start`/`run_end`
  bookends; written atomically at the end, even on error.

How one tool call travels:

```text
+---------------+
|     Model     |<--------------next turn-------------+
+---------------+                                     |
        | tool call                                   |
        v                                             |
+---------------+                                +---------+
| Policy engine |---blocked: rule and reason---->| Runtime |---every step---> trace.json
+---------------+                                +---------+
   |        | needs approval                       ^     ^
allowed     v                                      |     |
   |    +-------+                                  |     |
   |    | Human |---denied, or no human------------+     |
   |    +-------+                                        |
   |        | approved                                   |
   v        v                                            |
+---------------+                                        |
|   Container   |---output-------------------------------+
+---------------+
```

Both config loaders
([task.py](src/agentbox/task.py), [policy.py](src/agentbox/policy.py)) turn
every parse failure into a `TaskError`/`PolicyError`, and the CLI's catch-all
turns anything else into an `error` trace rather than a crash.

`batch` runs each task as its own `./agentbox run` subprocess with its own
container: processes, not asyncio tasks, so runs share no memory and one crash
or stall cannot stop another.

Adding a tool or a rule is deliberately a one-function change: a `ToolSpec` in
[tools.py](src/agentbox/tools.py), or one check appended to the engine's list.

The extension, `replay` ([replay.py](src/agentbox/replay.py)), re-judges a past
trace's tool calls under another policy and reports which decisions change: a
regression test for policy edits that needs no sandbox (README says why).

## Isolation

Docker, not a VM: every grader has it, it starts in under a second and works
offline. The price is a shared kernel. Each run gets one container, started
locked down ([sandbox/docker.py](src/agentbox/sandbox/docker.py)):

- `--network none` — no network at all, so the host's `127.0.0.1`, the Docker
  bridge and link-local addresses are all unreachable.
- **No host mount.** The workspace is a `tmpfs` **inside the container**, size-
  and inode-capped, `noexec,nosuid,nodev`. Nothing from the host is mounted: no
  directory, no `/opt`, no `docker.sock`. So a symlink, FIFO or hardlink the
  agent creates has nothing outside to point at, and cannot trick host code.
- `--read-only` root, `--cap-drop ALL`, `--security-opt no-new-privileges`,
  `--pids-limit`, `--memory`, `--cpus`, and `nofile`/`fsize`/`core` ulimits — a
  fork bomb, memory bomb or huge file hits a limit instead of the host or a
  neighbour.
- Tools run as a random uid of the run's own, so agents share no per-uid kernel
  limits; the keep-alive runs as `nobody`. The agent's own cleanup can kill its
  processes but never the container.

Tools run **inside** the container via `docker exec`, arguments passed as a list
(never a host shell), always through `run-tool`, which enforces the time limit
in-container and runs `kill -9 -1` after each call. An allowed `python3` can
kill `run-tool` first, so after a call that ended by a signal, and before the
workspace copy, the **host** asks Docker what is still alive and kills it, or
the container. `read_file`/`write_file` go through [fsops.py](sandbox_image/fsops.py),
which walks the path one component at a time with `O_NOFOLLOW` and opens only
regular files — so a symlink anywhere in a path is refused, not followed, which
closes the check-then-open race at the point of the open itself.

When the run ends, the workspace is **snapshotted** out: a `tar` stream read
member by member, every name re-checked by the same path rule, only regular
files and directories kept, bounded by size (16 MiB, 4,096 entries, 160 MiB of
raw stream), depth and the deadline. The trace records whether the copy is
complete. `tarfile.extract()` is never called. A container left behind by a killed AgentBox removes itself: `--rm`
plus a finite keep-alive `sleep`.

## Policy enforcement

The engine runs the same ordered checks for every call: tool-call budget, time
budget, tool allowed, tool known, arguments, paths, shell command, approval.
Each records a note, so an allowed call's reason reads like `call 2 of 20;
'shell' is in tools.allowed; ls in tools.shell.allowed_commands; will run: ls -la`.

Two places do the hard work:

**Paths** ([paths.py](src/agentbox/paths.py)) are checked lexically and
strictly: absolute paths, `..`, `~`, backslashes, control characters and
over-long components are all rejected, and the result is one canonical
workspace-relative string. A lexical rule cannot see symlinks, which is why
`fsops.py` re-checks at the open.

**Shell** ([shellparse.py](src/agentbox/shellparse.py)) is the subtle part.
Checking only the first word is the classic mistake (`ls; rm -rf ~` starts with
`ls`), and an off-the-shelf parser cannot tell quoted text from unquoted. So
AgentBox has its own lexer that tracks which characters were quoted, splits the
line into commands joined by `|`/`&&`/`||`/`;` (or a newline), checks every
command name against the allowlist and every argument and redirect target
against the path rule, and then **re-emits a canonical command** in which every
word is quoted and only `*`/`?` stay live. Only that canonical string reaches
`sh -c`, so the shell can see nothing that was not checked: no `$`, no
backticks, no subshell, no stray operator — all rejected. A leading glob gets a `./` prefix so a file
named like an option reaches the program as a file. Options that make an allowed
command run another program (`find -exec`, `tar --checkpoint-action`,
`--to-command`, `sort --compress-program`, and their abbreviations and short
clusters) are blocked.

**Approval** follows the spec: `require_approval` tools ask a human when stdin
and stderr are terminals, waiting no longer than the remaining budget; with no
human (or `--approval deny`), the call is **not executed**.

Budgets are enforced end to end, in wall-clock time: a call past
`max_tool_calls` is never made (it appears only as the model's output, so the
trace never holds more tool calls than allowed), the time budget is re-checked
before each call and after any that times out, and teardown itself counts
against the deadline.

## Known weaknesses

- **Allowed interpreters.** The policy sees command lines, not what programs do
  with them. If a policy allows `python3`, `sed '1r FILE'`, `awk`,
  `tar -T list.txt`, `find -files0-from` or similar, those read or write files
  named outside the argument list, which no argument check can see. AgentBox
  warns about such commands at load time; what actually contains them is the
  container (no host files, read-only root, no network). The `EXEC_OPTIONS` denylist is best-effort
  and necessarily incomplete; containment, not the allowlist, is the guarantee.
- **Kernel / Docker escape.** A bug in the kernel or runtime that breaks out of
  the container bypasses everything. There is no user-namespace remap and no
  gVisor/Kata/VM behind it — a deliberate trade-off against breaking graders'
  Docker setups (see [docs/SECURITY_TESTING.md](docs/SECURITY_TESTING.md)).
- **What rests on Docker and Linux, not our code:** namespaces, cgroup limits,
  seccomp and `--network none`. Our tests observe them; they cannot prove them.
- **`docker` group is root-equivalent.** The operator can already control the
  host, so operator trust is out of scope.
- **A stalled Docker** can end a run about 4 s past `max_seconds`. An AgentBox
  killed with SIGKILL writes no trace, and its container lives up to
  `max_seconds` + 60 s.
- **Host disk across runs.** Each run leaves a workspace copy (at most 16 MiB,
  4,096 entries) in `runs/`, and nothing deletes old ones; copies stop when
  under about 1 GiB would stay free. Long-lived installs need housekeeping.

## What I would do next

1. **A stronger isolation boundary** as a drop-in sandbox: user-namespace
   remapping first, then a gVisor or Kata runtime, or one micro-VM per run,
   chosen by a flag so graders keep plain Docker.
2. **A real model adapter** behind the existing `Model` protocol, plus
   prompt-injection handling for untrusted workspace content.
3. **Replay timing:** record each call's elapsed time so `replay` can re-judge
   the time budget.
4. **Per-command argument models** instead of a denylist, so allowing `tar` or
   `sed` can also constrain the files they are allowed to touch.
5. **Seccomp/AppArmor profiles** tuned to the tiny tool set, if they can ship
   without breaking graders' Docker.
