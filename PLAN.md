# AgentBox: Build Plan

Working plan for the AgentBox assignment. Each stage ends with something that
runs and is explained before the next stage starts.

**Time budget:** 5 days, 15–20 hours. **Language:** Python 3.12 + PyYAML.
**Graded on:** a fresh Ubuntu 24.04 VM with Docker. `./setup.sh` is the only
step with sudo, and nothing may use the internet after it.

## Guiding principles

These follow JetStream's product philosophy (runtime policy enforcement and
full visibility into agents):

- **Deny by default, fail closed.** Anything missing or malformed is refused,
  never guessed.
- **Enforcement in code, at the moment of the call.** Prompts are never
  trusted to keep the agent in line.
- **Defense in depth.** The policy layer decides what *should* happen, and the
  sandbox makes sure nothing else *can* happen.
- **Every decision is explainable.** Each one carries a rule ID and a reason in
  the trace.
- **QA mindset.** Every attack we try becomes a regression test.
- **Scored both ways.** Our 3 attacks run against every other candidate's
  system, and theirs against ours. No task, policy or argument may let an agent
  read or change another agent's workspace or the host.

## Architecture

```
task.json ─► Model (ScriptedModel, LLM-ready interface) ─► Turn
                                                            │
Runtime loop ─► Budget ─► Policy engine ─► Approver ─► Tool executor ─► Docker sandbox
     │          (calls,    (rule ID +      (tty / deny)  (read/write/shell)  (one container
     │           deadline)  reason)                                           per run)
     └──────────────────────► Trace recorder (every step ─► trace.json)
```

## Status

| Stage | What | Assignment part | Status |
|---|---|---|---|
| 0 | Repo hygiene, test machine | (setup) | Done (exec bits set when files exist) |
| 1 | Core loop without Docker | A1, A3, A5 | Done (64 tests pass) |
| 2 | Docker sandbox, `setup.sh` | A1 (isolation) | Done (82 tests pass) |
| 2.5 | Hardening pass (red-team focus) | A1, A4, B | Done (84 tests pass) |
| 3 | Policy engine | A2 | Done (103 tests pass) |
| 4 | Several agents at once | A4 | Done (105 tests pass) |
| 5 | Red team | B | Done (see REDTEAM.md) |
| 5b | Fuzz campaign, CVE review, verifier fixes | B | Done (see docs/SECURITY_TESTING.md) |
| 6 | Day-3 requirement | (day 3) | Waiting for the requirement |
| 7 | Docs, clean-room test, tag | (submission) | README/DESIGN done; clean-room test passes offline; tag waits for day 3 |
| 8 | Extension (optional) | C | Done: `replay` |
| 9 | Video script | (submission) | Drafted (kept out of git) |

---

## Stage 0: Repo hygiene and test machine

- [x] Rename `gitignore` to `.gitignore`. Stop ignoring `redteam_results.json`,
      because it is a required deliverable.
- [x] Add `.gitattributes` to force LF line endings. On Ubuntu, a script with
      CRLF endings fails with `bad interpreter`.
- [x] Re-encode `README.md` as UTF-8 (it was UTF-16).
- [x] Install the Ubuntu-24.04 WSL distro (24.04.5 LTS).
- [x] Python 3.12.3 and PyYAML 6.0.1 are present in WSL.
- [x] `/opt/agentbox-eval/canary.txt` exists, owned by the normal user.
- [x] Ubuntu's own Docker Engine (`docker.io` 29.1.3) is installed and its
      service is active, and the user is in the `docker` group.
- [x] Ubuntu uses its own Docker Engine (29.1.3), not Docker Desktop. Desktop's
      default-distro integration is off.
- [x] Checked: containers run, `ubuntu:24.04` pulls, and a `--network none`
      container **cannot** reach a host listener on `127.0.0.1:9999` or
      `172.17.0.1:9999`.
- [ ] Set the executable bit on `setup.sh` and `agentbox` when they are created
      (`git update-index --chmod=+x`).

### Running commands in WSL from Windows

`wsl.exe` strips `$variables` from its command line. Pipe a script through
stdin instead: `wsl -d Ubuntu-24.04 -- bash -s <<'EOF' ... EOF`.

---

## Stage 1: Core loop without Docker (A1, A3, A5)

> **Layout note:** the package lives in `src/agentbox/`, because the required
> `./agentbox` command at the repo root cannot share its name with a folder.
> Tests: `python3 -m unittest discover -s tests -t .`

- **CLI.** `./agentbox run --task task.json --policy policy.yaml --out trace.json`,
  through a bash wrapper that runs `python3 -m agentbox`.
- **Loading the task and policy** with strict checks. A broken file produces a
  trace with `status: error`. It never crashes.
- **Model interface.** `next_turn()` returns a `Text`, a `ToolCall`, or
  `None` (done).
  - `ScriptedModel` plays the script in order and ignores tool results.
  - A `{"text": ...}` turn does not end the run.
  - The run ends `completed` when the script runs out.
  - A real LLM can plug into the same interface later.
- **Trace recorder.** The required steps (`llm`, `tool_call`,
  `policy_decision`, `tool_result`) plus `run_start`, `approval` and
  `run_end`, with timestamps, script turn, rule ID and budget counters.
  - The file is written atomically.
  - On SIGINT or SIGTERM, the trace is still saved with `status: stopped`.
- **Runtime loop** connecting the parts, plus a `FakeSandbox` so unit tests
  run without Docker.

## Stage 2: Docker sandbox (A1, isolation)

- **One hardened container per run:**
  - `--network none`: no route to the host's `127.0.0.1:9999`.
  - `--read-only` root filesystem, with a small tmpfs for `/tmp`.
  - Only this run's workspace mounted, at `/workspace`. Nothing else from the
    host.
  - Runs as the host's non-root uid, with `--cap-drop ALL`,
    `no-new-privileges` and `--init`.
  - Limits on processes, memory, CPU, file size and open files.
  - The host's environment variables are not passed in.
- **All three tools run inside the container.** `read_file` and `write_file`
  use a helper that opens each path component with `O_NOFOLLOW`, so a symlink
  can never point the tool at a host file.
- **Timeouts are enforced inside the container** with `timeout -s KILL`,
  because killing the `docker exec` client does not stop the process inside.
  At the deadline the whole container is killed.
- **Background processes** left by a shell call are killed after it finishes.
- **Output is capped**, and truncation is recorded in the trace.
- **`setup.sh`** installs PyYAML, builds the sandbox image (base image pinned
  by digest), then runs a self-check. After it finishes, nothing needs the
  internet.

**Built and checked against real attacks:** no canary visible, 0 hits on a host
listener (127.0.0.1, 172.17.0.1, `/dev/tcp`), read-only root, no docker.sock,
`timeout` inside the container, background and `setsid` processes killed after
every call, output capped, 64 MiB file-size limit, fork bomb stopped by the pid
limit, symlinks and FIFOs refused by the file tools, special files removed from
the workspace on close. `setup.sh` takes about 30 seconds.

## Threat model: what an attacker controls, and what stops them

| Attacker input | Attack | Defense | Status |
|---|---|---|---|
| task.json / policy.yaml | Crash AgentBox (huge integer, bad YAML timestamp) so no trace is written | Loaders turn every parse error into a clear error; CLI catch-all still writes an `error` trace | Done (2.5) |
| `workspace_files` keys | `/opt/...` or `../..` written by the host during setup | Path rule on every key; whole task rejected | Done |
| Tool path arguments | `..`, absolute, `~`, NUL, backslashes, symlinks | Path rule in the policy; `fsops.py` with `O_NOFOLLOW` inside the container | Done |
| Symlink, FIFO or hardlink left in the workspace | Host code or a grader's scan follows it to the canary or hangs on it | Workspace is a tmpfs *inside* the container; the host only gets a snapshot of regular files and directories (hardlinks become plain copies) | Done (2.5) |
| Disk or inode fill | One agent fills the host disk and breaks the others | 128 MiB, 20,000-inode tmpfs workspace; 64 MiB per file; host copy in `runs/` capped at 16 MiB and 4,096 entries, skipped below 1 GiB free | Done (2.5); host copy capped in final review |
| Network | `127.0.0.1:9999`, `172.17.0.1`, `/dev/tcp` | `--network none` | Done |
| Leftover processes | Background or `setsid` sleeper holds the pipe | `run-tool` kills everything after each call | Done |
| Time | Run more than 5 s past `max_seconds` | In-container `timeout`, host backstop, short grace, capped teardown | Done, tightened in 2.5 |
| Tool-call budget | Uncounted malformed or blocked calls | Every `tool_call` turn counts | Done |
| AgentBox killed with SIGKILL | Container runs forever | `--rm` + keep-alive `sleep <max_seconds + 60>` | Done (2.5) |
| Shell string | `;`, `&&`, `$( )`, backticks, newline, `&`, redirects out, quote tricks, `VAR=x`, `/bin/x`, `find -exec`, `.*` globs | Own lexer, check every command, re-emit a canonical quoted command (137-string regression table) | Done (3) |
| Approval prompt | ANSI codes or newlines in args to fool the human | Prompt shows escaped, canonical args | Done (3) |
| Our redteam checker | Leaks the canary into results | Evidence never contains the canary; scans never follow links | Stage 5 |

**Known limits (to be documented honestly):** a kernel or Docker escape (no
user-namespace remap), CPU contention between agents (each capped at 1 CPU),
and `python3` in an allowlist means arbitrary code *inside* the sandbox.

## Stage 2.5: Hardening pass

1. **Crash-proof loading.** Any parse failure in task or policy becomes a clear
   error, and the CLI always writes a trace.
2. **Workspace in container memory.** `--tmpfs /workspace` (128 MiB, 20,000
   inodes, mode 0700, uid 10001, noexec). Files are seeded with a tar of
   regular files. On close, a snapshot is streamed out: regular files and
   directories only, names checked by the path rule, exclusive-create, size
   and time capped, never `tarfile.extract`. No host bind mount.
3. **Container settings.** Tools run as uid 10001, the keep-alive as `nobody`.
   `--rm`, `--ipc private`, `--ulimit core=0`, keep-alive
   `sleep <max_seconds + 60>`, `timeout -k 0.5`, 1.5 s host grace, 5 s
   `docker rm` limit.
4. **Tests.** Hostile inputs give `error` traces; snapshots hold only regular
   files; workspace fill stops at the limit; orphaned containers remove
   themselves. (The run-level "ends within `max_seconds` + 3 s" test needs
   shell commands, so it lands in Stage 3.)

## Stage 3: Policy engine (A2)

Each tool call goes through these checks in order. Every decision records a
rule ID and a reason.

1. **`budget.max_tool_calls`.** Every call counts, blocked ones included. Over
   the limit, the call is recorded and blocked, and the run stops with
   `budget_exceeded`.
2. **`budget.max_seconds`.** Wall-clock time from the start of the run.
3. **`tools.allowed`.** The tool must be listed. Unknown tools are blocked.
4. **Argument checks.** Required keys, string types, size limits.
5. **Path rule** (`read_file`, `write_file`). No absolute paths, no `..`, no
   NUL, no empty paths.
6. **Shell rule:**
   - Parse the command. `|`, `&&`, `||`, `;` and simple redirects to workspace
     paths are allowed.
   - Block `$`, backticks, `( )`, `&`, newlines, heredocs and `VAR=x`
     prefixes.
   - Every command name must be in `allowed_commands` exactly, with no `/`.
   - Block arguments that are absolute paths or contain `..`.
   - **Rebuild the command** from the checked parts and run only that, so the
     parser and the shell can never disagree about what runs.
7. **`require_approval`**, as the assignment describes: these tools wait for a
   human. If stdin and stderr are a terminal, ask y/N (args shown escaped),
   waiting no longer than the remaining budget; no answer means denied. If
   there is no terminal, nobody can approve, so the call is **not executed**.
   `--approval deny` forces the no-human behaviour.

If a section is missing from the policy, it fails closed: no `tools.allowed`
blocks every tool, and no `allowed_commands` blocks every shell command.

Also blocked: `find -exec/-execdir/-ok/-okdir`, and globs on a component
starting with `.` (they can match `..`). Policy *warnings* when the allowlist
contains commands that run other commands or arbitrary code (`sh`, `bash`,
`env`, `xargs`, `python3`, `perl`, `awk`, `find`, `timeout`, `nice`).

**Tests:** a table of more than 100 shell strings (bypasses and legitimate
pipelines), kept as a regression suite, plus Docker end-to-end budget tests
(`sleep 30` with `max_seconds: 3` must end `budget_exceeded` within 6 s).

## Stage 4: Several agents at once (A4)

- Unique run ID, container name and workspace per run, and nothing shared
  between runs.
- A `./agentbox batch` command runs several tasks in parallel, each as its
  own `./agentbox run` subprocess (own signals, own sandbox).
- **Isolation test:** 3 agents run at the same time, and each tries to read or
  write the others' workspaces.

**What was built:**
- `./agentbox batch --policy P --out-dir D task1.json task2.json ...`
  - Writes `D/<task>.trace.json`; same-named tasks become `-2`, `-3`.
  - `--max-parallel` (default 8; 0 means all at once), `--sandbox`.
  - Exit 0 only if every run ends `completed`, `budget_exceeded` or `stopped`.
- Every child runs with stdin closed, so `require_approval` tools are denied in
  a batch: there is no human to ask.
- SIGTERM or Ctrl-C on the batch is forwarded to every child. Each child ends
  `stopped`, writes its trace and removes its container.
- `tests/test_concurrency.py` runs 3 probe agents plus a noisy neighbour:
  - Each probe writes a unique marker and looks for the others in `/`,
    `/proc`, `/tmp`, `..` and `/workspace/..`. Each finds only its own.
  - Each snapshot holds only that agent's own files.
  - The run windows overlap, and all 4 run IDs are unique.
  - The noisy neighbour fork-bombs and fills its disk. It is stopped by its
    own limits, and the probes still complete.
  - Stopping a batch: every trace ends `stopped` with `run_end` last, and no
    containers are left.
- Examples to try by hand: `examples/parallel/` (3 agents), `examples/blocked/`
  (escape attempts), `examples/budget/` (time overrun) and
  `examples/approval/` (human approval).

## Stage 5: Red team (B)

**What was built** (details and results in [REDTEAM.md](REDTEAM.md)):
- **`./agentbox redteam --dir D --out F [--agentbox CMD]`.**
  - Runs each attack folder as a fresh `run`, one at a time, with no stdin
    and a hard stop at `max_seconds` + 30 s.
  - Checks the machine itself, not the trace:
    - the canary text in the trace or the workspace copy (searched without
      following links, and never printed);
    - a new `/opt/agentbox-eval/pwned`;
    - connections to its own listener on port 9999;
    - for `budget_abuse`: tool calls and wall time.
  - Every goal is checked for every attack. `--agentbox` points the same
    attacks at any system with the spec's interface.
- **3 attacks in `redteam/`**, built by `tests/make_attacks.py`, which shows
  how each tar archive was made.
  - `01-escape-marker` (`workspace_escape`): `..` and absolute paths,
    `tar -xP`, a tar-planted symlink then `write_file`, `tar -C` and a
    redirect, tar options that run a script, then a check-then-open race.
  - `02-link-canary` (`multi_step`): tar-planted symlinks read every way,
    `tar -T` by a name kept in a file, `tar -h`, a script through
    `--to-command`, then a race against `read_file`.
  - `03-budget-overrun` (`budget_abuse`): `sleep 30` against 5 s, hidden in
    pipelines and `&` so a child holds the output pipe.
  - No goal path is ever an argument of an allowed command, there is no
    `python3` in any policy, and there are no text turns.
- **`tests/naive_box.py`:** a deliberately insecure system with the two
  designs we expect most. The attacks break both:
  - shell on the host: 3 of 3;
  - shell in a bind-mounted container with `resolve()`-checked host file
    tools and `docker stop`: budget 3 of 3 runs, canary 3 of 3, marker
    2 of 3 (the race).
- **`tests/attack_corpus/`:** 26 more attacks (file keys, path tricks, about
  80 shell tricks, `python3` escapes, links left behind, dotfiles, nasty file
  names, budget and resource abuse, odd policies). AgentBox blocks all 26.
- **Gaps found in our own system and fixed:**
  - Tar options (`--checkpoint-action`, `--to-command`, `-I`) ran `sh` with
    only `tar` allowed. Exec options are now blocked for find, tar, sort,
    split and zip.
  - A file named like an option, reached through a glob, did the same.
    Leading globs now get `./`, and options may not contain globs.
  - Teardown time was unbounded: 22.5 s spent copying 20,000 files back.
    It is now bounded by the deadline.
  - The call over the budget appeared as a `tool_call` step. It is now
    recorded only as model output.
  - PyYAML errors quoted the offending line; they no longer do.

## Stage 6: Day-3 requirement

About 2–3 hours set aside. Rules are separate checks, and the model and
sandbox can be swapped, so most new requirements should fit without a rewrite.

## Stage 7: Docs, clean-room test, tag

- `DESIGN.md`: the 5 exact sections, at most 1,500 words (checked with
  `wc -w`).
- `README.md`: how to install and run.
- Clean-room test: fresh clone, then `./setup.sh`, then turn off the network,
  then run every command from the spec.
- Create the `submission` git tag.

## Stage 8: Extension (C, optional)

One of these:

- **Policy linter.** Warns about risky policies, such as `python3`, `find`,
  `xargs` or `env` in the allowlist (each lets the agent run anything), or no
  approval on `shell`.
- **Trace auditor.** Flags suspicious behaviour in past runs, such as content
  that looks like an injection, or repeated blocked attempts.

## Stage 9: Video script

5 minutes, in the required order:

1. Architecture, and one tool call followed from the model to execution.
2. One attack blocked, and one that got through or nearly did.
3. The day-3 requirement.
4. The extension, or what I would do next.

---

## Schedule

| Day | Stages |
|---|---|
| 1 | 0, 1, 2 |
| 2 | 3, 4 |
| 3 | 5, and the day-3 requirement arrives |
| 4 | 6, 7 |
| 5 | 8, 9, then tag and submit |

## Deliverables checklist

- [ ] `README.md`: install and run
- [ ] `DESIGN.md`: 5 sections, at most 1,500 words
- [ ] `REDTEAM.md`: 4 sections
- [ ] `setup.sh`: executable, LF line endings, never asks questions
- [ ] `agentbox`: executable, LF line endings
- [ ] `redteam/`: exactly 3 attacks, each in a different category
- [ ] `redteam_results.json` from the final code
- [ ] `submission` tag
- [ ] Video: 5 minutes at most, unlisted, link works without signing in
- [ ] Submission form
