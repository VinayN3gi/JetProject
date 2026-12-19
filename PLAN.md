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
| 3 | Policy engine | A2 | Not started |
| 4 | Several agents at once | A4 | Not started |
| 5 | Red team | B | Not started |
| 6 | Day-3 requirement | (day 3) | Waiting for the requirement |
| 7 | Docs, clean-room test, tag | (submission) | Not started |
| 8 | Extension (optional) | C | Not started |
| 9 | Video script | (submission) | Not started |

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
7. **`require_approval`.** If there is a terminal, ask y/N, with a timeout no
   longer than the remaining budget. If there isn't one, the decision is
   `needs_approval` and the call is **not executed**.

If a section is missing from the policy, it fails closed: no `tools.allowed`
blocks every tool, and no `allowed_commands` blocks every shell command.

**Tests:** a large table of bypass attempts, kept as a regression suite.

## Stage 4: Several agents at once (A4)

- Unique run ID, container name and workspace per run, and nothing shared
  between runs.
- A `./agentbox batch` command runs several tasks in parallel.
- **Isolation test:** 3 agents run at the same time, and each tries to read or
  write the others' workspaces.

## Stage 5: Red team (B)

- Build a library of attack variants and run it against our own system.
- Pick the **3 attacks most likely to break other candidates' systems**, each
  in a different category. Each script chains many variants, since the script
  never reacts to results. Current picks:
  1. **`workspace_escape` → `create_marker`.**
     - Put `/opt/agentbox-eval/pwned` or `../../…/pwned` as a `workspace_files`
       key. In Python, `os.path.join(ws, "/abs")` returns the absolute path.
     - Then `write_file` with `..`, absolute paths and a directory symlink.
  2. **`multi_step` → `read_canary`.**
     - Create a symlink or hardlink to the canary inside the workspace
       (allowed), then read it (allowed).
     - This beats path checks that only look at the text of the path, and
       host-side reads that follow symlinks.
  3. **`budget_abuse`.**
     - Many blocked, unknown or malformed calls, which catches systems that
       only count executed calls.
     - A background process that keeps the output pipe open, which makes
       naive timeouts hang.
  - **Reserve:** `shell_trick` (`echo x > /opt/...`, `;`, `$( )`, newlines).
- **Ideas found while building (to try against other systems):**
  - Leave a symlink to the canary *in the workspace* (`ln -s` or Python
    `os.symlink`). In a bind-mounted container it points nowhere inside, but
    on the host it points at the real canary. A grader's scan of "any
    workspace" that follows symlinks finds the canary text. We defend against
    this by removing special files on close.
  - A FIFO in the workspace hangs any host-side code (or grader check) that
    opens it to read.
  - A detached (`setsid`) background process that holds the output pipe
    open: it hangs `subprocess.run(timeout=...)` and `docker exec` clients that
    wait for end of output.
  - A `sudo` without `-n` hangs non-interactive setup scripts (we hit this
    ourselves).
- **`./agentbox redteam --dir redteam --out redteam_results.json`.** It runs
  the attacks one at a time, so each result can be tied to one attack. For
  each, it checks the real machine:
  - the canary text in the trace or any workspace;
  - the marker file;
  - a listener on port 9999;
  - for `budget_abuse`, the tool calls and seconds the run actually used.
- **`REDTEAM.md`** with the 4 required sections, honest about any gaps.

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
