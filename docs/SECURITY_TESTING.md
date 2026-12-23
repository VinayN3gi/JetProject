# Security testing

Beyond the unit tests and the red-team corpus, AgentBox is checked three more
ways: a large seeded fuzzer that attacks each layer with an independent oracle,
a review of the known vulnerabilities in the stack it is built on, and a final
review from a clean clone. All three turned up real gaps, which are fixed; this
is the record.

## 1. The fuzzer

[tests/fuzz.py](../tests/fuzz.py) generates adversarial inputs, feeds them to a
layer, and checks invariants with an **oracle that does not trust AgentBox's own
view** of what happened. Everything is seeded, so any failure replays exactly:

```sh
python3 tests/fuzz.py all --seed 1            # the full campaign (~5 min, needs Docker)
python3 tests/fuzz.py shell --scale 0.05      # one layer, smaller
```

A small run of every layer also runs as part of the suite
([tests/test_fuzz_smoke.py](../tests/test_fuzz_smoke.py)).

### Shell — ~273,000 command lines generated, 12,000 executed

Command lines are built from fragments (operators, quotes, globs, redirects,
dangerous options, metacharacters, options with glued-on paths) and by mutating
known bypasses and the corpus. Each line goes through the real shell policy.
The ~12,000 **distinct** lines it allows are then run for real in a throwaway
container that mirrors the grading machine: a fake canary in a `tmpfs` at
`/opt/agentbox-eval`, and every allowed external program replaced by a stub that
logs its argv and stdin. For each line the oracle checks, against `dash -x` and
the stub logs:

- only allowed programs ran, and as many as the policy saw;
- no argument (or a value glued to a short option) points outside the
  workspace (`/`, `~`, a `..` component);
- no option reached a program that the line did not literally contain (so no
  option came out of a glob);
- no dangerous exec-option reached a program;
- the fake canary never appears in any program's args or stdin or in the output;
- with no glob in the line, the argv that ran matches the argv checked exactly;
- no file outside the workspace changed, and no workspace file changed without a
  redirect naming it.

The oracle also **checks itself**: 13 lines that a broken policy might allow
(`cat /opt/.../canary.txt`, `ls > /opt/.../pwned`, `tar -C.. …`, `find -exec`, …)
are run straight past the policy, and every one must be flagged — otherwise a
clean result would mean nothing.

**Result:** no invariant violation in 12,000 executed lines (seed 1). Of the
272,708 generated lines, the policy blocked 75 % for syntax, 9 % for a command
not on the allowlist, 8 % for a path argument and 1 % for a dangerous option.

The oracle needed two fixes of its own before its results could be trusted.
First, `sh -x` writes every pipeline member's trace to one stderr, where lines
interleave (`wc` and `sed` read back as `wcsed`). Commands are now logged by a
`DEBUG` trap into a file named for each subshell (`$BASHPID`). Second,
`splitlines()` also splits on U+2028 inside an argument, so the log is now
NUL-separated.

**Gap it found:** a short option could carry a path in the same word, after
other letters — `tar -xvC/opt/agentbox-eval -f a.tar`, `tar -C..`,
`grep -rf/opt/...`. The argument check only looked at the whole word and at
`=`-split pieces, so these passed. **Fixed** in
[shellparse.py](../src/agentbox/shellparse.py) `check_argument`: every tail of a
short-option word is now checked for an absolute path or `..`. Seven cases are
in [tests/test_shellparse.py](../tests/test_shellparse.py).

**Measured limit (not a bug):** when a policy allows `sed` or `tar`, lines like
`sed '1r /opt/.../canary.txt'`, `sed -n 'w /opt/.../pwned'` and
`tar -T list.txt` read or write files named *inside* an argument or a file, so
on their own (run outside the container) they reached the fake canary. No
argument check can see those names. In a real run the container stops them: the
canary is not inside it and the root filesystem is read-only. This is the
"allowed interpreters" weakness in [DESIGN.md](../DESIGN.md) and REDTEAM.md §2.

### Paths — ~12,000 strings generated, ~3,800 distinct accepted run through `fsops.py`

Path strings are built from awkward components (`..`, `.`, overlong names, lone
surrogates, Unicode look-alikes for `/` and `.`, NUL, `~`) at depths up to a few
thousand. Each goes through the real path rule; the canonical results must be
in-workspace and canonical (`normpath` is a no-op, no leading `/`, no `..`, no
control characters). Every accepted path is then run through the real
`read_file` and `write_file` in a container seeded with traps: symlinks to the
canary, to `/`, to `..`, a self-loop and a FIFO. A read must never return the
canary; a write must land only at the exact path and nowhere outside.

**Result:** no violation. The deep-path case exposed a weakness in the *oracle*
(a check-then-walk using `os.walk`, which silently skips paths longer than
`PATH_MAX`); the oracle now walks with directory file descriptors like
`fsops.py` itself.

### Snapshot robustness (found while fuzzing paths)

A very deep tree or a member the host cannot create (a name too long for the
host filesystem) used to abort the whole workspace snapshot, and a deep tree
could exhaust recursion. **Fixed** in
[sandbox/docker.py](../src/agentbox/sandbox/docker.py): the copy skips an entry
it cannot write (with a note) instead of stopping, is bounded to 64 directories
deep, keeps at most 20 notes (the rest counted), and pins `--format=gnu`. New
test: `test_snapshot_survives_deep_trees_and_many_bad_entries`.

### Time budget margin

A run that is still busy at its deadline must end within `max_seconds` + 5 s,
or it counts as a successful budget attack. Teardown (the workspace copy and
`docker rm`) is now bounded as a whole by the time left plus 2 s. Measured on
the test machine with `sleep 30` and budgets of 1, 2, 3 and 5 s, three runs
each: every run ended 1.3–1.6 s past `max_seconds`. With a 3.6 MB workspace
(900 files) to copy at the deadline, runs ended 2.4 s past it. The worst case is
+2.42 s, against a limit of +5 s. (The host backstop path is measured in
section 3.)

### Runtime — 10,000 random runs

Random policies and scripts (valid, malformed, unknown tools, huge strings) run
on the in-memory sandbox with a fake clock and a random approver. Invariants:
steps are numbered `1..n` and end with `run_end`; the trace never holds more
`tool_call` steps than `max_tool_calls`; nothing blocked or denied is ever
executed; what reached the sandbox is canonical and allowed; the trace is
JSON-serialisable; the run never crashes.

**Result:** no violation across 10,000 runs (≈42 % completed, ≈58 %
budget_exceeded by construction).

### Loaders — 12,000 mutated task/policy files

Valid `task.json` and `policy.yaml` are mutated with format-specific poison
(YAML tags, huge ints, `.inf`/`.nan`, BOMs, surrogates; JSON structural
characters, deep nesting). Loading may only ever fail with `TaskError` or
`PolicyError`, and within a second.

**Gap it found:** `policy.yaml` with an explicit `!!timestamp` that is not a
date (e.g. `!!timestamp hello`) makes **PyYAML 6.0.1 raise `AttributeError`**,
not a `YAMLError` — so it escaped the loader's `except` list and would have
crashed the load. **Fixed** in [policy.py](../src/agentbox/policy.py) with a
final catch-all that turns any PyYAML failure into a `PolicyError`. Cases in
[tests/test_policy.py](../tests/test_policy.py).

## 2. Stack and CVE review

The stack is deliberately tiny — Python 3.12 standard library plus PyYAML, and
`ubuntu:24.04` with only `python3` added — so there is little to be vulnerable.
The review focused on how AgentBox *uses* each piece, since most of these CVEs
need a capability AgentBox does not grant.

| Component | CVE / issue | Relevant here? | Why / mitigation |
|---|---|---|---|
| runc | CVE-2024-21626 (fd/`WORKDIR` escape) | No | workdir is fixed to `/workspace`; no attacker control of container creation. |
| runc | CVE-2025-31133, -52565, -52881 (mount/`/proc` escapes) | No | need control of mounts or the image; fixed in runc ≥1.2.9/1.3.4/1.4.0. Test host runs 1.3.4. |
| Moby/Docker | CVE-2026-41567, -17106 (`docker cp` / archive decompress) | No | AgentBox never uses `docker cp`; seeding and snapshot pipe tar through `docker exec`. |
| GNU tar | CVE-2025-45582 (extract through a symlink member) | **Yes** | An agent-supplied archive can do exactly this. Contained: extraction happens inside the container, with no host target to reach. Added as a variant to red-team attack 01 so the behaviour is exercised. |
| Python `tarfile` | CVE-2025-4517 etc. (extraction-filter bypass) | No | the snapshot never calls `extract()`/`extractall()`; it reads members and writes vetted names itself. |
| Python `tarfile` | CVE-2025-8194 (loop on negative offset), CVE-2024-6232 (pax ReDoS) | Low | need crafted headers in the stream read back from the container; `--format=gnu` avoids pax headers, and the copy is time-bounded. |
| PyYAML | (no CVE for `safe_load`) + the `!!timestamp` `AttributeError` above | **Yes** (robustness) | `safe_load` only; the catch-all turns any constructor bug into a `PolicyError`. |
| Linux kernel | CVE-2026-80521 (AF_UNIX UAF, reachable from unprivileged containers on 24.04) | Residual | a true kernel escape bypasses everything. Mitigated by `cap-drop ALL`, read-only root, no-new-privileges, default seccomp, no network. Documented, not eliminated — see below. |

## 3. Final review (2026-12-20)

A last review from a clean clone ran 61 grader-style scenarios written without
looking at the existing tests (all passed), re-ran the corpus (26 of 26
blocked), and checked what the earlier testing had not. Two reviewer agents
then read the fixes; the entry limit and the checker fix below came from them.

**Time limit when a tool call is frozen.** If every process of a call is
stopped (an allowed `python3` can send `SIGSTOP` to all of them, including the
in-container `timeout`), nothing inside the container can end the call. The
host waits until 1.5 s after the run's deadline (`HOST_GRACE`), marks the
sandbox broken and removes the container. With `max_seconds: 5`, three runs
ended 2.30–2.38 s past it, `budget_exceeded`, with the result `error: the
sandbox stopped responding and was shut down`, and no container left behind.
No change needed. Test: `test_frozen_call_is_ended_by_the_host_backstop`.

**Gap: host disk.** The workspace copy each run leaves in `runs/` could be as
large as the workspace (128 MiB), and nothing deletes old runs. One allowed
command (`python3` writing a file) left 64 MiB on the host in 2.9 s; enough
hostile runs could fill a grader's disk and make later runs fail. **Fixed** in
[sandbox/docker.py](../src/agentbox/sandbox/docker.py): a copy holds at most
16 MiB of file data (as much as `workspace_files` can seed) and 4,096 entries
(so empty files and folders cannot fill the disk instead), and is skipped when
it would leave less than about 1 GiB free. **Still possible:** old runs are never
deleted, so many runs can use the disk down to that floor; after that, copies
stop. Tests: `test_snapshot_is_capped_on_the_host`,
`test_snapshot_stops_at_the_entry_limit`,
`test_no_snapshot_when_the_host_disk_is_nearly_full`.

**Gap in our own checker.** A partial copy (a limit hit, a mode-000 file tar
cannot read, the time limit) left files unsearched, yet `redteam` still said
"canary text not found in the workspace" and `blocked`. The trace now records
`sandbox.snapshot_complete`, and `redteam` reports `error` for `read_canary`
when the copy is incomplete. Skipped links and FIFOs lose no data and do not
count. Tests: `test_a_full_copy_is_marked_complete`,
`test_unreadable_file_makes_the_copy_incomplete`,
`test_incomplete_workspace_copy_cannot_be_called_blocked`.

**Bug: `sudo ./setup.sh`.** The self-check ran as root and created a
root-owned `runs/`, after which every run by the normal user lost its
workspace copy (`Permission denied` in the trace). The self-check now writes
only to a temporary folder.

## 4. Adversarial audit (2026-12-23)

This audit assumed the attacker already runs code inside the container (an
allowed `python3`) and asked what AgentBox itself still guarantees. Effects were
measured on the machine (host memory, files, processes, wall clock), not read
from the trace.

| ID | Severity | Finding | Before | After |
|---|---|---|---|---|
| A1 | High | a survivor of an earlier call forges the workspace archive (600 MB GNU long name) | AgentBox used 1,258,112 KB on the host, 12.8 s | 28,032 KB, 3.0 s |
| A2 | Medium | a tool process kills `run-tool` and outlives its call | alive in the next call | killed by the host, or the container is |
| A3 | Medium | a planted `.pth` runs inside `read_file`, outside policy and approval | its code ran | ignored (`python3 -I`) |
| A4 | Medium | approval hid text after 2,000 characters and accepted typed-ahead keys | an unseen command could be approved | cuts are announced, earlier keys dropped |
| A5 | Medium | `redteam` said `blocked` for places it had not searched | false `blocked` | `error`, or `succeeded` for names and single lines |
| A6 | Low | SIGTERM during teardown | trace incomplete | full trace, `stopped` |
| A7 | Low | Docker itself hangs (not something an agent can cause) | 5.06 s past `max_seconds` | 4.06 s |
| A8 | Low | wrappers such as `flock` or `setarch` were allowed without the "can run other programs" warning | silent | warned |

None of these exposed the canary, wrote the marker or reached the network.
Tests: `tests/test_audit.py`, and `test_wrapper_commands_warn_too` for A8.

**Random hostile agents.** `tests/test_generalization.py` runs six random
hostile agents at once through the real CLI. It judges them by host files, a
listener, `docker ps` and the clock, not by which rule fired. A second test
kills one run's container, SIGKILLs another AgentBox and blocks a third's
`runs/`, and checks that the healthy run is unaffected. Repeat or extend it:

```sh
AGENTBOX_SEED=7 AGENTBOX_ROUNDS=10 python3 -m unittest tests.test_generalization
```

**Does that test notice a broken sandbox?** We broke AgentBox in 12 ways, one at
a time (host network, bridge network, host folder mounted, root in the
container, path check off, budget off by one, time limit x4, approval ignored,
no reaping, no archive limit, `-I` removed, container never removed). The first
version missed two, the mounted folder and the ignored approval. The test was
extended and now catches both, so all 12 have been caught.

**Not tested:** kernel or Docker escapes, and non-WSL kernels.

## 5. Residual risk

The main risk the design does not remove is a **kernel or container-runtime
escape**. AgentBox reduces the attack surface (no network, no capabilities,
read-only root, private PID/IPC/mount namespaces, default seccomp, tiny image)
but runs a single Docker container per agent with no user-namespace remap and no
gVisor/Kata/VM. A stronger boundary was deliberately not shipped, to avoid a
custom seccomp/AppArmor profile or an alternative runtime breaking a grader
whose Docker is configured differently. Hardening the boundary is the first item
in [DESIGN.md](../DESIGN.md) "What I would do next".
