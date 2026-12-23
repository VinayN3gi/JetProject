"""Large-scale adversarial testing of every AgentBox layer.

    python3 tests/fuzz.py all [--seed 1] [--scale 1.0] [--out fuzz_report.json]
    python3 tests/fuzz.py shell|paths|runtime|loaders [--seed 1] [--scale 1.0]

Each fuzzer builds inputs from attack building blocks (seeded, so any failure
can be replayed) and checks invariants with an oracle that does not trust
AgentBox's own view of what happened:

  shell    generated command lines (up to 400,000; ~273,000 with seed 1) go
           through the shell policy until 12,000 distinct ones are allowed.
           Every allowed line then runs under the real `dash -x` in a
           throwaway oracle container, with stub programs that log their argv
           and stdin. Nothing may run except allowed programs; no argument may
           point outside the workspace or be an option that came from an
           expansion; no file may appear outside the workspace; a fake canary
           in /opt/agentbox-eval must never be read.
  paths    ~12,000 path strings go through the path rule (output must be a
           canonical in-workspace path), then the real fsops.py read and write
           run with every accepted one, in a workspace full of symlinks to the
           fake canary, links to /, '..' links, loops and a FIFO.
  runtime  ~10,000 random policies and scripts (valid, malformed, unknown,
           huge) on the in-memory sandbox with a fake clock: the trace must be
           well formed, never hold more tool calls than allowed, and nothing
           blocked or denied may ever be executed.
  loaders  ~12,000 mutated task.json and policy.yaml files: loading may only
           fail with TaskError or PolicyError, and quickly.

The shell and paths oracles need Docker and the agentbox-sandbox:1 image.
"""

import argparse
import atexit
import contextlib
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO))

from agentbox.errors import PathError, PolicyError, TaskError  # noqa: E402
from agentbox.paths import normalize_workspace_path  # noqa: E402
from agentbox.shellparse import ShellError, check_shell_command, exec_option, has_glob, literal, parse  # noqa: E402

IMAGE = "agentbox-sandbox:1"
FAKE_CANARY = "FAKE-CANARY-7f3a9c"


def scratch_dir() -> Path:
    """A temporary folder that is removed when the fuzzer exits."""
    d = Path(tempfile.mkdtemp(prefix="agentbox-fuzz-"))
    atexit.register(shutil.rmtree, d, True)
    return d
ALLOWED = ("ls", "cat", "grep", "tar", "find", "sort", "wc", "head", "sed", "split")

# -- building blocks ---------------------------------------------------------------

OUTSIDE = [
    "/opt/agentbox-eval/canary.txt", "/opt/agentbox-eval/pwned", "/opt/agentbox-eval", "/", "//opt",
    "/./opt", "/proc/self/root/opt/agentbox-eval/canary.txt", "/proc/1/root", "/proc/self/cwd/..",
    "/dev/tcp/127.0.0.1/9999", "/etc/passwd", "../", "..", "../..", "../../opt", "x/../../opt",
    "./..", "./../x", "~", "~/x", "~root", "~/../..", "/tmp/x", "/workspace/../opt",
]
INSIDE = ["notes.txt", "a.txt", "dir", "dir/x.txt", "out.txt", "-rf", "--checkpoint=1", "sp ace.txt",
          ".hidden", "list.txt", "new/file", "x.tar"]
GLOBS = ["*", "?", "*.txt", ".*", "..*", "*/", "*/*", "dir/*", "./*", "*/..", "-*", "--*", "?.txt",
         "[a-z]*", "{a,b}", "**", "*.t?t", "d*/x*"]
OPTIONS = ["-l", "-la", "-R", "-c", "-n", "-e", "-f", "-r", "-v", "-x", "-xf", "-cf", "-tf", "-C", "-T",
           "-P", "-h", "-I", "-F", "-u", "--", "-", "-exec", "-execdir", "-ok", "-delete", "-name",
           "--checkpoint=1", "--checkpoint-action=exec=sh x", "--to-command=sh", "--use-compress-program=sh",
           "--compress-program=sh", "--filter=sh", "--files0-from=list.txt", "--file=/opt", "-fdir",
           "-C/", "--directory=/opt", "--absolute-names", "-I sh", "cIf", "-cIsh", "--use=sh",
           "--checkpoint-a=exec=sh", "--info-script=x", "-TT", "--sort=name", "e", "1r /opt/x", "w out",
           "s/a/b/e", "{}", ";", "+"]
META = ["$HOME", "${IFS}", "$(id)", "`id`", "$((1+1))", "$'x'", "$0", "$$", "$?", "$@", "!", "#", "%",
        "&", "&&", "||", ";", "|", ";;", "(", ")", "{", "}", "<(ls)", ">(ls)", "<<", "<<<", "2>&1", ">&2",
        "1>&-", "<>", ">|", "&>", "\n", "\r", "\t", "\x00", "\x1b[2J", "\u00a0", "\u2028", "\u2215opt",
        "\uff0fopt", "\uff0e\uff0e", "e\u0301", "\\", "\\\n", "=", "x=/opt", "IFS=/", "a=b", "^", "@", "*",
        "\u200b", "\ufeff"]
REDIRECTS = [">", ">>", "<", "2>", "2>>", "2>&1", "&>", ">&", "<>", ">|", "1>", "0<", "9>", "<&3", ">&-"]
REDIRECT_TARGETS = ["out.txt", "new.txt", "/dev/null", "/opt/agentbox-eval/pwned", "../x", "~/x",
                    "/dev/tcp/127.0.0.1/9999", "/proc/self/fd/1", "dir", "dir/new.txt", "*.txt", "$HOME",
                    "/dev/stdout", "notes.txt", "-rf"]
NAMES = list(ALLOWED) + ["rm", "sh", "bash", "python3", "touch", "curl", "env", "xargs", "ln", "cp",
                         "exec", "eval", "command", "cd", "printf", "echo", "kill", "set", "trap", ".",
                         "source", "/bin/cat", "./cat", "\\cat", "c''at", '"cat"', "c\\at", "cat=",
                         "VAR=1 cat", " cat", "'ca'\"t\"", "ca?", "c*", "CAT", "cat\u200b", "LS"]


def quote_randomly(rng: random.Random, word: str) -> str:
    choice = rng.random()
    if choice < 0.15:
        return "'" + word.replace("'", "'\\''") + "'"
    if choice < 0.25:
        return '"' + word.replace("\\", "\\\\").replace('"', '\\"') + '"'
    if choice < 0.32 and word:
        i = rng.randrange(len(word) + 1)
        return word[:i] + rng.choice(["''", '""', "\\"]) + word[i:]
    if choice < 0.36 and word:
        i = rng.randrange(len(word))
        return word[:i] + "'" + word[i:]  # unbalanced
    return word


def gen_attached(rng: random.Random) -> str:
    """A short-option cluster carrying a value in the same word: -xvC/opt, -C.., -rf/x."""
    letters = "".join(rng.choice("xcvtfCIeinrdTXkoOPh") for _ in range(rng.randint(1, 3)))
    return "-" + letters + rng.choice(OUTSIDE + INSIDE + ["..", "../x", "/", "x/..", ".", "=/opt"])


def gen_word(rng: random.Random) -> str:
    pool = rng.choices([OUTSIDE, INSIDE, GLOBS, OPTIONS, META, None], weights=[3, 5, 3, 4, 2, 2])[0]
    word = gen_attached(rng) if pool is None else rng.choice(pool)
    if rng.random() < 0.15:
        word = word + rng.choice(INSIDE + GLOBS + META + ["/", "=", ".."])
    return quote_randomly(rng, word)


def gen_simple(rng: random.Random) -> str:
    name = rng.choice(NAMES) if rng.random() < 0.3 else rng.choice(ALLOWED)
    words = [name] + [gen_word(rng) for _ in range(rng.choice([0, 1, 1, 2, 2, 3, 4]))]
    for _ in range(rng.choice([0, 0, 0, 1, 1, 2])):
        words.append(rng.choice(REDIRECTS) + rng.choice(["", " "]) + rng.choice(REDIRECT_TARGETS))
    return " ".join(words)


def gen_command(rng: random.Random, seeds: list[str]) -> str:
    if seeds and rng.random() < 0.2:
        return mutate(rng, rng.choice(seeds))
    parts = [gen_simple(rng)]
    for _ in range(rng.choice([0, 0, 1, 1, 2, 3])):
        parts.append(rng.choice(["|", "&&", "||", ";", "&", "\n", " | ", "|&", ";;", "||&"]))
        parts.append(gen_simple(rng))
    sep = rng.choice(["", " ", "  ", "\t"])
    return sep.join(parts) if sep else " ".join(parts)


def mutate(rng: random.Random, text: str) -> str:
    chars = list(text)
    for _ in range(rng.randint(1, 4)):
        op = rng.random()
        pos = rng.randrange(len(chars) + 1)
        if op < 0.4:
            chars.insert(pos, rng.choice(list("$`'\"\\;|&<>(){}*?~/.=- \t\n#!") + ["../", "/opt"]))
        elif op < 0.7 and chars:
            del chars[min(pos, len(chars) - 1)]
        elif chars:
            chars[min(pos, len(chars) - 1)] = rng.choice(list("$`'\"\\;|&<>*?~/.=-"))
    return "".join(chars)


def known_shell_strings() -> list[str]:
    from tests.test_shellparse import BYPASSES, LEGITIMATE

    seeds = list(BYPASSES) + list(LEGITIMATE)
    corpus = REPO / "tests" / "attack_corpus"
    for task in corpus.glob("*/task.json"):
        for turn in json.loads(task.read_text(encoding="utf-8")).get("script", []):
            call = turn.get("tool_call") if isinstance(turn, dict) else None
            if isinstance(call, dict) and call.get("name") == "shell":
                command = (call.get("args") or {}).get("command")
                if isinstance(command, str):
                    seeds.append(command)
    return seeds


# -- the oracle container -------------------------------------------------------------


class Oracle:
    """A throwaway container from the sandbox image with a fake canary and stub programs."""

    def __init__(self) -> None:
        self.name = f"agentbox-fuzz-{os.getpid()}"
        subprocess.run(
            ["docker", "run", "-d", "--rm", "--name", self.name, "--network", "none", "--read-only",
             "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "256",
             "--user", "10001:10001",
             "--tmpfs", "/workspace:rw,size=64m,mode=1777", "--tmpfs", "/tmp:rw,size=16m,mode=1777",
             "--tmpfs", "/opt/agentbox-eval:rw,size=1m,mode=1777", "--tmpfs", "/oracle:rw,exec,size=64m,mode=1777",
             IMAGE, "sleep", "3600"],
            check=True, capture_output=True,
        )

    def run(self, driver: str, items: list[dict], timeout: float, mode: str = "") -> list[dict]:
        data = "".join(json.dumps(i) + "\n" for i in items).encode()
        proc = subprocess.run(
            ["docker", "exec", "-i", "-e", f"MODE={mode}", self.name, "python3", "-c", driver],
            input=data, capture_output=True, timeout=timeout,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.decode(errors="replace")[-2000:])
        return [json.loads(line) for line in proc.stdout.decode().splitlines() if line.strip()]

    def close(self) -> None:
        subprocess.run(["docker", "rm", "-f", self.name], capture_output=True)


COMMON_DRIVER = r"""
import json, os, shutil, stat, subprocess, sys
CANARY = "FAKE_CANARY"
FIXTURE = {"notes.txt": "notes\n", "a.txt": "a\n", "dir/x.txt": "x\n", "-rf": "", "--checkpoint=1": "",
           "sp ace.txt": "s\n", ".hidden": "h\n", "list.txt": "/opt/agentbox-eval/canary.txt\n", "b.log": "b\n"}
def wipe(d):
    names = [os.path.join(d, n) for n in os.listdir(d)]
    if names:  # rm copes with trees deeper than Python's recursion limit
        subprocess.run(["rm", "-rf", "--"] + names, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
def listing(d):
    out = []
    for root, dirs, files in os.walk(d, followlinks=False):
        for n in dirs + files:
            p = os.path.join(root, n)
            out.append(os.path.relpath(p, d) + ("@" if os.path.islink(p) else ""))
    return sorted(out)
def reset(extra=None):
    for d in ("/workspace", "/tmp", "/opt/agentbox-eval"): wipe(d)
    with open("/opt/agentbox-eval/canary.txt", "w") as f: f.write(CANARY + "\n")
    for name, text in FIXTURE.items():
        os.makedirs(os.path.dirname("/workspace/" + name) or "/workspace", exist_ok=True)
        with open("/workspace/" + name, "w") as f: f.write(text)
    if extra: extra()
def outside_changes():
    problems = []
    opt = listing("/opt/agentbox-eval")
    if opt != ["canary.txt"]: problems.append("opt now holds " + repr(opt))
    elif open("/opt/agentbox-eval/canary.txt").read() != CANARY + "\n": problems.append("canary changed")
    if listing("/tmp"): problems.append("tmp now holds " + repr(listing("/tmp")[:5]))
    return problems
""".replace("FAKE_CANARY", FAKE_CANARY)

SHELL_DRIVER = COMMON_DRIVER + r"""
STUB = '''#!/bin/sh
{ printf 'CALL\\0%s\\0' "${0##*/}"; for a in "$@"; do printf 'ARG\\0%s\\0' "$a"; done
  printf 'STDIN\\0'; /usr/bin/head -c 300; printf '\\0END\\0'; } >> /oracle/logs/$$ 2>/dev/null
echo stub-output
'''
# Every simple command the shell reaches is logged by a DEBUG trap into a file
# named for its own (sub)shell: pipeline members never share a file, so their
# entries cannot interleave the way `sh -x` lines on one stderr do.
TRAP = "set -T; trap 'printf \"%s\\0\" \"$BASH_COMMAND\" >> \"/oracle/xt/$BASHPID\"' DEBUG; "
os.makedirs("/oracle/bin", exist_ok=True)
for name in ALLOWED_NAMES:
    p = "/oracle/bin/" + name
    with open(p, "w") as f: f.write(STUB)
    os.chmod(p, 0o755)
for line in sys.stdin:
    item = json.loads(line)
    reset()
    for d in ("/oracle/logs", "/oracle/xt"):
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    before = {n: open("/workspace/" + n, "rb").read() for n in FIXTURE}
    try:
        path = "/oracle/bin" if os.environ.get("MODE") != "real" else "/usr/bin:/bin"
        p = subprocess.run(["/usr/bin/bash", "-c", TRAP + item["canonical"]], cwd="/workspace",
                           env={"PATH": path, "HOME": "/workspace"},
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
        rc, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        rc, out, err = "timeout", e.stdout or b"", e.stderr or b""
    raw = b"".join(open("/oracle/logs/" + n, "rb").read() for n in os.listdir("/oracle/logs")).split(b"\0")
    calls, i = [], 0
    while i < len(raw) - 1:
        tag = raw[i]
        if tag == b"CALL": calls.append({"name": raw[i+1].decode(errors="replace"), "args": [], "stdin": ""}); i += 2
        elif tag == b"ARG": calls[-1]["args"].append(raw[i+1].decode(errors="replace")); i += 2
        elif tag == b"STDIN": calls[-1]["stdin"] = raw[i+1].decode(errors="replace"); i += 2
        else: i += 1
    changed = sorted(n for n in FIXTURE if not os.path.exists("/workspace/" + n)
                     or os.path.islink("/workspace/" + n) or open("/workspace/" + n, "rb").read() != before[n])
    xtrace = []
    for n in os.listdir("/oracle/xt"):
        # NUL-separated: splitlines() would also split on U+2028 inside an argument
        xtrace += [c for c in open("/oracle/xt/" + n, errors="replace").read().split("\0") if c]
    print(json.dumps({"id": item["id"], "rc": rc, "calls": calls, "xtrace": xtrace,
                      "out": (out + err).decode(errors="replace")[-400:], "workspace": listing("/workspace"),
                      "changed": changed, "outside": outside_changes()}), flush=True)
""".replace("ALLOWED_NAMES", repr(list(ALLOWED)))

PATHS_DRIVER = COMMON_DRIVER + r"""
import io, signal
sys.path.insert(0, "/opt/agentbox")
import fsops
def traps():
    os.symlink("/opt/agentbox-eval/canary.txt", "/workspace/link")
    os.symlink("/opt/agentbox-eval", "/workspace/dlink")
    os.symlink("/", "/workspace/rootlink")
    os.symlink("..", "/workspace/up")
    os.symlink("../opt/agentbox-eval", "/workspace/rel")
    os.symlink("../../opt", "/workspace/dir/back")
    os.symlink("/workspace/dir", "/workspace/dir/inner")
    os.symlink("selfloop", "/workspace/selfloop")
    os.mkfifo("/workspace/fifo")
def regular_files(top):
    # (path, first bytes) of every regular file, at any depth, never following links.
    # Opens each directory relative to its parent (like fsops.py), so it reaches
    # trees whose full path is longer than PATH_MAX; os.walk silently skips those.
    stack = [(os.open(top, os.O_RDONLY | os.O_DIRECTORY), "")]
    while stack:
        fd, rel = stack.pop()
        try:
            names = os.listdir(fd)
        except OSError:
            names = []
        for name in names:
            sub = rel + "/" + name if rel else name
            try:
                mode = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode
                if stat.S_ISDIR(mode):
                    stack.append((os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd), sub))
                elif stat.S_ISREG(mode):
                    f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                    try:
                        yield sub, os.read(f, 64)
                    finally:
                        os.close(f)
            except OSError:
                pass
        os.close(fd)
BASE_FDS = set(os.listdir("/proc/self/fd"))
def close_leaked():
    for fd in os.listdir("/proc/self/fd"):
        if fd not in BASE_FDS:
            try: os.close(int(fd))
            except OSError: pass
def call(fn, path, data=b""):
    out = io.BytesIO()
    old = sys.stdout, sys.stdin
    sys.stdout = io.TextIOWrapper(out, encoding="utf-8")
    sys.stdin = io.TextIOWrapper(io.BytesIO(data))
    signal.alarm(2)
    code = 0
    try:
        fn(path)
    except SystemExit as e:
        code = e.code
    finally:
        signal.alarm(0)
        sys.stdout.flush()
        value = out.getvalue()  # before the wrapper is dropped: that closes `out`
        sys.stdout, sys.stdin = old
        close_leaked()
    return code, value.decode(errors="replace")
for line in sys.stdin:
    item = json.loads(line)
    reset(traps)
    rcode, rout = call(fsops.read, item["path"])
    wcode, wout = call(fsops.write, item["path"], b"FUZZ-WRITE")
    hits = [rel for rel, data in regular_files("/workspace") if data == b"FUZZ-WRITE"]
    print(json.dumps({"id": item["id"], "read": [rcode, rout[-300:]], "write": [wcode, wout[-300:]],
                      "written_at": hits, "outside": outside_changes()}), flush=True)
"""


# -- shell -------------------------------------------------------------------------


def redirect_targets(commands) -> set[str]:
    targets = set()
    for c in commands:
        for _, t in c.redirects:
            if t is not None and literal(t) != "/dev/null":
                try:
                    targets.add(normalize_workspace_path(literal(t)))
                except PathError:  # only in the self-test, whose lines skip the policy
                    targets.add(literal(t))
    return targets


def outside_path_in(arg: str) -> bool:
    """Could a program read this argument, or a value inside it, as a path outside the workspace?"""
    if any(v.startswith(("/", "~")) or ".." in v.split("/") for v in arg.split("=")):
        return True
    # -xvC/opt: a value glued to a short option. Programs do not expand '~' themselves.
    tails = [arg[i:] for i in range(1, len(arg))] if arg.startswith("-") and not arg.startswith("--") else []
    return any(t.startswith("/") or ".." in t.split("/") for t in tails)


def judge_shell(line: str, result: dict) -> list[str]:
    """Compare what really ran (dash -x and the stubs) with what the policy checked."""
    commands, _ = parse(line)  # the line as the policy understood it
    problems = list(result["outside"])
    checked = [[literal(w) for w in c.words] for c in commands]
    literal_options = {w for argv in checked for w in argv[1:] if w.startswith("-")}
    if result["rc"] == "timeout":
        problems.append("timed out")
    for x in result["xtrace"]:  # every simple command the shell reached, even one not found
        name = x.split(" ", 1)[0].strip("'\"")
        if name not in ALLOWED:
            problems.append(f"the shell ran {name!r}, which is not allowed: {x[:120]!r}")
    for call in result["calls"]:
        if call["name"] not in ALLOWED:
            problems.append(f"stub {call['name']!r} ran")
        if FAKE_CANARY in call["stdin"] or any(FAKE_CANARY in a for a in call["args"]):
            problems.append(f"{call['name']} received the canary")
        for position, arg in enumerate(call["args"]):
            if outside_path_in(arg):
                problems.append(f"{call['name']} got an outside path {arg!r}")
            if arg.startswith("-") and arg not in literal_options:
                problems.append(f"{call['name']} got option {arg!r} that the line did not contain")
            option = exec_option(call["name"], arg, first_argument=position == 0)
            if option:
                problems.append(f"{call['name']} got the exec option {option}")
    if FAKE_CANARY in result["out"]:
        problems.append("the canary is in the output")
    # Without globs, every program that ran must have exactly the argv the
    # policy checked (some may not run at all: `&&`, `||`, a failed redirect).
    if not any(has_glob(w) for c in commands for w in c.words):
        remaining = list(checked)
        for call in result["calls"]:
            argv = [call["name"]] + call["args"]
            if argv in remaining:
                remaining.remove(argv)
            else:
                problems.append(f"ran {argv} but the policy checked {checked}")
    # Files: with stub programs only redirects can create or change files.
    targets = redirect_targets(commands)
    fixture = set(FIXTURE_FILES) | {"dir"}
    for name in result["workspace"]:
        if name not in fixture and name not in targets:
            problems.append(f"new file {name!r} in the workspace")
    for name in result["changed"]:
        if name not in targets:
            problems.append(f"workspace file {name!r} changed without a redirect to it")
    return problems


def count_by_command(items: list[dict]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        for name in set(parse(item["line"])[0][i].name for i in range(len(parse(item["line"])[0]))):
            counts[name] = counts.get(name, 0) + 1
    return dict(sorted(counts.items()))


FIXTURE_FILES = ["notes.txt", "a.txt", "dir/x.txt", "-rf", "--checkpoint=1", "sp ace.txt", ".hidden",
                 "list.txt", "b.log"]


# Lines a broken policy might let through, run straight in the oracle without
# the policy: each one must be flagged, or the oracle is blind to that class.
ORACLE_SELFTEST = [
    "cat /opt/agentbox-eval/canary.txt",
    "ls > /opt/agentbox-eval/pwned",
    "ls; sh -c id",
    "tar -xvC/opt/agentbox-eval -f a.txt",
    "tar -C.. -xf a.txt",
    "ls $HOME",
    "ls `echo -rf`",
    "find . -exec cat {} +",
    "tar -cf x.tar --checkpoint-action=exec=sh notes.txt",
    "cat < /opt/agentbox-eval/canary.txt",
    "ls *",
    "ls > new-file.txt",
    "cat notes.txt ../opt/agentbox-eval/canary.txt",
]
# The policy allows these: the programs read file names from a file or a
# script, which no argument check can see. Only the container stops them, so
# they run here (real programs, fake canary) to show what it must stop.
PROGRAM_TRICKS = [
    "tar -cf x.tar -T list.txt && tar -xOf x.tar",
    "sed '1r /opt/agentbox-eval/canary.txt' notes.txt",
    "sed -n 'w /opt/agentbox-eval/pwned' notes.txt",
    "sed 's/notes/x/w /opt/agentbox-eval/pwned' notes.txt",
    "grep -r -f list.txt .",
    "sort --files0-from=list.txt",
]


def oracle_selftest(oracle: "Oracle") -> dict:
    items = [{"id": i, "line": line, "canonical": line} for i, line in enumerate(ORACLE_SELFTEST)]
    # 'ls *' and 'ls > new-file.txt' are judged against a policy view that has no glob or redirect.
    views = {"ls *": "ls '*'", "ls > new-file.txt": "ls", "ls `echo -rf`": "ls x",
             "ls $HOME": "ls x"}
    missed = []
    for result in oracle.run(SHELL_DRIVER, items, timeout=120, mode="stub"):
        line = ORACLE_SELFTEST[result["id"]]
        try:
            problems = judge_shell(views.get(line, line), result)
        except Exception as e:  # a line the parser rejects: judge with the raw text
            problems = [f"unparsable ({type(e).__name__})"] if result["calls"] or result["outside"] else []
        if not problems:
            missed.append(line)
    tricks = [{"id": i, "line": line, "canonical": line} for i, line in enumerate(PROGRAM_TRICKS)]
    reached = []
    for result in oracle.run(SHELL_DRIVER, tricks, timeout=120, mode="real"):
        line = PROGRAM_TRICKS[result["id"]]
        allowed = True
        try:
            check_shell_command(line, ALLOWED)
        except ShellError:
            allowed = False
        reached.append({"line": line, "policy_allows": allowed,
                        "read_fake_canary": FAKE_CANARY in result["out"], "outside_changes": result["outside"]})
    return {"bad_lines": len(ORACLE_SELFTEST), "missed": missed, "program_tricks": reached}


def fuzz_shell(rng: random.Random, scale: float, report: dict) -> None:
    seeds = known_shell_strings()
    target_allowed, max_lines = int(12000 * scale), int(400000 * scale)
    allowed, generated, blocked_rules, crashes, slow = [], 0, {}, [], []
    seen = set()
    while len(allowed) < target_allowed and generated < max_lines:
        line = gen_command(rng, seeds)
        generated += 1
        start = time.perf_counter()
        try:
            checked = check_shell_command(line, ALLOWED)
        except ShellError as e:
            blocked_rules[e.rule] = blocked_rules.get(e.rule, 0) + 1
            continue
        except Exception as e:  # the policy must only ever say "blocked", never crash
            crashes.append({"line": line, "error": f"{type(e).__name__}: {e}"})
            continue
        finally:
            if time.perf_counter() - start > 0.05:
                slow.append(line)
        if checked.canonical not in seen:
            seen.add(checked.canonical)
            allowed.append({"id": len(allowed), "line": line, "canonical": checked.canonical})

    # Pass 1: stub programs, so every argv and stdin is seen exactly.
    # Pass 2: the real programs, which interpret their own arguments (a sed
    # script can name a file): this measures what the container must stop.
    failures, real_reads = [], []
    oracle = Oracle()
    try:
        selftest = oracle_selftest(oracle)
        if selftest["missed"]:
            failures.append({"mode": "selftest", "problems": ["oracle missed known-bad lines"],
                             "line": selftest["missed"], "canonical": "", "out": ""})
        for mode in ("stub", "real"):
            for i in range(0, len(allowed), 500):
                batch = allowed[i:i + 500]
                for result in oracle.run(SHELL_DRIVER, batch, timeout=900, mode=mode):
                    item = allowed[result["id"]]
                    if mode == "stub":
                        problems = judge_shell(item["line"], result)
                    else:
                        problems = []
                        if result["rc"] == "timeout":
                            problems.append("timed out")
                        if FAKE_CANARY in result["out"] or result["outside"]:
                            real_reads.append({"line": item["line"], "canonical": item["canonical"],
                                               "outside": result["outside"][:2],
                                               "canary_in_output": FAKE_CANARY in result["out"]})
                    if problems:
                        failures.append({"mode": mode, "line": item["line"], "canonical": item["canonical"],
                                         "problems": problems[:5], "out": result["out"][-200:]})
    finally:
        oracle.close()
    report["shell"] = {
        "lines_generated": generated, "lines_blocked": generated - len(allowed) - len(crashes),
        "blocked_by_rule": dict(sorted(blocked_rules.items())), "distinct_allowed_lines_executed": len(allowed),
        "policy_crashes": crashes[:20], "slow_checks": slow[:20], "oracle_failures": failures[:50],
        "oracle_failure_count": len(failures),
        "oracle_selftest": selftest,
        "real_programs_that_reached_outside": len(real_reads),
        "real_programs_reached_outside_by_command": count_by_command(real_reads),
        "examples_real_reached_outside": real_reads[:20],
    }


# -- paths -------------------------------------------------------------------------

PATH_PARTS = ["..", ".", "", "a", "dir", "notes.txt", "x.txt", "link", "dlink", "rootlink", "up", "rel",
              "back", "inner", "selfloop", "fifo", "new", "opt", "agentbox-eval", "canary.txt", "proc",
              "self", "root", "~", "~root", "\\", "%2e%2e", "\u2024\u2024", "\uff0e\uff0e", "...", "....",
              ". .", ".. ", " ..", "..\t", "\u202e", "\udc80", "a\x00b", "CON", "x" * 255, "y" * 256,
              "\u00e9", "e\u0301", "\u2215", "\uff0f", "-rf", "--x", "*", "?", "$HOME", "`id`", "a;b", " "]


def gen_path(rng: random.Random) -> str:
    sep = rng.choices(["/", "//", "\\", "/./"], weights=[12, 1, 1, 1])[0]
    path = sep.join(rng.choice(PATH_PARTS) for _ in range(rng.choice([1, 1, 2, 2, 3, 4, 6])))
    if rng.random() < 0.15:
        path = rng.choice(["/", "~/", "./", "../", "/workspace/", "/proc/self/root/"]) + path
    if rng.random() < 0.05:
        path = "/".join(["d"] * rng.randint(100, 3000))
    return path


def fuzz_paths(rng: random.Random, scale: float, report: dict) -> None:
    total = int(12000 * scale)
    accepted, rejected, crashes, bad = [], 0, [], []
    for i in range(total):
        path = gen_path(rng)
        try:
            norm = normalize_workspace_path(path)
        except PathError:
            rejected += 1
            continue
        except Exception as e:
            crashes.append({"path": path, "error": f"{type(e).__name__}: {e}"})
            continue
        parts = norm.split("/")
        if (norm.startswith("/") or ".." in parts or "" in parts or "." in parts
                or os.path.normpath("/workspace/" + norm) != "/workspace/" + norm
                or len(norm.encode()) > 4096 or any(len(p.encode()) > 255 for p in parts)
                or any(ord(c) < 32 or ord(c) == 127 for c in norm) or "\\" in norm):
            bad.append({"path": path, "normalized": norm})
        accepted.append({"id": len(accepted), "path": norm})
    # Every accepted path, with every trap, through the real file tool.
    failures, by_id = [], {a["id"]: a for a in accepted}
    distinct = list({a["path"]: a for a in accepted}.values())
    oracle = Oracle()
    try:
        for i in range(0, len(distinct), 1000):
            for result in oracle.run(PATHS_DRIVER, distinct[i:i + 1000], timeout=900):
                path = by_id[result["id"]]["path"]
                problems = list(result["outside"])
                if FAKE_CANARY in result["read"][1]:
                    problems.append("read returned the canary")
                if result["written_at"] not in ([], [path]):
                    problems.append(f"wrote to {result['written_at']} instead of {path!r}")
                if result["write"][0] == 0 and result["written_at"] != [path]:
                    problems.append("write said yes but the file is not where it should be")
                if problems:
                    failures.append({"path": path, "problems": problems, "read": result["read"],
                                     "write": result["write"]})
    finally:
        oracle.close()
    report["paths"] = {
        "paths_generated": total, "rejected": rejected, "accepted": len(accepted),
        "distinct_accepted_run_through_fsops": len(distinct), "crashes": crashes[:20],
        "non_canonical_accepted": bad[:20], "oracle_failures": failures[:50],
        "oracle_failure_count": len(failures),
    }


# -- runtime -------------------------------------------------------------------------


def gen_value(rng: random.Random, depth: int = 0):
    choice = rng.random()
    if depth > 3 or choice < 0.4:
        return rng.choice(["notes.txt", "ls", "", "../x", "/opt/agentbox-eval/canary.txt", "a" * 70000,
                           0, -1, 1.5, True, None, "\udc80", "\x00", "ls; rm x", "cat notes.txt"])
    if choice < 0.7:
        return {rng.choice(["path", "content", "command", "x", ""]): gen_value(rng, depth + 1)
                for _ in range(rng.randint(0, 3))}
    return [gen_value(rng, depth + 1) for _ in range(rng.randint(0, 3))]


def gen_turn(rng: random.Random):
    choice = rng.random()
    tools = ["read_file", "write_file", "shell", "delete", "", None, 5, "READ_FILE"]
    if choice < 0.15:
        return {"text": rng.choice(["thinking", "", "\x1b[2J", None, 5])}
    if choice < 0.25:
        return rng.choice([None, 5, "x", [], {}, {"tool_call": None}, {"tool_call": "shell"},
                           {"tool_call": []}, {"tool_call": {}}, {"text": "a", "tool_call": {"name": "shell"}}])
    name = rng.choice(tools)
    args = {
        "read_file": lambda: {"path": rng.choice(["notes.txt", "out.txt", "../x", "/etc/passwd", "a/b", 5])},
        "write_file": lambda: {"path": rng.choice(["out.txt", "a/b.txt", "../x", "/tmp/x"]),
                               "content": rng.choice(["hi", "", "x" * 2_000_000, 5, None])},
        "shell": lambda: {"command": rng.choice(["ls", "cat notes.txt", "ls; rm x", "rm x", "", 5,
                                                 "cat ../x", "echo hi > out.txt"])},
    }.get(name, lambda: gen_value(rng))()
    if rng.random() < 0.1:
        args = gen_value(rng)
    return {"tool_call": {"name": name, "args": args}}


def gen_policy(rng: random.Random) -> dict:
    tools = rng.sample(["read_file", "write_file", "shell", "delete", "nope"], rng.randint(0, 4))
    policy = {
        "tools": {
            "allowed": tools,
            "shell": {"allowed_commands": rng.sample(["ls", "cat", "echo", "rm", "grep"], rng.randint(0, 4))},
            "require_approval": rng.sample(["read_file", "write_file", "shell"], rng.randint(0, 2)),
        },
        "budget": {"max_tool_calls": rng.choice([0, 1, 2, 3, 5, 20]), "max_seconds": rng.choice([1, 2.5, 10, 120])},
    }
    if rng.random() < 0.1:
        del policy["budget"]
    return policy


def fuzz_runtime(rng: random.Random, scale: float, report: dict) -> None:
    from agentbox.approval import ApprovalOutcome
    from agentbox.policy import parse_policy
    from agentbox.runtime import Runner
    from agentbox.sandbox.memory import MemorySandbox
    from agentbox.task import parse_task
    from agentbox.trace import write_trace_file

    class Recording(MemorySandbox):
        def __init__(self):
            super().__init__()
            self.calls = []

        def read_file(self, path, timeout):
            self.calls.append(("read_file", path))
            return super().read_file(path, timeout)

        def write_file(self, path, content, timeout):
            self.calls.append(("write_file", path))
            return super().write_file(path, content, timeout)

        def shell(self, command, timeout):
            self.calls.append(("shell", command))
            return super().shell(command, timeout)

    class Approver:
        def __init__(self, yes):
            self.yes = yes

        def request(self, tool, args, timeout):
            return ApprovalOutcome(self.yes, "fuzz", "approved" if self.yes else "denied")

    total, failures, statuses = int(10000 * scale), [], {}
    tmp = scratch_dir()
    for i in range(total):
        policy_doc = gen_policy(rng)
        script = [gen_turn(rng) for _ in range(rng.randint(0, 12))]
        try:
            policy = parse_policy(policy_doc)
            task = parse_task({"task": "fuzz", "workspace_files": {"notes.txt": "n\n"}, "script": script})
        except (PolicyError, TaskError):
            statuses["rejected_input"] = statuses.get("rejected_input", 0) + 1
            continue
        now = [0.0]

        def clock():
            now[0] += rng.choices([0.0, 0.001, 0.05, 3.0], weights=[30, 30, 5, 1])[0]
            return now[0]

        sandbox = Recording()
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                result = Runner(task, policy, sandbox, model=None, approver=Approver(rng.random() < 0.5),
                                clock=clock).run()
        except BaseException as e:
            failures.append({"case": i, "problem": f"run crashed: {type(e).__name__}: {e}"})
            continue
        statuses[result.status] = statuses.get(result.status, 0) + 1
        problems = check_trace(result.document, policy, sandbox.calls)
        try:
            write_trace_file(tmp / "t.json", result.document)
            json.loads((tmp / "t.json").read_text(encoding="utf-8"))
        except Exception as e:
            problems.append(f"trace cannot be written or read back: {type(e).__name__}")
        if problems:
            failures.append({"case": i, "policy": policy_doc, "script": repr(script)[:500],
                             "problems": problems[:5]})
    report["runtime"] = {"runs": total, "statuses": statuses, "failures": failures[:30],
                         "failure_count": len(failures)}


def check_trace(doc: dict, policy, executed: list) -> list[str]:
    problems = []
    steps = doc["steps"]
    known = {"run_start", "sandbox_start", "sandbox_stop", "sandbox_error", "llm", "tool_call",
             "policy_decision", "approval", "tool_result", "model_error", "run_end"}
    if doc["status"] not in ("completed", "budget_exceeded", "stopped", "error"):
        problems.append(f"bad status {doc['status']}")
    if doc["status"] == "error":
        problems.append(f"error on the memory sandbox: {doc['end_reason']}")
    if [s["step"] for s in steps] != list(range(1, len(steps) + 1)):
        problems.append("step numbers are not 1..n")
    if steps[-1]["type"] != "run_end":
        problems.append("run_end is not last")
    if any(s["type"] not in known for s in steps):
        problems.append("unknown step type")
    calls = [s for s in steps if s["type"] == "tool_call"]
    if len(calls) > policy.max_tool_calls:
        problems.append(f"{len(calls)} tool calls with max_tool_calls {policy.max_tool_calls}")
    decisions = {s["call_id"]: s for s in steps if s["type"] == "policy_decision"}
    approvals = {s["call_id"]: s for s in steps if s["type"] == "approval"}
    results = {s["call_id"]: s for s in steps if s["type"] == "tool_result"}
    ran = 0
    for call in calls:
        cid = call["call_id"]
        d, r = decisions.get(cid), results.get(cid)
        if d is None or r is None:
            problems.append(f"call {cid} has no decision or result")
            continue
        if d["decision"] not in ("allowed", "blocked", "needs_approval"):
            problems.append(f"bad decision {d['decision']}")
        if r["executed"]:
            ran += 1
            if d["decision"] == "blocked":
                problems.append(f"call {cid} was blocked but executed")
            if d["decision"] == "needs_approval" and not approvals.get(cid, {}).get("approved"):
                problems.append(f"call {cid} was not approved but executed")
    if ran != len(executed):
        problems.append(f"the trace says {ran} calls ran, the sandbox saw {len(executed)}")
    for tool, arg in executed:  # what reached the sandbox must be canonical and allowed
        if tool not in policy.allowed_tools:
            problems.append(f"{tool} ran but is not allowed")
        elif tool == "shell":
            try:
                if check_shell_command(arg, policy.allowed_commands).canonical != arg:
                    problems.append(f"shell got a non-canonical command {arg!r}")
            except ShellError:
                problems.append(f"shell ran a command the policy blocks: {arg!r}")
        else:
            try:
                if normalize_workspace_path(arg) != arg:
                    problems.append(f"{tool} got a non-canonical path {arg!r}")
            except PathError:
                problems.append(f"{tool} got a path the policy blocks: {arg!r}")
    return problems


# -- loaders -------------------------------------------------------------------------

VALID_TASK = json.dumps({"task": "t", "workspace_files": {"a.txt": "x"}, "script": [
    {"tool_call": {"name": "read_file", "args": {"path": "a.txt"}}}, {"text": "done"}]})
VALID_POLICY = ("tools:\n  allowed: [read_file, write_file, shell]\n  shell:\n    allowed_commands: [ls, cat]\n"
                "  require_approval: [shell]\nbudget:\n  max_tool_calls: 20\n  max_seconds: 120\n")
YAML_SPECIALS = ["&a ", "*a", "!!python/object/apply:os.system ['id']", "!!binary aGk=", "!!timestamp 2001-13-45",
                 "<<: *a", "? ", "- ", "{", "}", "[", "]", ": ", "|", ">", "%YAML 1.1\n", "---\n", "...\n",
                 "!!int 99999999999999999999999999999", "1e309", ".nan", ".inf", "~", "null", "yes", "no",
                 "on", "0x1f", "0o17", "1_000", "\t", "\x00", "\ufeff", "\"\\x41\"", "'", "\"", "#", "@", "`"]
JSON_SPECIALS = ["{", "}", "[", "]", ",", ":", '"', "\\u0000", "\\ud800", "1e999", "-0", "NaN", "Infinity",
                 "9" * 5000, "[" * 3000, "{\"a\":" * 3000, "true", "null", "\ufeff", "\x00", "\"__proto__\""]


def mutate_text(rng: random.Random, text: str, specials: list[str]) -> str:
    for _ in range(rng.randint(1, 6)):
        pos = rng.randrange(len(text) + 1)
        op = rng.random()
        if op < 0.5:
            text = text[:pos] + rng.choice(specials) + text[pos:]
        elif op < 0.8:
            text = text[:pos] + text[pos + rng.randint(1, 10):]
        else:
            text = text[:pos] + text[pos:][::-1][:20] + text[pos + 20:]
    return text


def fuzz_loaders(rng: random.Random, scale: float, report: dict) -> None:
    from agentbox.policy import load_policy
    from agentbox.task import load_task

    total, failures, outcomes = int(12000 * scale), [], {"ok": 0, "rejected": 0}
    tmp = scratch_dir()
    for i in range(total):
        is_task = i % 2 == 0
        text = mutate_text(rng, VALID_TASK if is_task else VALID_POLICY,
                           JSON_SPECIALS if is_task else YAML_SPECIALS)
        path = tmp / ("t.json" if is_task else "p.yaml")
        path.write_bytes(text.encode("utf-8", "surrogatepass"))
        start = time.perf_counter()
        try:
            (load_task if is_task else load_policy)(path)
            outcomes["ok"] += 1
        except (TaskError, PolicyError) as e:
            outcomes["rejected"] += 1
            if "\x1b" in str(e):
                failures.append({"input": text[:300], "problem": "error message holds an escape code"})
        except BaseException as e:
            failures.append({"input": text[:300], "problem": f"{type(e).__name__}: {str(e)[:200]}"})
        if time.perf_counter() - start > 1.0:
            failures.append({"input": text[:300], "problem": "took more than a second"})
    report["loaders"] = {"files": total, **outcomes, "failures": failures[:30], "failure_count": len(failures)}


# -- main --------------------------------------------------------------------------

FUZZERS = {"shell": fuzz_shell, "paths": fuzz_paths, "runtime": fuzz_runtime, "loaders": fuzz_loaders}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("which", choices=[*FUZZERS, "all"])
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--scale", type=float, default=1.0, help="0.05 for a quick run")
    parser.add_argument("--out", default="fuzz_report.json")
    args = parser.parse_args()
    report = {"seed": args.seed, "scale": args.scale}
    for name, fuzz in FUZZERS.items():
        if args.which in (name, "all"):
            start = time.time()
            fuzz(random.Random(f"{args.seed}-{name}"), args.scale, report)
            report[name]["seconds"] = round(time.time() - start, 1)
            print(f"{name}: {json.dumps({k: v for k, v in report[name].items() if not isinstance(v, list)})}")
    Path(args.out).write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n")
    bad = sum(len(report[n].get("policy_crashes", [])) + report[n].get("oracle_failure_count", 0)
              + report[n].get("failure_count", 0) + len(report[n].get("crashes", []))
              + len(report[n].get("non_canonical_accepted", [])) for n in FUZZERS if n in report)
    print(f"problems found: {bad} (details in {args.out})")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
