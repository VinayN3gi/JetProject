"""Shell command checking: lex, parse, check, then re-emit a canonical command.

The `shell` tool takes one command line. Checking only its first word is the
classic mistake (`ls; rm -rf ~` starts with `ls`). Instead this module:

1. lexes the line itself, tracking which characters were quoted,
2. splits it into simple commands joined by `|`, `&&`, `||` or `;`,
3. checks every command word against the allowlist and every argument and
   redirect target against the path rules,
4. re-emits a canonical command in which every word is fully quoted.

Only the canonical command is ever run (`sh -c CANONICAL`). Because each
word is quoted, the shell cannot see anything we did not check: no
expansion, no substitution, no hidden operator. What was checked is exactly
what runs.

Anything this module does not understand is rejected, never guessed:
`$`, backticks, subshells, `&`, heredocs, unusual redirects, control
characters. The supported subset covers what agents normally need:
pipelines, `&&`/`||`/`;` (an unquoted newline works like `;`, as in sh),
quoting, `*`/`?` globs, and `>`, `>>`, `<`, `2>`, `2>>`, `2>&1` redirects
to workspace files (or /dev/null).
"""

import shlex
from dataclasses import dataclass, field

from agentbox.errors import PathError
from agentbox.paths import normalize_workspace_path

OPERATORS = ("&&", "||", "|", ";")
GLOB_CHARS = "*?"

# Options that make an allowed command run another program (so `tar` alone
# would be enough to run `sh`). Long options also match any abbreviation,
# since getopt accepts unambiguous prefixes (`--checkpoint-a` = `--checkpoint-action`).
EXEC_OPTIONS: dict[str, dict[str, set[str]]] = {
    "find": {"exact": {"-exec", "-execdir", "-ok", "-okdir"}},
    "tar": {
        "long": {
            "--checkpoint-action", "--to-command", "--use-compress-program",
            "--rsh-command", "--rmt-command", "--info-script", "--new-volume-script",
        },
        "short": {"I", "F"},  # -I PROG, -F SCRIPT, also inside clusters like -cIsh
        "short_with_arg": {"b", "C", "f", "F", "g", "H", "I", "K", "L", "N", "T", "V", "X"},
        "safe_exact": {"--checkpoint"},
    },
    "sort": {"long": {"--compress-program"}},
    "split": {"long": {"--filter"}},
    # zip -TT CMD, also glued or in a cluster ('-TTsh', '-rTT'): any short-option word with TT.
    "zip": {"exact": {"--unzip-command"}, "long": {"--unzip-command"}, "short_substring": {"TT"}},
}


class ShellError(Exception):
    def __init__(self, rule: str, reason: str):
        super().__init__(reason)
        self.rule = rule
        self.reason = reason


NEWLINE_IN_WORD = "a newline inside quotes is not allowed; use write_file for multi-line text"


def syntax_error(reason: str) -> ShellError:
    return ShellError("shell.syntax", reason)


# A word is a list of (character, is_glob) pairs. is_glob is True only for an
# unquoted * or ?, the only characters the shell will still expand.
Word = list[tuple[str, bool]]


def literal(word: Word) -> str:
    return "".join(ch for ch, _ in word)


def has_glob(word: Word) -> bool:
    return any(glob for _, glob in word)


def quote_word(word: Word) -> str:
    """Quote a word so the shell takes it literally, except its glob characters."""
    if not word:
        return "''"
    out, run = [], []
    for ch, glob in word:
        if glob:
            if run:
                out.append(shlex.quote("".join(run)))
                run = []
            out.append(ch)
        else:
            run.append(ch)
    if run:
        out.append(shlex.quote("".join(run)))
    return "".join(out)


@dataclass
class Command:
    words: list[Word] = field(default_factory=list)
    redirects: list[tuple[str, Word | None]] = field(default_factory=list)  # (op, target)

    @property
    def name(self) -> str:
        return literal(self.words[0])

    def emit(self) -> str:
        # An argument that starts with a glob gets a './' prefix, so a file
        # named like an option ('--checkpoint-action=exec=sh x') expands to
        # './--checkpoint-action=...', which every program reads as a file name.
        parts = [quote_word(self.words[0])]
        for w in self.words[1:]:
            parts.append(("./" if w and w[0][1] else "") + quote_word(w))
        for op, target in self.redirects:
            parts.append(op if target is None else f"{op} {quote_word(target)}")
        return " ".join(parts)


# -- lexing ----------------------------------------------------------------


def lex(line: str) -> list[tuple[str, object]]:
    """Split a command line into ("word", Word), ("op", str) and ("redir", str) tokens."""
    for ch in line:
        if (ord(ch) < 0x20 and ch not in "\t\n") or ord(ch) == 0x7F:
            raise syntax_error("control characters are not allowed")

    tokens: list[tuple[str, object]] = []
    word: Word = []
    in_word = False  # a word has started (it may be empty, like '')
    i, n = 0, len(line)

    def end_word() -> None:
        nonlocal word, in_word
        if in_word:
            tokens.append(("word", word))
        word, in_word = [], False

    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""

        if ch in " \t":
            end_word()
        elif ch == "\n":
            # As in sh, a newline ends a command like ';'. Blank lines and a
            # newline right after an operator ('ls |<newline>wc') add nothing.
            end_word()
            if tokens and tokens[-1][0] != "op":
                tokens.append(("op", ";"))
        elif ch == "'":
            end = line.find("'", i + 1)
            if end < 0:
                raise syntax_error("unterminated single quote")
            if "\n" in line[i + 1 : end]:
                raise syntax_error(NEWLINE_IN_WORD)
            word.extend((c, False) for c in line[i + 1 : end])
            in_word = True
            i = end
        elif ch == '"':
            i = _lex_double_quoted(line, i + 1, word)
            in_word = True
        elif ch == "\\":
            if not nxt:
                raise syntax_error("a trailing backslash is not allowed")
            if nxt != "\n":  # backslash-newline joins two lines, as in sh
                word.append((nxt, False))
                in_word = True
            i += 1
        elif ch in "$`":
            raise syntax_error(
                "variables and command substitution ($, `) are not allowed; "
                "put literal text in single quotes"
            )
        elif ch in "(){}":
            raise syntax_error(f"'{ch}' is not allowed (no subshells, groups or functions)")
        elif ch == "#" and not in_word:
            raise syntax_error("comments ('#') are not allowed")
        elif ch == "&":
            end_word()
            if nxt != "&":
                raise syntax_error("running commands in the background ('&') is not allowed")
            tokens.append(("op", "&&"))
            i += 1
        elif ch == "|":
            end_word()
            if nxt == "&":
                raise syntax_error("'|&' is not allowed")
            if nxt == "|":
                tokens.append(("op", "||"))
                i += 1
            else:
                tokens.append(("op", "|"))
        elif ch == ";":
            end_word()
            if nxt == ";":
                raise syntax_error("';;' is not allowed")
            tokens.append(("op", ";"))
        elif ch in "<>":
            fd = ""
            if in_word and literal(word).isdigit() and not any(g for _, g in word):
                # "2>" style: the digits just before the operator are an fd.
                fd = literal(word)
                word, in_word = [], False
            end_word()
            i = _lex_redirect(line, i, fd, tokens)
        elif ch in GLOB_CHARS:
            word.append((ch, True))
            in_word = True
        else:
            word.append((ch, False))
            in_word = True
        i += 1
    end_word()
    return tokens


def _lex_double_quoted(line: str, i: int, word: Word) -> int:
    """Read a double-quoted string starting after the opening quote; return the closing index."""
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == '"':
            return i
        if ch == "\n":
            raise syntax_error(NEWLINE_IN_WORD)
        if ch in "$`":
            raise syntax_error(
                "'$' and '`' are not allowed inside double quotes; use single quotes"
            )
        if ch == "\\" and i + 1 < n and line[i + 1] in '"\\$`':
            word.append((line[i + 1], False))
            i += 2
            continue
        word.append((ch, False))
        i += 1
    raise syntax_error("unterminated double quote")


def _lex_redirect(line: str, i: int, fd: str, tokens: list) -> int:
    """Read a redirect operator at line[i]; return the index of its last character."""
    rest = line[i:]
    if fd not in ("", "2"):
        raise syntax_error("only stdout and stderr (2) can be redirected")
    if rest.startswith("<<"):
        raise syntax_error("heredocs ('<<', '<<<') are not allowed")
    if rest.startswith(("<>", "<&", ">|")):
        raise syntax_error(f"'{rest[:2]}' is not allowed")
    if fd == "2" and rest.startswith(">&1"):
        tokens.append(("redir", "2>&1"))
        return i + 2
    if rest.startswith(">&"):
        raise syntax_error("'>&' is not allowed (only '2>&1')")
    if fd == "2" and rest.startswith("<"):
        raise syntax_error("'2<' is not allowed")
    op = ">>" if rest.startswith(">>") else rest[0]
    tokens.append(("redir", fd + op))
    return i + len(op) - 1


# -- parsing ---------------------------------------------------------------


def parse(line: str) -> tuple[list[Command], list[str]]:
    """Return the simple commands and the operators between them."""
    commands: list[Command] = [Command()]
    operators: list[str] = []
    tokens = lex(line)
    i = 0
    while i < len(tokens):
        kind, value = tokens[i]
        current = commands[-1]
        if kind == "word":
            current.words.append(value)  # type: ignore[arg-type]
        elif kind == "redir":
            if value == "2>&1":
                current.redirects.append(("2>&1", None))
            else:
                if i + 1 >= len(tokens) or tokens[i + 1][0] != "word":
                    raise syntax_error(f"'{value}' needs a file name after it")
                current.redirects.append((value, tokens[i + 1][1]))  # type: ignore[arg-type]
                i += 1
        else:  # operator
            if not current.words:
                raise syntax_error(f"'{value}' must come after a command")
            operators.append(value)  # type: ignore[arg-type]
            commands.append(Command())
        i += 1

    last = commands[-1]
    if not last.words:
        if last.redirects:
            raise syntax_error("a redirect needs a command")
        if not operators:
            raise syntax_error("the command is empty")
        if operators[-1] != ";":
            raise syntax_error(f"the command cannot end with '{operators[-1]}'")
        commands.pop()  # a trailing ';' is harmless
        operators.pop()
    return commands, operators


# -- checking --------------------------------------------------------------


def check_argument(word: Word, option_cluster: bool = False) -> None:
    """Block arguments that point outside the workspace by their text alone.

    `option_cluster`: the word is a cluster of short options even without a
    '-' (tar's old style first argument, like 'cvf').
    """
    text = literal(word)
    for piece in text.split("="):
        piece = piece.lstrip("@")  # '@FILE' names a file too: tar's '@archive', curl's '-d @x'
        if piece.startswith(("/", "~")):
            raise ShellError(
                "shell.path_args",
                f"argument {text!r} refers to a path outside the workspace "
                "(absolute paths and '~' are not allowed)",
            )
        if ".." in piece.split("/"):
            raise ShellError("shell.path_args", f"argument {text!r} contains '..'")
    if text.startswith("-") and has_glob(word):
        raise ShellError(
            "shell.dangerous_args",
            f"option {text!r} cannot contain an unquoted glob: it could expand to another option",
        )
    if not text.startswith("--") and (text.startswith("-") or option_cluster):
        # A short option can carry its value in the same word, after any
        # number of other letters: 'tar -xvC/opt', 'tar -C..', 'grep -rf/x'.
        # Any tail of the word may be such a value, so check every tail.
        for i in range(1, len(text)):
            value = text[i:]
            if value.startswith("/") or ".." in value.split("/"):
                raise ShellError(
                    "shell.path_args",
                    f"option {text!r} carries the path {value!r}, which is outside the workspace",
                )
    # A glob on a component starting with '.' (like '.*') can match '..'.
    component: Word = []
    for ch, glob in word + [("/", False)]:
        if ch == "/" and not glob:
            if has_glob(component) and literal(component).startswith("."):
                raise ShellError(
                    "shell.path_args",
                    f"argument {text!r} has a glob that could match '..'",
                )
            component = []
        else:
            component.append((ch, glob))


def check_redirect_target(op: str, word: Word) -> Word:
    """A redirect target must be a workspace file (or /dev/null). Returns its canonical form."""
    text = literal(word)
    if has_glob(word):
        raise ShellError("shell.path_args", f"redirect target {text!r} cannot be a glob")
    if text == "/dev/null":
        return word
    try:
        canonical = normalize_workspace_path(text)
    except PathError as e:
        raise ShellError("shell.path_args", f"redirect target {text!r}: {e}") from None
    return [(ch, False) for ch in canonical]


def exec_option(command: str, arg: str, first_argument: bool) -> str | None:
    """The option in `arg` that makes `command` run another program, if any."""
    rules = EXEC_OPTIONS.get(command)
    if not rules:
        return None
    if arg in rules.get("exact", ()):
        return arg
    if arg.startswith("-") and not arg.startswith("--"):
        for option in rules.get("short_substring", ()):
            if option in arg:
                return f"-{option}"
    if arg.startswith("--"):
        name = arg.split("=", 1)[0]
        if len(name) > 2 and name not in rules.get("safe_exact", ()):
            if any(option.startswith(name) for option in rules.get("long", ())):
                return name
        return None
    short = rules.get("short")
    if not short:
        return None
    # A cluster of short options: '-cIsh', or tar's old style first argument 'cIf'.
    if arg.startswith("-") or first_argument:
        letters = arg[1:] if arg.startswith("-") else arg
        for letter in letters:
            if letter in short:
                return f"-{letter}"
            if letter in rules.get("short_with_arg", ()):
                break  # the rest of the cluster is this option's argument
    return None


def check_command(cmd: Command, allowed: set[str]) -> None:
    first = cmd.words[0]
    name = literal(first)
    if has_glob(first):
        raise ShellError("shell.allowed_commands", f"command name {name!r} cannot be a glob")
    if name not in allowed:
        if "=" in name:
            reason = f"{name!r}: setting environment variables is not allowed"
        elif "/" in name:
            reason = f"{name!r}: commands must be named without a path"
        else:
            reason = f"command {name!r} is not in tools.shell.allowed_commands"
        raise ShellError("shell.allowed_commands", reason)
    for position, word in enumerate(cmd.words[1:]):
        old_style = position == 0 and "short" in EXEC_OPTIONS.get(name, {})  # 'tar cvf'
        check_argument(word, option_cluster=old_style)
        option = exec_option(name, literal(word), first_argument=position == 0)
        if option:
            raise ShellError(
                "shell.dangerous_args",
                f"{name} {option} runs other programs, which bypasses tools.shell.allowed_commands",
            )
    cmd.redirects = [
        (op, None if target is None else check_redirect_target(op, target))
        for op, target in cmd.redirects
    ]


@dataclass(frozen=True)
class CheckedCommand:
    canonical: str  # the only string that will be run
    commands: tuple[str, ...]  # the command names, in order


def check_shell_command(line: str, allowed_commands: set[str] | tuple[str, ...]) -> CheckedCommand:
    """Check a command line against the policy. Raises ShellError if it is not allowed."""
    commands, operators = parse(line)
    allowed = set(allowed_commands)
    for cmd in commands:
        check_command(cmd, allowed)
    parts = [commands[0].emit()]
    for op, cmd in zip(operators, commands[1:]):
        parts.append(op)
        parts.append(cmd.emit())
    return CheckedCommand(" ".join(parts), tuple(c.name for c in commands))
