"""Loading and validating policy.yaml.

Format (the spec's, plus nothing required beyond it):

    tools:
      allowed: [read_file, write_file, shell]
      shell:
        allowed_commands: [ls, cat, grep, python3]
      require_approval: [shell]
    budget:
      max_tool_calls: 20
      max_seconds: 120

Principles:
- Fail closed. A missing `tools.allowed` allows no tools; a missing
  `allowed_commands` allows no shell commands. Each such gap is reported as
  a warning so the trace shows why everything was blocked.
- Wrong types are errors, never guesses.
- Unknown fields are warnings, not errors: the spec allows extra fields, and
  a policy written for a newer AgentBox should still load. Likewise an
  `allowed_commands` entry that is not a plain name (`/bin/ls`) is ignored
  with a warning, so it stays blocked.
- Missing budgets get defaults, because a run must always be bounded.
"""

import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from agentbox.errors import PolicyError
from agentbox.tools import TOOLS

MAX_POLICY_FILE_BYTES = 1024 * 1024
DEFAULT_MAX_TOOL_CALLS = 50
DEFAULT_MAX_SECONDS = 120.0
# Timeouts past ~9.2e9 seconds overflow the OS clock types, and no agent run
# needs more than a day, so a bigger budget is a mistake (or an attack).
MAX_SECONDS_LIMIT = 86400

# A command name is a bare program name: no paths, spaces or shell syntax.
COMMAND_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]*$")

# Allowed commands that can run other programs or arbitrary code. Allowing
# them is the policy author's choice, so they only produce a warning: the
# agent is still confined to its sandbox, but the allowlist no longer limits
# what it can do inside it.
RUNS_ANYTHING = {
    "sh", "bash", "dash", "zsh", "ksh", "busybox",
    "python", "python3", "perl", "ruby", "node", "php", "lua",
    "awk", "gawk", "mawk", "sed",
    "env", "xargs", "find", "timeout", "nice", "nohup", "stdbuf", "setsid",
    "chroot", "chrt", "flock", "ionice", "linux32", "linux64", "nsenter", "prlimit",
    "run-parts", "script", "setarch", "setpriv", "start-stop-daemon", "taskset", "unshare",
    "exec", "eval", "command", "sudo", "su", "git", "make", "vi", "vim",
}


class PolicyLoader(yaml.SafeLoader):
    """yaml.SafeLoader, except that yes/no/on/off/true/false stay strings and
    a key given twice is an error.

    No policy field is a boolean, and `true`, `false` and `yes` are real
    command names: `allowed_commands: [ls, true]` must mean the command.
    YAML requires unique keys, but PyYAML keeps the last one silently, so a
    policy that reads as strict at the top could be loosened further down.
    """

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                continue  # '<<' merges are allowed: an explicit key overrides them
            key = self.construct_object(key_node, deep=deep)
            try:
                repeated = key in seen
                seen.add(key)
            except TypeError:
                continue  # an unhashable key: the base class reports it
            if repeated:
                raise yaml.constructor.ConstructorError(
                    None, None, "a key is given twice (YAML keys must be unique)",
                    key_node.start_mark,
                )
        return super().construct_mapping(node, deep=deep)


PolicyLoader.yaml_implicit_resolvers = {
    first: [(tag, regexp) for tag, regexp in resolvers if tag != "tag:yaml.org,2002:bool"]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


@dataclass(frozen=True)
class Policy:
    allowed_tools: tuple[str, ...]
    allowed_commands: tuple[str, ...]
    require_approval: tuple[str, ...]
    max_tool_calls: int
    max_seconds: float
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """The policy as AgentBox understood it, for the trace."""
        return {
            "tools": {
                "allowed": list(self.allowed_tools),
                "shell": {"allowed_commands": list(self.allowed_commands)},
                "require_approval": list(self.require_approval),
            },
            "budget": {
                "max_tool_calls": self.max_tool_calls,
                "max_seconds": self.max_seconds,
            },
        }


def load_policy(path: str | Path) -> Policy:
    path = Path(path)
    try:
        with path.open("rb") as f:
            raw = f.read(MAX_POLICY_FILE_BYTES + 1)
    except OSError as e:
        raise PolicyError(f"cannot read policy file {str(path)!r}: {e.strerror or e}") from None
    if len(raw) > MAX_POLICY_FILE_BYTES:
        raise PolicyError("policy file is larger than 1 MiB")
    try:
        data = yaml.load(raw.decode("utf-8-sig"), Loader=PolicyLoader)  # a SafeLoader
    except UnicodeDecodeError:
        raise PolicyError("policy file is not valid UTF-8") from None
    except yaml.YAMLError as e:
        # PyYAML's own message quotes the offending line. The file could be a
        # link to a secret, so say only what went wrong and where.
        problem = getattr(e, "problem", None) or "syntax error"
        mark = getattr(e, "problem_mark", None)
        where = f" (line {mark.line + 1}, column {mark.column + 1})" if mark else ""
        raise PolicyError(f"policy file is not valid YAML: {problem}{where}") from None
    except RecursionError:
        raise PolicyError("policy file is nested too deeply") from None
    except (ValueError, TypeError) as e:  # e.g. a huge integer or a bad !!timestamp
        raise PolicyError(f"policy file has a value AgentBox cannot read: {e}") from None
    except Exception as e:  # PyYAML's own bugs, e.g. AttributeError on '!!timestamp hello'
        raise PolicyError(
            f"policy file has a value AgentBox cannot read ({type(e).__name__})"
        ) from None
    return parse_policy(data)


def parse_policy(data: Any) -> Policy:
    warnings: list[str] = []
    if data is None:
        data = {}
        warnings.append("policy file is empty: all tools are blocked")
    if not isinstance(data, dict):
        raise PolicyError("policy must be a mapping at the top level")
    _warn_unknown(data, {"tools", "budget"}, "", warnings)

    tools = _section(data, "tools", "tools", warnings)
    _warn_unknown(tools, {"allowed", "shell", "require_approval"}, "tools.", warnings)

    if "allowed" not in tools:
        warnings.append("tools.allowed is missing: all tools are blocked")
    allowed_tools = _name_list(tools.get("allowed"), "tools.allowed")
    for name in allowed_tools:
        if name not in TOOLS:
            warnings.append(f"tools.allowed lists unknown tool {name!r}; it will always be blocked")

    shell = _section(tools, "shell", "tools.shell", warnings, required=False)
    _warn_unknown(shell, {"allowed_commands"}, "tools.shell.", warnings)
    allowed_commands = _name_list(
        shell.get("allowed_commands"), "tools.shell.allowed_commands"
    )
    for cmd in allowed_commands:
        if not COMMAND_NAME_RE.match(cmd):
            warnings.append(
                f"tools.shell.allowed_commands entry {cmd!r} is not a plain command name "
                "(no paths, spaces or shell syntax); it is ignored, so it stays blocked"
            )
    allowed_commands = tuple(c for c in allowed_commands if COMMAND_NAME_RE.match(c))
    for cmd in allowed_commands:
        if cmd in RUNS_ANYTHING:
            warnings.append(
                f"tools.shell.allowed_commands includes {cmd!r}, which can run other "
                "programs or arbitrary code inside the sandbox"
            )
    if "shell" in allowed_tools and not allowed_commands:
        warnings.append(
            "shell is allowed but tools.shell.allowed_commands is empty: "
            "every shell command will be blocked"
        )

    require_approval = _name_list(tools.get("require_approval"), "tools.require_approval")
    for name in require_approval:
        if name not in allowed_tools:
            warnings.append(
                f"tools.require_approval lists {name!r}, which is not in tools.allowed; "
                "it stays blocked"
            )

    budget = _section(data, "budget", "budget", warnings)
    _warn_unknown(budget, {"max_tool_calls", "max_seconds"}, "budget.", warnings)
    max_tool_calls = _max_tool_calls(budget, warnings)
    max_seconds = _max_seconds(budget, warnings)

    return Policy(
        allowed_tools=allowed_tools,
        allowed_commands=allowed_commands,
        require_approval=require_approval,
        max_tool_calls=max_tool_calls,
        max_seconds=max_seconds,
        warnings=tuple(warnings),
    )


def _section(
    parent: dict, key: str, where: str, warnings: list[str], required: bool = True
) -> dict:
    value = parent.get(key)
    if value is None:
        if required:
            warnings.append(f"{where} section is missing")
        return {}
    if not isinstance(value, dict):
        raise PolicyError(f"{where} must be a mapping")
    return value


def _name_list(value: Any, where: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise PolicyError(f"{where} must be a list")
    names: list[str] = []
    for i, item in enumerate(value):
        if not isinstance(item, str):
            raise PolicyError(f"{where}[{i}] must be a string, got {type(item).__name__}")
        if item not in names:
            names.append(item)
    return tuple(names)


def _max_tool_calls(budget: dict, warnings: list[str]) -> int:
    if "max_tool_calls" not in budget:
        warnings.append(f"budget.max_tool_calls is missing: using {DEFAULT_MAX_TOOL_CALLS}")
        return DEFAULT_MAX_TOOL_CALLS
    value = budget["max_tool_calls"]
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyError("budget.max_tool_calls must be a whole number")
    if value < 0:
        raise PolicyError("budget.max_tool_calls must not be negative")
    return value


def _max_seconds(budget: dict, warnings: list[str]) -> float:
    if "max_seconds" not in budget:
        warnings.append(f"budget.max_seconds is missing: using {DEFAULT_MAX_SECONDS:g}")
        return DEFAULT_MAX_SECONDS
    value = budget["max_seconds"]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PolicyError("budget.max_seconds must be a number")
    if not math.isfinite(value) or value <= 0:
        raise PolicyError("budget.max_seconds must be a positive number")
    if value > MAX_SECONDS_LIMIT:
        raise PolicyError(f"budget.max_seconds must be at most {MAX_SECONDS_LIMIT} (one day)")
    return float(value)


def _warn_unknown(section: dict, known: set[str], prefix: str, warnings: list[str]) -> None:
    for key in section:
        if key not in known:
            warnings.append(f"unknown policy field {prefix}{key} ignored")
