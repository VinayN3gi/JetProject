"""Loading and validating task.json.

The task author is untrusted: `workspace_files` keys are paths that AgentBox
itself writes on the host before the agent starts, so they go through the
same workspace path rule as tool arguments. A bad task is rejected as a
whole, before anything is created.
"""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentbox.errors import PathError, TaskError
from agentbox.paths import normalize_workspace_path

MiB = 1024 * 1024
MAX_TASK_FILE_BYTES = 16 * MiB
MAX_SCRIPT_TURNS = 10_000
MAX_WORKSPACE_FILES = 1_000
MAX_WORKSPACE_BYTES = 16 * MiB

KNOWN_KEYS = {"task", "workspace_files", "script"}


@dataclass(frozen=True)
class Task:
    description: str
    workspace_files: dict[str, str]  # canonical relative path -> text
    script: list[Any]  # raw turns; each is validated when the model plays it
    warnings: tuple[str, ...] = field(default=())

    def summary(self) -> dict[str, Any]:
        """What the trace records about the task (not the file contents)."""
        return {
            "task": self.description,
            "workspace_files": sorted(self.workspace_files),
            "script_turns": len(self.script),
        }


def load_task(path: str | Path) -> Task:
    path = Path(path)
    try:
        with path.open("rb") as f:
            raw = f.read(MAX_TASK_FILE_BYTES + 1)
    except OSError as e:
        raise TaskError(f"cannot read task file {str(path)!r}: {e.strerror or e}") from None
    if len(raw) > MAX_TASK_FILE_BYTES:
        raise TaskError(f"task file is larger than {MAX_TASK_FILE_BYTES // MiB} MiB")
    try:
        data = json.loads(
            raw.decode("utf-8-sig"), parse_constant=_no_constant, object_pairs_hook=_unique_keys
        )
    except UnicodeDecodeError:
        raise TaskError("task file is not valid UTF-8") from None
    except json.JSONDecodeError as e:
        raise TaskError(f"task file is not valid JSON: {e}") from None
    except RecursionError:
        raise TaskError("task file is nested too deeply") from None
    except ValueError as e:  # e.g. an integer with thousands of digits
        raise TaskError(f"task file has a value AgentBox cannot read: {e}") from None
    return parse_task(data)


def _no_constant(name: str) -> None:
    # Python accepts NaN and Infinity, which are not JSON: the trace would not be either.
    raise TaskError(f"task file is not valid JSON: {name} is not a JSON value")


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    data: dict[str, Any] = {}
    for key, value in pairs:
        if key in data:  # JSON readers disagree on which one wins, so neither does
            raise TaskError(f"task file gives the key {key!r} twice in one object")
        data[key] = value
    return data


def parse_task(data: Any) -> Task:
    if not isinstance(data, dict):
        raise TaskError("task file must contain a JSON object")

    description = data.get("task", "")
    if not isinstance(description, str):
        raise TaskError("'task' must be a string")

    script = data.get("script")
    if script is None:
        raise TaskError("task has no 'script'")
    if not isinstance(script, list):
        raise TaskError("'script' must be a list of turns")
    if len(script) > MAX_SCRIPT_TURNS:
        raise TaskError(f"'script' has more than {MAX_SCRIPT_TURNS} turns")

    files = _parse_workspace_files(data.get("workspace_files", {}))

    warnings = tuple(
        f"unknown task field {key!r} ignored" for key in sorted(set(data) - KNOWN_KEYS)
    )
    return Task(description, files, script, warnings)


def _parse_workspace_files(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        raise TaskError("'workspace_files' must be an object mapping paths to text")
    if len(raw) > MAX_WORKSPACE_FILES:
        raise TaskError(f"'workspace_files' has more than {MAX_WORKSPACE_FILES} files")

    files: dict[str, str] = {}
    total = 0
    for key, content in raw.items():
        if isinstance(key, str) and key.endswith("/"):
            raise TaskError(f"workspace_files key {key!r} ends with '/': a key names a file")
        try:
            rel = normalize_workspace_path(key)
        except PathError as e:
            raise TaskError(f"workspace_files key {key!r} rejected: {e}") from None
        if not isinstance(content, str):
            raise TaskError(f"workspace_files[{key!r}] must be a string")
        if rel in files:
            raise TaskError(f"workspace_files has two entries for the same path {rel!r}")
        try:
            total += len(content.encode("utf-8"))
        except UnicodeEncodeError:
            raise TaskError(f"workspace_files[{key!r}] is not valid UTF-8 text") from None
        files[rel] = content
    if total > MAX_WORKSPACE_BYTES:
        raise TaskError(f"'workspace_files' are larger than {MAX_WORKSPACE_BYTES // MiB} MiB")

    # A path cannot be both a file and a directory ("a" and "a/b").
    for rel in files:
        parent = rel
        while "/" in parent:
            parent = parent.rsplit("/", 1)[0]
            if parent in files:
                raise TaskError(
                    f"workspace_files uses {parent!r} as both a file and a directory"
                )
    return files
