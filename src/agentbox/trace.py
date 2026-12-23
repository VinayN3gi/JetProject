"""The trace: an ordered record of every step of a run.

Required step types (from the spec): `llm`, `tool_call`, `policy_decision`,
`tool_result`. AgentBox adds `run_start`, `sandbox_start`, `model_error`,
`approval`, `sandbox_stop` (or `sandbox_error`) and `run_end`. A `tool_call`
whose arguments had to be shortened carries `args_truncated`; an `llm` step for
a partly malformed script entry carries the entry as `raw`.

Every step has `step` (1, 2, 3...), `type` and `t` (seconds since the run
started). Steps that belong to a tool call share its `call_id`, and steps
that come from the model carry the script `turn` they came from, so a reader
can follow each call from the model's request to its result.
"""

import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

MAX_TRACE_STRING = 64 * 1024  # characters kept for any one string in the trace


def clip(text: str, limit: int = MAX_TRACE_STRING) -> tuple[str, bool]:
    """Cut `text` to `limit` characters. Returns (text, was_truncated)."""
    if len(text) <= limit:
        return text, False
    return text[:limit] + f"\n[... truncated: {len(text) - limit} more characters]", True


def clip_value(value: Any) -> Any:
    """A copy of a JSON value that is small enough to put in the trace."""
    try:
        if len(json.dumps(value, ensure_ascii=False)) <= MAX_TRACE_STRING:
            return value
    except (TypeError, ValueError, RecursionError):
        return clip(repr(value))[0]
    if isinstance(value, str):
        return clip(value)[0]
    if isinstance(value, dict):
        return {str(k): clip_value(v) for k, v in list(value.items())[:100]}
    if isinstance(value, list):
        return [clip_value(v) for v in value[:100]]
    return clip(repr(value))[0]


class Trace:
    def __init__(self, clock: Callable[[], float] = time.monotonic, t0: float | None = None):
        self._clock = clock
        self._t0 = clock() if t0 is None else t0
        self.steps: list[dict[str, Any]] = []

    def record(self, step_type: str, **fields: Any) -> dict[str, Any]:
        step: dict[str, Any] = {"step": len(self.steps) + 1, "type": step_type}
        step.update(fields)
        step["t"] = round(self._clock() - self._t0, 3)
        self.steps.append(step)
        return step


def write_trace_file(path: str | Path, document: dict[str, Any]) -> None:
    """Write the trace atomically: readers see the old file or the new one, never half.

    Strings in the trace can come from the task file, and JSON allows lone
    surrogates ("\\ud800") that UTF-8 cannot encode. `backslashreplace` writes
    those as "\\ud800" escapes, which is exactly how JSON spells them, so the
    output stays valid JSON instead of crashing the write.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".trace-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="backslashreplace") as f:
            json.dump(document, f, indent=2, ensure_ascii=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
