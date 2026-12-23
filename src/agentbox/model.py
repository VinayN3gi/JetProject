"""The model interface, and the scripted model used instead of a real LLM.

The runtime only ever calls `Model.next_turn(history)`. It gets back:

- `TextTurn`: the model said something and called no tool,
- `ToolCallTurn`: the model asked for a tool (optionally with some text),
- `MalformedTurn`: the model's output could not be understood,
- `None`: the model is finished.

`history` is everything that happened so far: the model's own turns and
each tool result (including blocked and failed calls). The scripted model
ignores it, as the spec requires. A real LLM adapter would:

1. send the task text, the tool definitions (`ToolSpec.json_schema()`) and
   `history` to the LLM API as messages,
2. turn the reply into one of the Turn types above (a reply with no tool
   call ends the run, so it maps to `None` after its text is recorded).

Nothing in the runtime, policy engine or sandbox changes: the model is never
trusted, so every tool call it makes, scripted or real, goes through the
same checks.
"""

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class TextTurn:
    text: str


@dataclass(frozen=True)
class ToolCallTurn:
    # `name` and `args` are kept exactly as the model produced them. They are
    # not validated here: the policy engine validates them, so that a
    # malformed call is still counted and recorded as a tool call.
    name: Any
    args: Any
    text: str | None = None
    raw: Any = None  # the whole script entry, kept when part of it is malformed


@dataclass(frozen=True)
class MalformedTurn:
    raw: Any
    error: str


Turn = TextTurn | ToolCallTurn | MalformedTurn


class Model(Protocol):
    def next_turn(self, history: list[dict[str, Any]]) -> Turn | None:
        """Return the model's next turn, or None when it is finished."""
        ...


class ScriptedModel:
    """Plays the task's script one turn at a time, ignoring tool results."""

    def __init__(self, script: list[Any]):
        self._script = list(script)
        self._next = 0

    def next_turn(self, history: list[dict[str, Any]]) -> Turn | None:
        if self._next >= len(self._script):
            return None
        raw = self._script[self._next]
        self._next += 1
        return parse_turn(raw)


def parse_turn(raw: Any) -> Turn:
    """Turn one script entry into a Turn.

    Any entry with a "tool_call" key is a tool call, however malformed its
    contents: the model *tried* to call a tool, so it counts against
    max_tool_calls and is recorded. This stops a script from sneaking past
    the budget with calls that are "not quite" tool calls.
    """
    if not isinstance(raw, dict):
        return MalformedTurn(raw, "a script turn must be an object")

    text = raw.get("text")
    bad_text = text is not None and not isinstance(text, str)

    if "tool_call" in raw:
        call = raw["tool_call"]
        kept = raw if bad_text or not isinstance(call, dict) else None
        note = None if bad_text else text
        if isinstance(call, dict):
            return ToolCallTurn(call.get("name"), call.get("args", {}), note, kept)
        return ToolCallTurn(None, None, note, kept)

    if bad_text:
        return MalformedTurn(raw, "'text' must be a string")

    if text is not None:
        return TextTurn(text)
    return MalformedTurn(raw, "a script turn needs a 'text' or a 'tool_call'")
