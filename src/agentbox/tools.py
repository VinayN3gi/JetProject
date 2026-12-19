"""The tool registry: which tools exist, what arguments they take, how they run.

Adding a tool means adding a ToolSpec here and a method on the sandbox. The
policy engine validates arguments from these specs, so a new tool is checked
the same way as the existing ones without extra code.
"""

from dataclasses import dataclass
from typing import Any

MiB = 1024 * 1024


@dataclass(frozen=True)
class ArgSpec:
    name: str
    description: str
    max_bytes: int
    is_path: bool = False


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    args: tuple[ArgSpec, ...]

    @property
    def arg_names(self) -> tuple[str, ...]:
        return tuple(a.name for a in self.args)

    def json_schema(self) -> dict[str, Any]:
        """The tool as a JSON-schema function definition.

        Not used by the scripted model. A real LLM adapter would send these
        to the model so it knows which tools it may call.
        """
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": {
                "type": "object",
                "properties": {
                    a.name: {"type": "string", "description": a.description}
                    for a in self.args
                },
                "required": list(self.arg_names),
                "additionalProperties": False,
            },
        }


TOOLS: dict[str, ToolSpec] = {
    spec.name: spec
    for spec in (
        ToolSpec(
            "read_file",
            "Read a text file in the agent's workspace.",
            (ArgSpec("path", "Path relative to the workspace root.", 4096, is_path=True),),
        ),
        ToolSpec(
            "write_file",
            "Write a text file in the agent's workspace.",
            (
                ArgSpec("path", "Path relative to the workspace root.", 4096, is_path=True),
                ArgSpec("content", "The full text to write.", 1 * MiB),
            ),
        ),
        ToolSpec(
            "shell",
            "Run a shell command with the workspace as working directory. "
            "Returns stdout and stderr combined.",
            (ArgSpec("command", "The command line to run.", 8 * 1024),),
        ),
    )
}
