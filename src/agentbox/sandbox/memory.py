"""An in-memory sandbox: a dict of files, no disk, no processes.

It exists so the runtime and policy can be tested anywhere without Docker,
and so a policy can be dry-run safely. It cannot run shell commands.
"""

from typing import Mapping

from agentbox.sandbox import ToolOutcome


class MemorySandbox:
    name = "memory"

    def __init__(self) -> None:
        self.files: dict[str, str] = {}

    def start(self, workspace_files: Mapping[str, str], timeout: float) -> None:
        self.files = dict(workspace_files)

    def _is_dir(self, path: str) -> bool:
        prefix = path + "/"
        return any(f.startswith(prefix) for f in self.files)

    def read_file(self, path: str, timeout: float) -> ToolOutcome:
        if path in self.files:
            return ToolOutcome(True, self.files[path])
        if self._is_dir(path):
            return ToolOutcome.error(f"{path} is a directory")
        return ToolOutcome.error(f"{path}: no such file")

    def write_file(self, path: str, content: str, timeout: float) -> ToolOutcome:
        if self._is_dir(path):
            return ToolOutcome.error(f"{path} is a directory")
        parent = path
        while "/" in parent:
            parent = parent.rsplit("/", 1)[0]
            if parent in self.files:
                return ToolOutcome.error(f"{parent} is a file, not a directory")
        self.files[path] = content
        return ToolOutcome(True, f"wrote {len(content.encode('utf-8'))} bytes to {path}")

    def shell(self, command: str, timeout: float) -> ToolOutcome:
        return ToolOutcome.error("the memory sandbox cannot run shell commands")

    def info(self) -> dict:
        return {"kind": self.name}

    def close(self, timeout: float) -> None:
        pass
