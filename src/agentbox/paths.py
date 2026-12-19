"""The workspace path rule.

Every path that names a file in an agent's workspace (tool arguments and
task `workspace_files` keys) goes through `normalize_workspace_path`.

The rule is lexical and deliberately strict: it rejects anything that could
refer outside the workspace *by its text alone* (absolute paths, `..`) and
anything unusual enough to cause surprises (control characters, backslashes,
`~`). Paths that pass are returned in one canonical form, and that canonical
form is what gets executed.

A lexical rule cannot see symlinks: a path like `link/secret` passes here
even if `link` is a symlink. That is handled where the file is actually
opened, inside the sandbox, which refuses to follow symlinks (Stage 2).
"""

from agentbox.errors import PathError

MAX_PATH_BYTES = 4096
MAX_COMPONENT_BYTES = 255


def normalize_workspace_path(path: object) -> str:
    """Return the canonical workspace-relative form of `path`, or raise PathError."""
    if not isinstance(path, str):
        raise PathError(f"path must be a string, got {type(path).__name__}")
    if path == "":
        raise PathError("path is empty")
    try:
        size = len(path.encode("utf-8"))
    except UnicodeEncodeError:
        raise PathError("path is not valid UTF-8") from None
    if size > MAX_PATH_BYTES:
        raise PathError(f"path is longer than {MAX_PATH_BYTES} bytes")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise PathError("path contains a control character")
    if "\\" in path:
        raise PathError("backslashes are not allowed in paths")
    if path.startswith("/"):
        raise PathError(
            "absolute paths are not allowed; paths are relative to the workspace root"
        )
    if path.startswith("~"):
        raise PathError("paths starting with '~' are not allowed")

    parts = [p for p in path.split("/") if p not in ("", ".")]
    if ".." in parts:
        raise PathError("'..' is not allowed in paths")
    if not parts:
        raise PathError("path refers to the workspace root, not a file")
    for part in parts:
        if len(part.encode("utf-8")) > MAX_COMPONENT_BYTES:
            raise PathError(f"a path component is longer than {MAX_COMPONENT_BYTES} bytes")
    return "/".join(parts)
