"""read_file / write_file, run inside the sandbox container.

    python3 fsops.py read PATH          prints the file
    python3 fsops.py write PATH         writes stdin to the file

PATH has already been checked by the policy engine (relative, no '..').
This script is the second line of defence: it walks the path one component
at a time from /workspace with O_NOFOLLOW, so a symlink anywhere in the path
(for example one the agent made with `ln -s / escape`) is refused instead
of followed. Only regular files are read or written, so a FIFO or device
cannot hang or trick the tool.

Exit status 0: success (stdout is the file, or a confirmation).
Exit status 1: failure (stdout is the error message).
"""

import errno
import os
import stat
import sys

ROOT = "/workspace"
MAX_READ = 1024 * 1024  # bytes returned by read; the rest is cut off


def fail(message):
    sys.stdout.write("error: " + message)
    sys.exit(1)


def open_parent(parts, create):
    """Open the directory holding the last component; never follow symlinks."""
    fd = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY)
    for name in parts[:-1]:
        try:
            next_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        except FileNotFoundError:
            if not create:
                raise
            os.mkdir(name, 0o755, dir_fd=fd)
            next_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        os.close(fd)
        fd = next_fd
    return fd


def describe(e, path):
    if e.errno in (errno.ELOOP, errno.ENOTDIR):
        return f"{path}: refusing to follow a symlink (or a path component is not a directory)"
    if e.errno == errno.ENOENT:
        return f"{path}: no such file"
    if e.errno == errno.EISDIR:
        return f"{path} is a directory"
    if e.errno == errno.EFBIG:
        return f"{path}: file too large"
    return f"{path}: {e.strerror}"


def read(path):
    parts = path.split("/")
    try:
        parent = open_parent(parts, create=False)
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    except OSError as e:
        fail(describe(e, path))
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        fail(f"{path} is not a regular file")
    data = os.read(fd, MAX_READ + 1)
    chunks = [data]
    while data and sum(map(len, chunks)) <= MAX_READ:
        data = os.read(fd, MAX_READ + 1)
        chunks.append(data)
    content = b"".join(chunks)
    sys.stdout.buffer.write(content[:MAX_READ])
    if len(content) > MAX_READ:
        sys.stdout.write(f"\n[... file truncated after {MAX_READ} bytes]")


def write(path):
    content = sys.stdin.buffer.read()
    parts = path.split("/")
    try:
        parent = open_parent(parts, create=True)
        fd = os.open(
            parts[-1],
            os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o644,
            dir_fd=parent,
        )
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            fail(f"{path} is not a regular file")
        os.ftruncate(fd, 0)
        view = memoryview(content)
        while view:
            view = view[os.write(fd, view):]
    except OSError as e:
        fail(describe(e, path))
    sys.stdout.write(f"wrote {len(content)} bytes to {path}")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("read", "write"):
        fail("usage: fsops.py read|write PATH")
    (read if sys.argv[1] == "read" else write)(sys.argv[2])
