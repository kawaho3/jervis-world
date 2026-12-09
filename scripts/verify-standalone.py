"""Verify the tracked standalone snapshot from the checkout root."""

import subprocess
from pathlib import Path


def main() -> None:
    entries = subprocess.check_output(["git", "ls-files", "--stage", "-z"]).split(b"\0")
    pointer = b"version https://git-lfs.github.com/spec/" + b"v1"
    obsolete_host = b".".join((b"34", b"231", b"106", b"201", b"sslip", b"io"))
    scratch_paths = tuple(
        b"/".join((b"", word, b"")) for word in (b"tmp", b"workspace")
    )
    errors = []
    for entry in filter(None, entries):
        metadata, name = entry.split(b"\t", 1)
        path = Path(name.decode())
        if metadata.startswith(b"160000 ") or path.name == ".gitmodules":
            errors.append(f"{path}: submodule")
            continue
        if path.is_symlink():
            continue
        content = path.read_bytes()
        if content.startswith(pointer):
            errors.append(f"{path}: unresolved Git LFS pointer")
        if obsolete_host in content:
            errors.append(f"{path}: retired analytics host")
        if b"\0" not in content[:8192] and any(
            item in content for item in scratch_paths
        ):
            errors.append(f"{path}: machine-specific scratch path")
    if errors:
        raise SystemExit("\n".join(errors))


if __name__ == "__main__":
    main()
