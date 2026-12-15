# SPDX-License-Identifier: MIT
"""Identify the Python engine that rendered a report, independent of the install path."""

from __future__ import annotations

import hashlib
from pathlib import Path


def engine_sha256(root: Path | None = None) -> str:
    """Digest sorted Python sources, independent of OS line endings and wheel metadata."""
    root = root or Path(__file__).resolve().parents[1]
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*.py"), key=lambda p: p.relative_to(root).as_posix()):
        relative = path.relative_to(root)
        if relative.parts[0] == "_data" or path.is_symlink() or not path.is_file():
            continue
        digest.update(relative.as_posix().encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).digest())
    return digest.hexdigest()


def build_info() -> dict[str, str | None]:
    """Identify this engine without consulting the target, network or current directory."""
    import re
    import sys

    from kalkan import __version__, resources
    from kalkan.run.init import read_head

    checkout = resources.checkout_root()
    plugin = resources.plugin_install()
    commit = channel = wheel = None
    if checkout is not None and (checkout / ".git").exists():
        commit = read_head(checkout)
        head = b""
        head_path = checkout / ".git" / "HEAD"
        if commit and not head_path.is_symlink() and head_path.is_file():
            try:
                with head_path.open("rb") as stream:
                    head = stream.read(128).strip()
            except OSError:
                pass
        for branch in ("main", "stable"):
            if head == f"ref: refs/heads/{branch}".encode():
                channel = branch
    elif plugin:
        try:
            with (Path(sys.prefix).parent / "engine.sha256").open("rb") as stream:
                stamp = stream.read(128).strip()
            if re.fullmatch(rb"[a-f0-9]{64}", stamp):
                wheel = stamp.decode("ascii")
        except OSError:
            pass
    return {
        "version": __version__,
        "install": "checkout" if checkout else "plugin" if plugin else "wheel",
        "channel": channel,
        "checkout_head": commit,
        "engine_sha256": engine_sha256(),
        "installed_wheel_sha256": wheel,
    }
