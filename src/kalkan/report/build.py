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
