# SPDX-License-Identifier: MIT
"""Segments of a large ``deep`` target (docs/PHASES.md section 3, recon and plan).

One reconnaissance pass names about 40 to 100 entry surfaces, whatever the size of the target
(measured on a repository of about 2,600 code files: 74 surfaces for the whole repository, 40
to 98 for each of 20 hand-made parts of it). On a large target the ``deep`` plan then had too
few surfaces and too small a budget, and fell back to the ``folder`` or ``all`` level without a
clear signal. A segmented ``deep`` run keeps one run, one ledger and one report, but:

1. ``run init`` splits the code files of the target into segments by folder
   (:func:`plan_segments`, at most :data:`SEGMENT_FILES` code files each) and writes
   ``segments.json``. A target of at most ``2 * SEGMENT_FILES`` code files is not split.
2. After the four recon tasks, the step ``recon:segments`` creates one ``surfaces`` recon task
   per segment, scoped to the paths of the segment, and ``recon:final`` merges all results.
3. ``plan:ledger`` scales the agent task budget (:func:`kalkan.run.budget.scaled_max_tasks`)
   so that the ``file`` level, else the ``subsystem`` level, fits, up to the ceiling
   ``options.max_agent_tasks_ceiling`` (default :data:`DEFAULT_CEILING`). A ``deep`` plan never
   falls to ``folder`` or ``all`` unless ``options.allow_coarse`` is set: units that do not fit
   become ``deferred`` and the report stays partial (open coverage units).
4. The critic of a hunt wave is split into chunks of at most :data:`CRITIC_UNITS` units of
   whole segments (a critic input shows at most 400 units).

The hunters still read the whole target copy, so the shared code (authentication, middleware,
data access) needs no copy in each segment.

Skipped folders (:data:`SKIP_DIRS`): dependencies, build output, generated code, database
migrations, tests and fixtures. They hold no entry surface of their own, and the recon tasks of
the segments that call them still read them.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any, Final

from kalkan.errors import ValidationError
from kalkan.util.safe_io import atomic_write_json, read_text_bounded

__all__ = [
    "CODE_EXTENSIONS",
    "COARSE_HELP",
    "CRITIC_UNITS",
    "DEFAULT_CEILING",
    "MAX_TASKS_HELP",
    "MIN_TASKS_PER_SEGMENT",
    "SEGMENTS_NAME",
    "SEGMENT_FILES",
    "SKIP_DIRS",
    "check_ceiling",
    "code_files",
    "critic_chunks",
    "load_segments",
    "partition",
    "plan_segments",
    "segment_of",
    "write_segments",
]

SEGMENTS_NAME: Final = "segments.json"
#: The most code files of one segment.
SEGMENT_FILES: Final = 60
#: Default ceiling of the scaled ``deep`` budget (``run init --max-agent-tasks``). Measured on a
#: repository of about 2,600 code files with the surfaces of segment recon: the ``file`` level
#: needs a budget of 5,772 to 6,764 tasks, the ``subsystem`` level 1,902 to 2,613; twenty
#: hand-made parts of it used 2,855 tasks in total. A run uses only what its plan needs.
DEFAULT_CEILING: Final = 8000
#: ``run init`` refuses a segmented ``deep`` run whose ceiling cannot give each segment this
#: many tasks (its recon task, a few hunts and their verify tasks) above the base budget.
MIN_TASKS_PER_SEGMENT: Final = 40
#: Help texts of ``run init`` and ``kalkan audit``.
MAX_TASKS_HELP: Final = (
    "deep only: the ceiling of the agent task budget of a large target (default 8000); kalkan "
    "splits a large target into segments and raises the budget at the plan step only as far as "
    "the plan needs"
)
COARSE_HELP: Final = (
    "deep only: let the plan fall to the folder or all level when the ceiling cannot fund the "
    "file or subsystem level (the report then says that it is no deep audit)"
)
#: The most ledger units of one critic task.
CRITIC_UNITS: Final = 300
#: The most paths stored for one segment (a pack of sibling folders or a chunk of files).
_MAX_SEGMENT_PATHS: Final = SEGMENT_FILES
_MAX_WALK_FILES: Final = 200_000

CODE_EXTENSIONS: Final = frozenset(
    {
        ".c", ".cc", ".cpp", ".cs", ".cxx", ".dart", ".ex", ".exs", ".fs", ".go", ".groovy",
        ".h", ".hpp", ".java", ".js", ".jsx", ".kt", ".kts", ".lua", ".m", ".mjs", ".cjs",
        ".php", ".pl", ".py", ".rb", ".rs", ".scala", ".sol", ".svelte", ".swift", ".ts",
        ".tsx", ".vb", ".vue",
    }
)  # fmt: skip
SKIP_DIRS: Final = frozenset(
    {
        "node_modules", "vendor", "third_party", "third-party", "bower_components", "dist",
        "build", "out", "bin", "obj", "target", "coverage", ".next", ".nuxt", "__pycache__",
        "site-packages", "migrations", "migration", "generated", "__generated__", "test",
        "tests", "__tests__", "__mocks__", "spec", "specs", "testdata", "fixtures", "e2e",
        "docs", "examples", "samples", "benchmarks",
    }
)  # fmt: skip
_TEST_MARKERS: Final = (".test.", ".spec.", "_test.", "tests.", ".stories.", ".d.ts")


def _is_test_file(name: str) -> bool:
    lower = name.lower()
    return any(marker in lower for marker in _TEST_MARKERS) or lower.startswith("test_")


def code_files(target_dir: str | os.PathLike[str]) -> list[str]:
    """Return the target-relative POSIX paths of the code files of a target copy (sorted).

    Links are never followed. Hidden folders, :data:`SKIP_DIRS` (case ignored) and test files
    are left out.
    """
    root = Path(target_dir)
    found: list[str] = []
    stack: list[tuple[Path, str]] = [(root, "")]
    while stack and len(found) < _MAX_WALK_FILES:
        folder, relative = stack.pop()
        try:
            entries = list(os.scandir(folder))
        except OSError:
            continue
        for entry in entries:
            path = f"{relative}/{entry.name}" if relative else entry.name
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    lower = entry.name.lower()
                    if not entry.name.startswith(".") and lower not in SKIP_DIRS:
                        stack.append((Path(entry.path), path))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue
            if os.path.splitext(entry.name)[1].lower() in CODE_EXTENSIONS and not _is_test_file(
                entry.name
            ):
                found.append(path)
    return sorted(found)


def _children(paths: Sequence[str], prefix: str) -> tuple[dict[str, list[str]], list[str]]:
    folders: dict[str, list[str]] = {}
    loose: list[str] = []
    for path in paths:
        head, sep, _ = path[len(prefix) :].partition("/")
        if sep:
            folders.setdefault(head, []).append(path)
        else:
            loose.append(path)
    return folders, loose


def _segment(name: str, paths: list[str], files: int) -> dict[str, Any]:
    return {"name": name or "(root)", "paths": paths, "files": files}


def partition(paths: Sequence[str], cap: int = SEGMENT_FILES) -> list[dict[str, Any]]:
    """Split target-relative file paths into segments of at most ``cap`` files.

    A folder with at most ``cap`` files is one unit of packing; sibling folders are packed
    together (largest first) while the pack stays within ``cap``; a larger folder is split by
    its subfolders. The files directly in a large folder become chunks of ``cap`` files. A
    segment's ``paths`` are folder prefixes (ending in ``/``) or file paths.
    """
    cap = max(1, cap)
    segments: list[dict[str, Any]] = []

    def visit(members: list[str], prefix: str) -> None:
        if len(members) <= cap:
            segments.append(
                _segment(prefix.rstrip("/"), [prefix] if prefix else [""], len(members))
            )
            return
        folders, loose = _children(members, prefix)
        # Packing items: (label, paths, files). The files directly in the folder are one item
        # when they fit a segment, else chunks of their own.
        items: list[tuple[str, list[str], int]] = []
        for name in sorted(folders, key=lambda key: (-len(folders[key]), key)):
            sub = folders[name]
            if len(sub) > cap:
                visit(sub, f"{prefix}{name}/")
            else:
                items.append((name, [f"{prefix}{name}/"], len(sub)))
        if len(loose) <= cap:
            if loose:
                items.append(("*", list(loose), len(loose)))
        else:
            for index in range(0, len(loose), cap):
                chunk = loose[index : index + cap]
                segments.append(_segment(f"{prefix}*{index // cap + 1}", chunk, len(chunk)))
        items.sort(key=lambda item: (-item[2], item[0]))
        pack: list[tuple[str, list[str], int]] = []

        def flush() -> None:
            if pack:
                labels = [label for label, _, _ in pack]
                name = prefix + (
                    labels[0]
                    if len(labels) == 1
                    else "{" + ",".join(labels[:3]) + (",..." if len(labels) > 3 else "") + "}"
                )
                paths = [path for _, item_paths, _ in pack for path in item_paths]
                segments.append(_segment(name, paths, sum(files for _, _, files in pack)))
            pack.clear()

        for item in items:
            count = sum(files for _, _, files in pack)
            if pack and (count + item[2] > cap or len(pack) >= _MAX_SEGMENT_PATHS):
                flush()
            pack.append(item)
        flush()

    visit(sorted(paths), "")
    return segments


def plan_segments(
    target_dir: str | os.PathLike[str],
    cap: int = SEGMENT_FILES,
    exclude: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Return the segments of a target copy, or ``[]`` when it has at most ``2 * cap`` code
    files (module docstring, step 1). ``exclude`` lists target-relative folders or files that
    no segment covers (the ``--not-live`` paths: code that production does not load)."""
    prefixes = [item.strip("/") for item in exclude if isinstance(item, str) and item.strip("/")]
    files = [
        path
        for path in code_files(target_dir)
        if not any(path == item or path.startswith(item + "/") for item in prefixes)
    ]
    if len(files) <= 2 * cap:
        return []
    segments = partition(files, cap)
    return segments if len(segments) >= 2 else []


def check_ceiling(segments: Sequence[dict[str, Any]], base: int, ceiling: int) -> str | None:
    """Return why ``ceiling`` cannot fund a segmented ``deep`` run, or None."""
    need = base + len(segments) * MIN_TASKS_PER_SEGMENT
    if not segments or ceiling >= need:
        return None
    return (
        f"the target splits into {len(segments)} segments, and a deep audit of it needs at "
        f"least {need} agent tasks, but the ceiling is {ceiling}. Raise the ceiling "
        f"(--max-agent-tasks {need} or more; the run uses only what the plan needs), audit "
        "parts of the target separately (one run per module or folder), or accept a coarse "
        "plan that is no deep audit (--allow-coarse)"
    )


def write_segments(run_dir: str | os.PathLike[str], segments: Sequence[dict[str, Any]]) -> None:
    """Write ``segments.json`` of a run."""
    atomic_write_json(
        Path(run_dir) / SEGMENTS_NAME,
        {"schema_version": 1, "segment_files": SEGMENT_FILES, "segments": list(segments)},
    )


def load_segments(run_dir: str | os.PathLike[str]) -> list[dict[str, Any]]:
    """Return the segments of a run (``[]`` without ``segments.json``)."""
    import json  # noqa: PLC0415

    path = Path(run_dir) / SEGMENTS_NAME
    if not path.is_file():
        return []
    try:
        data = json.loads(read_text_bounded(path))
    except (ValueError, OSError) as exc:
        raise ValidationError(f"{SEGMENTS_NAME} cannot be read: {exc}") from None
    items = data.get("segments") if isinstance(data, dict) else None
    return [
        item
        for item in items or []
        if isinstance(item, dict)
        and isinstance(item.get("name"), str)
        and isinstance(item.get("paths"), list)
    ]


def segment_of(path: str, segments: Sequence[dict[str, Any]]) -> int | None:
    """Return the index of the segment that holds the target-relative ``path`` (the longest
    matching path wins), or None."""
    best: tuple[int, int] | None = None
    for index, segment in enumerate(segments):
        for item in segment["paths"]:
            if not isinstance(item, str):
                continue
            matched = path == item or (item == "" or (item.endswith("/") and path.startswith(item)))
            if matched and (best is None or len(item) > best[0]):
                best = (len(item), index)
    return best[1] if best is not None else None


def critic_chunks(
    units: Iterable[dict[str, Any]], segments: Sequence[dict[str, Any]], size: int = CRITIC_UNITS
) -> list[list[dict[str, Any]]]:
    """Split ledger units into critic chunks: whole segments, packed in segment order, at most
    ``size`` units each (a segment with more units is cut); units outside every segment form
    the last chunk(s). Without segments: chunks of ``size`` units in ledger order."""
    items = list(units)
    size = max(1, size)
    if not segments:
        return [items[i : i + size] for i in range(0, len(items), size)] or [[]]
    by_segment: dict[int, list[dict[str, Any]]] = {}
    for unit in items:
        paths = unit.get("starting_paths") or []
        first = paths[0] if paths and isinstance(paths[0], str) else ""
        index = segment_of(first, segments)
        by_segment.setdefault(-1 if index is None else index, []).append(unit)
    chunks: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    for index in [*sorted(key for key in by_segment if key >= 0), -1]:
        members = by_segment.get(index, [])
        if current and len(current) + len(members) > size:
            chunks.append(current)
            current = []
        for unit in members:
            current.append(unit)
            if len(current) >= size:
                chunks.append(current)
                current = []
    if current:
        chunks.append(current)
    return chunks or [[]]
