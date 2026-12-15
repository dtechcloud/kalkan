# SPDX-License-Identifier: MIT
"""Compare an offline NuGet inventory with one recorded gap, without changing the run."""

from __future__ import annotations

import stat
from pathlib import Path
from typing import Any

from kalkan.errors import ValidationError
from kalkan.findings.merge import read_json
from kalkan.sca.manifests import PIN_PROPERTY


def _saved(run: Path, directory: str, filename: str) -> dict[str, Any]:
    folder = run / directory
    try:
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode) or (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValidationError("expected a real run subdirectory")
        doc = read_json(folder / filename, max_bytes=64 * 1024 * 1024, enforce_limits=False)
    except (OSError, RecursionError, ValueError) as exc:
        raise ValidationError(f"cannot load saved {filename}") from exc
    if not isinstance(doc, dict):
        raise ValidationError(f"invalid saved {filename}")
    return doc


def _gap(run: Path, manifest: str) -> dict[str, Any]:
    summary = _saved(run, "report", "summary.json")
    gaps = summary.get("coverage_gaps")
    rows = gaps.get("unchecked_manifests") if isinstance(gaps, dict) else None
    if summary.get("run_id") != run.name or not isinstance(rows, list):
        raise ValidationError("missing or mismatched run summary")
    matches = [
        row
        for row in rows
        if isinstance(row, dict) and row.get("ecosystem") == "NuGet" and row.get("file") == manifest
    ]
    if len(matches) != 1:
        raise ValidationError("expected one matching NuGet manifest gap in the saved summary")
    return matches[0]


def _pins(run: Path, manifest: str) -> set[tuple[str, str]]:
    components = _saved(run, "sca", "manifest-pins.cdx.json").get("components")
    if not isinstance(components, list):
        raise ValidationError("invalid saved NuGet component list")
    prop = {"name": PIN_PROPERTY, "value": manifest}
    pins = set()
    for component in components:
        if not isinstance(component, dict):
            raise ValidationError("invalid saved component")
        properties = component.get("properties")
        if not isinstance(properties, list) or prop not in properties:
            continue
        if not str(component.get("purl")).startswith("pkg:nuget/"):
            continue
        name, version = component.get("name"), component.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            raise ValidationError("invalid saved NuGet pin")
        pins.add((name.casefold(), version))
    return pins


def review(run: Path, manifest: str, data: dict[str, Any], restore: object) -> dict[str, Any]:
    """The manifest is a lookup key only. Never open paths from restore metadata."""
    manifest = manifest.replace("\\", "/")
    if (
        not manifest.isprintable()
        or ":" in manifest
        or any(part in {"", ".", ".."} for part in manifest.split("/"))
    ):
        raise ValidationError("use the relative manifest name in the saved summary")
    gap = _gap(run, manifest)
    project = restore.get("projectPath") if isinstance(restore, dict) else None
    if not isinstance(project, str) or not project:
        raise ValidationError("NuGet restore metadata does not identify the project")
    path = project.replace("\\", "/")
    if path != manifest and not path.endswith("/" + manifest):
        raise ValidationError("NuGet restore project does not match the requested manifest")
    expected = gap.get("exact_pins")
    if type(expected) is not int or expected < 0:
        raise ValidationError("missing exact pin count in the saved summary")
    pins = _pins(run, manifest) if expected else set()
    versions: dict[str, set[str]] = {}
    for row in data["packages"]:
        versions.setdefault(row["name"].casefold(), set()).add(row["version"])
    missing = sum(name not in versions for name, _ in pins)
    drift = sum(name in versions and version not in versions[name] for name, version in pins)
    if len(pins) != expected or not pins:
        status = "insufficient_evidence"
    elif missing or drift:
        status = "pin_differences"
    else:
        status = "pins_present"
    return {
        "run_id": run.name,
        "manifest": manifest,
        "status": status,
        "recorded_pins": expected,
        "compared": len(pins),
        "present": len(pins) - missing - drift,
        "version_differences": drift,
        "missing": missing,
        "freshness": "unverified",
        "gap_closed": False,
    }
