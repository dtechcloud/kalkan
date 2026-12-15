# SPDX-License-Identifier: MIT
"""Offline inventory of packages resolved by NuGet, including transitive dependencies."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

from kalkan.errors import ValidationError
from kalkan.sca.manifests import _NUGET_NAME, _NUGET_VERSION
from kalkan.util.safe_io import read_bounded


def _object(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValidationError("invalid NuGet assets object")
    return value


def inventory(
    path: Path, *, run: Path | None = None, manifest: str | None = None
) -> dict[str, Any]:
    """Keep package identities only. Never follow paths or restore a project."""
    try:
        doc = _object(json.loads(read_bounded(path, 64 * 1024 * 1024)))
    except (ValueError, RecursionError) as exc:
        raise ValidationError("invalid NuGet assets JSON") from exc
    if doc.get("version") != 3:
        raise ValidationError("expected a NuGet project.assets.json file with version 3")
    frameworks = _object(_object(doc.get("project")).get("frameworks"))
    targets = _object(doc.get("targets"))
    if not targets:
        raise ValidationError("no resolved NuGet targets")
    logs = doc.get("logs", [])
    if not isinstance(logs, list) or any(_object(entry).get("level") == "Error" for entry in logs):
        raise ValidationError("NuGet restore reported errors")
    packages: dict[tuple[str, str], dict[str, Any]] = {}
    for target, entries in targets.items():
        framework = _object(frameworks.get(target.split("/", 1)[0]))
        direct = {name.casefold() for name in _object(framework.get("dependencies", {}))}
        for key, item in _object(entries).items():
            if _object(item).get("type") != "package":
                continue
            name, _, version = key.partition("/")
            if (
                not _NUGET_NAME.fullmatch(name)
                or len(version) > 256
                or not re.fullmatch(_NUGET_VERSION, version, re.ASCII)
            ):
                raise ValidationError("invalid resolved NuGet package identity")
            record = packages.setdefault(
                (name.casefold(), version),
                {
                    "name": name,
                    "version": version,
                    "direct": False,
                    "purl": f"pkg:nuget/{quote(name.lower())}@{quote(version, safe='')}",
                },
            )
            record["direct"] |= name.casefold() in direct
    rows = [packages[key] for key in sorted(packages)]
    data: dict[str, Any] = {
        "targets": len(targets),
        "direct": sum(row["direct"] for row in rows),
        "packages": rows,
    }
    if run is not None or manifest is not None:
        from kalkan.sca.asset_review import review

        if run is None or not manifest:
            raise ValidationError("use --run and --manifest together")
        data["coverage_review"] = review(run, manifest, data, doc["project"].get("restore"))
    return data


def cyclonedx(data: dict[str, Any]) -> dict[str, Any]:
    """A component inventory without local paths, restore feeds or credentials."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {"type": "library", "name": row["name"], "version": row["version"], "purl": row["purl"]}
            for row in data["packages"]
        ],
    }
