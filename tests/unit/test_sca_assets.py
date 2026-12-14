# SPDX-License-Identifier: MIT
"""Offline .NET inventory from existing restore outputs."""

import json

import pytest

from kalkan.cli import main
from kalkan.errors import ValidationError
from kalkan.sca.assets import inventory


def test_nuget_assets_omit_local_paths_and_deduplicate_frameworks(tmp_path, capsys):
    source = tmp_path / "project.assets.json"
    entries = {
        "Core/1.2.3": {"type": "package"},
        "Lib/2.1.0-beta+2": {"type": "package"},
        "local/1.0": {"type": "project"},
    }
    doc = {
        "version": 3,
        "targets": {"net8.0": entries, "net8.0/osx-arm64": entries},
        "project": {
            "frameworks": {"net8.0": {"dependencies": {"CORE": {}}}},
            "restore": {"sources": {"private-feed": {}}},
        },
    }
    source.write_text(json.dumps(doc), encoding="utf-8-sig")
    assert main(["sca", "nuget-assets", str(source), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["direct"] == 1 and len(data["packages"]) == 2
    assert data["packages"][1]["purl"] == "pkg:nuget/lib@2.1.0-beta%2B2"
    assert main(["sca", "nuget-assets", str(source), "--cyclonedx"]) == 0
    raw = capsys.readouterr().out
    assert "private-feed" not in raw and len(json.loads(raw)["components"]) == 2


@pytest.mark.parametrize("value", ["{}", "[]", "broken", '{"version":3,"targets":{}}'])
def test_invalid_assets_fail(tmp_path, value):
    path = tmp_path / "assets"
    path.write_text(value, encoding="utf-8")
    with pytest.raises(ValidationError):
        inventory(path)
