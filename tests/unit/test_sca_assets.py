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


@pytest.fixture
def review_case(tmp_path, monkeypatch):
    monkeypatch.setenv("KALKAN_RUNS_DIR", str(tmp_path))
    run = tmp_path / "20261201T120000Z-shop-a1b2"
    manifest = "src/Shop.csproj"
    (run / "report").mkdir(parents=True)
    (run / "sca").mkdir()
    summary = {
        "run_id": run.name,
        "coverage_gaps": {
            "unchecked_manifests": [{"file": manifest, "ecosystem": "NuGet", "exact_pins": 2}]
        },
        "partial": True,
    }
    (run / "report/summary.json").write_text(json.dumps(summary))
    components = [
        {
            "name": name,
            "version": "1.2.3",
            "purl": f"pkg:nuget/{name}@1.2.3",
            "properties": [{"name": "kalkan:manifest:path", "value": path}],
        }
        for name, path in (("Core", manifest), ("Lib", manifest), ("Extra", "other.csproj"))
    ]
    (run / "sca/manifest-pins.cdx.json").write_text(json.dumps({"components": components}))
    path = tmp_path / "project.assets.json"
    data = {
        "version": 3,
        "targets": {
            "net8.0": {"core/1.2.3": {"type": "package"}, "Lib/1.2.3": {"type": "package"}}
        },
        "project": {
            "frameworks": {"net8.0": {}},
            "restore": {"projectPath": r"C:\private\src\Shop.csproj"},
        },
    }
    path.write_text(json.dumps(data))
    return run, manifest, path


def test_saved_nuget_gap_review_is_read_only(review_case, capsys):
    run, manifest, path = review_case
    args = ["sca", "nuget-assets", str(path), "--run", run.name, "--manifest", manifest]
    before = {p: p.read_bytes() for p in run.rglob("*.json")}
    assert main([*args, "--json"]) == 0
    raw = capsys.readouterr().out
    assert "private" not in raw and "Extra" not in raw
    review = json.loads(raw)["coverage_review"]
    assert review["status"] == "pins_present"
    assert review["present"] == 2 and not review["gap_closed"]
    assert review["freshness"] == "unverified"
    assert before == {p: p.read_bytes() for p in run.rglob("*.json")}
    assert main([*args, "--cyclonedx"]) == 4
    assert main(args[:-2]) == 4


def test_saved_nuget_gap_differences(review_case):
    run, manifest, path = review_case
    doc = json.loads(path.read_text())
    doc["targets"]["net8.0"] = {"Core/1.2.4": {"type": "package"}}
    path.write_text(json.dumps(doc))
    review = inventory(path, run=run, manifest=manifest)["coverage_review"]
    assert review["status"] == "pin_differences"
    assert review["missing"] == review["version_differences"] == 1
    assert not review["gap_closed"]
    pins = run / "sca/manifest-pins.cdx.json"
    pins.write_text('{"components":[]}')
    review = inventory(path, run=run, manifest=manifest)["coverage_review"]
    assert review["status"] == "insufficient_evidence"


def test_nuget_review_rejects_other_projects_and_symlinked_archives(review_case, tmp_path):
    run, manifest, path = review_case
    for value in ("../Shop.csproj", "src/Unknown.csproj"):
        with pytest.raises(ValidationError):
            inventory(path, run=run, manifest=value)
    initial = path.read_text()
    path.write_text(initial.replace("Shop.csproj", "Other.csproj"))
    with pytest.raises(ValidationError, match="does not match"):
        inventory(path, run=run, manifest=manifest)
    path.write_text(initial)
    (run / "sca").rename(tmp_path / "outside")
    try:
        (run / "sca").symlink_to(tmp_path / "outside", target_is_directory=True)
    except OSError:
        pytest.skip("directory links unavailable")
    with pytest.raises(ValidationError, match="subdirectory"):
        inventory(path, run=run, manifest=manifest)
