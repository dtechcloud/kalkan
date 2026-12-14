# SPDX-License-Identifier: MIT
"""Guard release metadata and distinguish rebuilds at the same version."""

import json
import tomllib
from pathlib import Path

from kalkan import __version__
from kalkan.report.build import engine_sha256


def test_release_versions_agree():
    root = Path(__file__).resolve().parents[2]
    metadata = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    plugin = root / "plugins/kalkan/.claude-plugin/plugin.json"
    assert metadata["project"]["version"] == __version__
    assert json.loads(plugin.read_text(encoding="utf-8"))["version"] == __version__


def test_digest_tracks_source_not_newlines_or_bytecode(tmp_path):
    source = tmp_path / "engine.py"
    source.write_bytes(b"x = 1\r\n")
    before = engine_sha256(tmp_path)
    source.write_bytes(b"x = 1\n")
    (tmp_path / "engine.pyc").write_bytes(b"cache")
    assert before == engine_sha256(tmp_path)
    source.write_bytes(b"x = 2\n")
    assert before != engine_sha256(tmp_path)


def test_checkout_identity_uses_engine_checkout(tmp_path, monkeypatch, capsys):
    from kalkan import resources
    from kalkan.cli import main

    monkeypatch.setattr(resources, "checkout_root", lambda: tmp_path)
    git = tmp_path / ".git"
    (git / "refs/heads").mkdir(parents=True)
    (git / "HEAD").write_text("ref: refs/heads/stable\n")
    (git / "refs/heads/stable").write_text("a" * 40)
    assert main(["--build-info"]) == 0
    info = json.loads(capsys.readouterr().out)
    assert info["channel"] == "stable"
    assert info["checkout_head"] == "a" * 40
    assert info["engine_sha256"] == engine_sha256()
    assert info["installed_wheel_sha256"] is None


def test_plugin_identity_does_not_guess_channel(tmp_path, monkeypatch):
    import sys

    from kalkan import resources
    from kalkan.report.build import build_info

    monkeypatch.setattr(resources, "checkout_root", lambda: None)
    monkeypatch.setattr(resources, "plugin_install", lambda: True)
    monkeypatch.setattr(sys, "prefix", str(tmp_path / "venv"))
    stamp = tmp_path / "engine.sha256"
    stamp.write_text("b" * 64 + "\n")
    info = build_info()
    assert info["install"] == "plugin"
    assert info["channel"] is info["checkout_head"] is None
    assert info["installed_wheel_sha256"] == "b" * 64
    stamp.write_text("invalid")
    assert build_info()["installed_wheel_sha256"] is None


def test_docs_follow_version_and_parser():
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[2]
    for file, prefix in (
        ("README.md", "Status (version "),
        ("README.tr.md", "Durum (sürüm "),
        ("site/index.html", "<b>v"),
        ("site/docs.html", "Version "),
        ("site/docs.html", "Sürüm "),
    ):
        assert prefix + __version__ in (root / file).read_text(encoding="utf-8")
    subprocess.run([sys.executable, "scripts/build_cli_docs.py", "--check"], cwd=root, check=True)
