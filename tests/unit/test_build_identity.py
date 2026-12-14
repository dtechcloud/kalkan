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
