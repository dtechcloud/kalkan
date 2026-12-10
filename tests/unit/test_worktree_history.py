# SPDX-License-Identifier: MIT
"""A git worktree target: no history copy, and a clear warning in init and the report."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from kalkan.report.model import build_model
from kalkan.report.render_exec import _Exec, _gap_lines
from kalkan.run import ids
from kalkan.run import init as init_mod
from kalkan.run.commands import history_notice
from kalkan.run.init import WORKTREE_HISTORY, init_run, is_worktree

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


def git(*args: str, cwd: Path) -> None:
    subprocess.run(
        ["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
    )


def test_is_worktree_reads_the_gitdir_without_opening_it(tmp_path):
    folder = tmp_path / "wt"
    folder.mkdir()
    entry = folder / ".git"
    entry.write_text("gitdir: /home/u/repo/.git/worktrees/feature\n", encoding="utf-8")
    assert is_worktree(folder)
    entry.write_text("gitdir: \\\\attacker.example\\share\\.git\\worktrees\\x\n", encoding="utf-8")
    assert is_worktree(folder)  # lexical: the network path is never opened
    entry.write_text("gitdir: /home/u/other/.git\n", encoding="utf-8")
    assert not is_worktree(folder)
    entry.write_text("nothing here\n", encoding="utf-8")
    assert not is_worktree(folder)
    entry.unlink()
    (folder / ".git").mkdir()
    assert not is_worktree(folder)


@needs_git
def test_a_worktree_target_records_why_its_history_is_not_scanned(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv(ids.RUNS_DIR_ENV, str(tmp_path / "runs"))
    monkeypatch.setattr(init_mod, "git_head", lambda directory: None)
    main = tmp_path / "main"
    main.mkdir()
    git("init", "-q", "-b", "main", cwd=main)
    (main / "app.py").write_text("print('hi')\n", encoding="utf-8")
    git("add", "-A", cwd=main)
    git("commit", "-q", "-m", "one", cwd=main)
    worktree = tmp_path / "feature"
    git("worktree", "add", "-q", str(worktree), "-b", "feature", cwd=main)
    ctx = init_run(str(worktree), runs_dir=tmp_path / "runs")
    manifest = json.loads((ctx.run_dir / "target-manifest.json").read_text(encoding="utf-8"))
    assert manifest["history"] == {"status": "failed", "detail": WORKTREE_HISTORY}
    assert not (ctx.run_dir / "source").exists()
    notice = history_notice(manifest)
    assert notice and "git worktree" in notice and "git clone" in notice

    model = build_model(ctx.run_dir)
    assert model.history_gap == WORKTREE_HISTORY
    page = _Exec(model, "en")
    assert any("git history was not scanned" in line for line in _gap_lines(page))
