# SPDX-License-Identifier: MIT
"""Tests for the segmented deep audit (kalkan.run.segments, the scaled deep budget and plan,
the scoped segment recon, the critic chunks and the plan scope in the report)."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

from kalkan.errors import StateError, ValidationError
from kalkan.findings.ledger import LIMITS, STORE_LIMITS
from kalkan.report.model import ReportModel, scope_text
from kalkan.report.model import _partial_reasons as partial_reasons
from kalkan.run import budget, ids, phases, plan, segments, state
from kalkan.run import init as init_mod
from kalkan.run.init import init_run
from kalkan.run.inputs import critic_input, recon_input
from kalkan.run.ledger_store import load_ledger
from kalkan.run.recon_merge import merge_recon
from kalkan.run.runfiles import write_json
from kalkan.run.steps import _STEPS as STEP_FUNCTIONS

TARGETS = Path(__file__).resolve().parents[1] / "fixtures" / "targets"


def write(root: Path, rel: str, text: str = "x = 1\n") -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def big_target(root: Path, modules: int = 6, files: int = 30) -> Path:
    """A target with ``modules`` folders of ``files`` code files (plus skipped folders)."""
    for module in range(modules):
        for index in range(files):
            write(root, f"src/mod{module}/handler{index}.py")
    write(root, "src/main.py")
    for skipped in ("node_modules/x/a.js", "migrations/0001.py", "tests/test_a.py", ".git/x.py"):
        write(root, skipped)
    write(root, "src/mod0/handler0.test.ts")
    return root


def surface(sid, file, name=None, kind="http", subsystem="api"):
    return {
        "id": sid,
        "kind": kind,
        "name": name or f"GET /{sid}",
        "file": file,
        "line": 1,
        "auth": "user",
        "trust_boundary": "internet to application",
        "subsystem": subsystem,
        "notes": "",
    }


def seed(ctx, surfaces, classes):
    write_json(ctx.run_dir / "recon" / "surfaces.json", {"surfaces": list(surfaces)})
    write_json(ctx.run_dir / "recon" / "classes.json", {"classes": list(classes)})
    write_json(ctx.run_dir / "candidates.json", {"candidates": []})


@pytest.fixture
def runs(tmp_path, monkeypatch):
    monkeypatch.setenv(ids.RUNS_DIR_ENV, str(tmp_path / "runs"))
    monkeypatch.setattr(init_mod, "git_head", lambda directory: None)
    return tmp_path / "runs"


def make_ctx(tmp_path, runs, profile="deep", **options):
    target = tmp_path / "webapp"
    shutil.copytree(TARGETS / "webapp", target)
    return init_run(str(target), profile=profile, runs_dir=runs, **options)


# ---------------------------------------------------------------------------------------------
# Segments


def test_code_files_skip_dependencies_tests_and_hidden_folders(tmp_path):
    big_target(tmp_path, modules=1, files=2)
    assert segments.code_files(tmp_path) == [
        "src/main.py",
        "src/mod0/handler0.py",
        "src/mod0/handler1.py",
    ]


@pytest.mark.skipif(os.name == "nt", reason="symlinks need a privilege on Windows")
def test_code_files_never_follow_links(tmp_path):
    write(tmp_path, "src/a.py")
    outside = tmp_path.parent / "outside-folder"
    write(outside, "secret.py")
    os.symlink(outside, tmp_path / "src" / "linked")
    assert segments.code_files(tmp_path) == ["src/a.py"]


def test_partition_covers_every_file_once_within_the_cap():
    files = [f"a/m{m}/f{i}.py" for m in range(5) for i in range(25)]
    files += [f"a/big/f{i}.py" for i in range(130)] + [f"top{i}.py" for i in range(3)]
    parts = segments.partition(files, cap=60)
    assert all(part["files"] <= 60 for part in parts)
    for path in files:
        owners = [
            index
            for index, part in enumerate(parts)
            if any(path == p or (p.endswith("/") and path.startswith(p)) for p in part["paths"])
        ]
        assert len(owners) == 1, path
        assert segments.segment_of(path, parts) == owners[0]
    # The 130 loose files of a/big become chunks; the small modules are packed in pairs.
    assert sum(part["files"] for part in parts) == len(files)
    assert any(part["name"].startswith("a/big/*") for part in parts)
    assert any(len(part["paths"]) == 2 for part in parts)


def test_plan_segments_splits_only_a_large_target(tmp_path):
    small = big_target(tmp_path / "small", modules=2, files=30)
    assert segments.plan_segments(small) == []
    large = big_target(tmp_path / "large", modules=6, files=30)
    found = segments.plan_segments(large)
    assert len(found) == 4  # three pairs of modules and the top file
    assert sum(item["files"] for item in found) == 181
    # A --not-live folder is no segment.
    trimmed = segments.plan_segments(large, exclude=["src/mod0", "src/mod1/"])
    assert sum(item["files"] for item in trimmed) == 121


def test_check_ceiling_names_the_fixes():
    found = [{"name": f"s{i}", "paths": [f"s{i}/"], "files": 60} for i in range(10)]
    assert segments.check_ceiling(found, 400, 6000) is None
    assert segments.check_ceiling([], 400, 1) is None
    problem = segments.check_ceiling(found, 400, 700)
    assert "needs at least 800" in problem
    assert "--max-agent-tasks 800" in problem and "--allow-coarse" in problem


def test_critic_chunks_keep_segments_together():
    found = [{"name": "a", "paths": ["a/"], "files": 1}, {"name": "b", "paths": ["b/"], "files": 1}]
    units = [{"starting_paths": [f"a/{i}.py"]} for i in range(4)]
    units += [{"starting_paths": [f"b/{i}.py"]} for i in range(3)]
    units += [{"starting_paths": ["c/x.py"]}]
    chunks = segments.critic_chunks(units, found, size=5)
    assert [len(chunk) for chunk in chunks] == [4, 4]  # segment b and the unsegmented unit
    assert segments.critic_chunks(units, [], size=5) == [units[:5], units[5:]]
    assert segments.critic_chunks([], found) == [[]]


# ---------------------------------------------------------------------------------------------
# run init


def test_init_writes_the_segments_of_a_large_deep_target(tmp_path, runs):
    target = big_target(tmp_path / "target", modules=6, files=30)
    ctx = init_run(str(target), profile="deep", runs_dir=runs)
    assert len(segments.load_segments(ctx.run_dir)) == 4
    assert "max_agent_tasks_ceiling" not in ctx.options
    standard = init_run(str(target), profile="standard", runs_dir=runs)
    assert segments.load_segments(standard.run_dir) == []
    tools = init_run(str(target), profile="deep", runs_dir=runs, mode="tools-only")
    assert segments.load_segments(tools.run_dir) == []
    coarse = init_run(str(target), profile="deep", runs_dir=runs, allow_coarse=True)
    assert segments.load_segments(coarse.run_dir) == []
    assert coarse.options["allow_coarse"] is True


def test_init_refuses_a_ceiling_that_cannot_fund_the_segments(tmp_path, runs, monkeypatch):
    target = big_target(tmp_path / "target", modules=6, files=30)
    monkeypatch.setattr(segments, "MIN_TASKS_PER_SEGMENT", 200)
    with pytest.raises(ValidationError, match="needs at least 1200"):
        init_run(str(target), profile="deep", runs_dir=runs, max_agent_tasks=900)
    assert not runs.exists() or not any(runs.iterdir())
    ctx = init_run(str(target), profile="deep", runs_dir=runs, max_agent_tasks=1200)
    assert ctx.options["max_agent_tasks_ceiling"] == 1200
    with pytest.raises(ValidationError, match="at least 400"):
        init_run(str(target), profile="deep", runs_dir=runs, max_agent_tasks=100)


# ---------------------------------------------------------------------------------------------
# Budget


def test_scaled_max_tasks_is_the_smallest_fitting_budget(tmp_path, runs):
    ctx = make_ctx(tmp_path, runs)
    assert budget.hunt_wave_cap(ctx.state) < 300
    need = budget.scaled_max_tasks(ctx.state, 300, 6, 6000)
    assert need is not None
    assert budget.hunt_wave_cap(budget._with_budget(ctx.state, need, 6)) >= 300
    assert budget.hunt_wave_cap(budget._with_budget(ctx.state, need - 1, 6)) < 300
    assert budget.scaled_max_tasks(ctx.state, 10, 3, 6000) == 400  # already fits
    assert budget.scaled_max_tasks(ctx.state, 5000, 6, 6000) is None
    scaled = json.loads(json.dumps(ctx.state))
    budget.scale_budget(scaled, need, 6)
    assert scaled["budget"]["max_agent_tasks"] == need
    assert scaled["budget"]["scaled_from"] == 400
    assert scaled["budget"]["reserve_critic"] == 6
    budget.scale_budget(scaled, need + 10, 6)
    assert scaled["budget"]["scaled_from"] == 400  # the first value stays


# ---------------------------------------------------------------------------------------------
# Plan


def many_surfaces(files: int, per_file: int = 1) -> list[dict]:
    return [
        surface(f"S{f:03d}{n}", f"app/m{f % 9}/f{f}.py", subsystem=f"s{f}")
        for f in range(files)
        for n in range(per_file)
    ]


CLASSES = ["sqli", "idor", "authn", "authz", "xss", "ssrf", "csrf", "path-traversal"]


def test_a_deep_plan_scales_the_budget_instead_of_falling_to_folder(tmp_path, runs):
    ctx = make_ctx(tmp_path, runs)
    seed(ctx, many_surfaces(90), CLASSES)
    summary = plan.plan_ledger(ctx)
    assert summary["level"] == "file"
    assert summary["deferred"] == 0
    assert summary["max_agent_tasks"] > 400
    ctx.reload()
    assert ctx.state["budget"]["scaled_from"] == 400
    events = (ctx.run_dir / "events.jsonl").read_text(encoding="utf-8")
    assert '"budget_scaled"' in events


def test_a_deep_plan_beyond_the_ceiling_defers_at_subsystem(tmp_path, runs):
    ctx = make_ctx(tmp_path, runs, max_agent_tasks=400)
    seed(ctx, many_surfaces(400), CLASSES)
    summary = plan.plan_ledger(ctx)
    assert summary["level"] == "subsystem"
    ledger = load_ledger(ctx)
    deferred = [unit for unit in ledger if unit["status"] == "deferred"]
    assert deferred
    assert {unit["unresolved"][0] for unit in deferred} == {plan.REASON_CEILING}
    assert not ctx.reload().get("incomplete_pending")  # the critic waves still run


def test_allow_coarse_keeps_the_old_fallback(tmp_path, runs):
    ctx = make_ctx(tmp_path, runs, allow_coarse=True)
    seed(ctx, many_surfaces(400), CLASSES)
    summary = plan.plan_ledger(ctx)
    assert summary["level"] in ("folder", "all")
    assert summary["max_agent_tasks"] == 400


def test_the_standard_profile_is_unchanged(tmp_path, runs):
    ctx = make_ctx(tmp_path, runs, profile="standard")
    seed(ctx, many_surfaces(400), CLASSES)
    summary = plan.plan_ledger(ctx)
    assert summary["level"] in ("folder", "all")
    assert summary["max_agent_tasks"] == 150


def test_a_large_ledger_is_never_read_as_empty(tmp_path, runs):
    ctx = make_ctx(tmp_path, runs)
    (ctx.run_dir / "coverage-ledger.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(StateError, match="cannot be read"):
        load_ledger(ctx)
    assert STORE_LIMITS.units > LIMITS.units and STORE_LIMITS.input_bytes > LIMITS.input_bytes


# ---------------------------------------------------------------------------------------------
# Segment recon and critic chunks


def segmented_ctx(tmp_path, runs):
    ctx = make_ctx(tmp_path, runs)
    segments.write_segments(
        ctx.run_dir,
        [
            {"name": "app", "paths": ["app/"], "files": 2},
            {"name": "lib", "paths": ["lib/x.py"], "files": 1},
        ],
    )
    return ctx


def test_recon_entry_adds_the_segment_steps(tmp_path, runs):
    ctx = segmented_ctx(tmp_path, runs)
    with state.transaction(ctx) as tx:
        tx.state["phase"] = "recon"
    steps = phases._enter_recon(ctx)
    assert list(steps) == ["recon:merge", "recon:segments", "recon:final"]
    assert STEP_FUNCTIONS["recon:final"] is STEP_FUNCTIONS["recon:merge"]
    plain = make_ctx(tmp_path / "plain", runs)
    assert list(phases._enter_recon(plain)) == ["recon:merge"]


def test_segment_recon_tasks_are_scoped(tmp_path, runs):
    ctx = segmented_ctx(tmp_path, runs)
    data = recon_input(ctx, "surfaces", segments.load_segments(ctx.run_dir)[0])
    assert data["kind"] == "surfaces"
    assert data["scope"] == {"name": "app", "paths": ["app/"], "files": 2}
    assert "architecture" in data
    outcome = STEP_FUNCTIONS["recon:segments"](ctx, "recon:segments", None)
    assert outcome.status == "done" and "2 segment recon tasks" in outcome.detail
    tasks = [task for task in ctx.reload()["tasks"].values() if task["type"] == "recon"]
    assert sorted(task["meta"]["segment"] for task in tasks) == [1, 2]
    again = STEP_FUNCTIONS["recon:segments"](ctx, "recon:segments", None)
    assert "0 segment recon tasks" in again.detail  # idempotent
    task_id = next(key for key, task in ctx.state["tasks"].items() if task["type"] == "recon")
    prompt = (ctx.task_dir(task_id) / "prompt.md").read_text(encoding="utf-8")
    assert "Scoped surfaces" in prompt


def test_merge_takes_the_surfaces_of_every_recon_task(tmp_path, runs):
    ctx = segmented_ctx(tmp_path, runs)
    with state.transaction(ctx) as tx:
        tx.state["phase"] = "recon"
    phases._enter_recon(ctx)
    STEP_FUNCTIONS["recon:segments"](ctx, "recon:segments", None)
    tasks = sorted(ctx.reload()["tasks"].items())

    def result(kind, files):
        return {
            "kind": kind,
            "summary_md": f"{kind} summary",
            "facts": [],
            "surfaces": [surface(f"s{i}", file) for i, file in enumerate(files)],
            "classes_of_interest": ["sqli"],
            "sensitive_data": [],
            "uncertainties": [],
        }

    with state.transaction(ctx) as tx:
        for task_id, _task in tasks:
            tx.state["tasks"][task_id]["status"] = "done"
    for task_id, task in tasks:
        segment = (task.get("meta") or {}).get("segment")
        files = [f"app/seg{segment}.py", "app/shared.py"] if segment else ["app/routes.py"]
        write_json(ctx.task_dir(task_id) / "result.json", result(task["meta"]["kind"], files))
    ctx.reload()
    summary = merge_recon(ctx)
    surfaces = json.loads((ctx.run_dir / "recon/surfaces.json").read_text("utf-8"))["surfaces"]
    files = {item["file"] for item in surfaces}
    assert {"app/seg1.py", "app/seg2.py", "app/shared.py", "app/routes.py"} <= files
    assert summary["results"] == len(tasks)
    architecture = (ctx.run_dir / "recon/architecture.md").read_text("utf-8")
    assert architecture.count("surfaces summary") == 1  # the summary of the first pass only


def test_the_critic_of_a_large_ledger_is_split(tmp_path, runs, monkeypatch):
    ctx = segmented_ctx(tmp_path, runs)
    seed(ctx, [surface(f"S{i:03d}", f"app/f{i}.py") for i in range(40)], CLASSES)
    plan.plan_ledger(ctx)
    monkeypatch.setattr(segments, "CRITIC_UNITS", 50)
    monkeypatch.setattr(
        segments, "critic_chunks", lambda units, found, size=50: _chunks(units, size)
    )
    with state.transaction(ctx) as tx:
        tx.state["phase"] = "hunt"
    first = plan.create_critic(ctx, 1)
    critics = [task for task in ctx.reload()["tasks"].values() if task["type"] == "critic"]
    assert first is not None and len(critics) > 1
    assert {task["meta"].get("chunk") for task in critics} == set(range(1, len(critics) + 1))
    assert plan.create_critic(ctx, 1) == first  # idempotent
    narrow = critic_input(ctx, load_ledger(ctx)[:3], 1, files={"app/f1.py"})
    assert {item["file"] for item in narrow["surfaces"]} == {"app/f1.py"}


def _chunks(units, size):
    return [units[i : i + size] for i in range(0, len(units), size)]


# ---------------------------------------------------------------------------------------------
# Report scope


def test_scope_text_says_when_a_deep_audit_is_not_deep():
    model = ReportModel(
        run_id="r", run_lang="en", generated_at="", kalkan_version="1", state_available=True
    )
    assert scope_text(model, "en") == ""
    model.profile, model.plan_level = "deep", "folder"
    assert scope_text(model, "en") == "folder level — this is not a deep audit"
    assert scope_text(model, "tr") == "folder düzeyi — bu bir derin tarama değildir"
    assert ("partial_coarse_plan", {"level": "folder"}) in partial_reasons(model)
    model.plan_level, model.segments = "file", 68
    model.budget, model.budget_scaled_from, model.ceiling_deferred = (
        {"max": 5778, "used": 9},
        400,
        3,
    )
    text = scope_text(model, "en")
    assert text == (
        "file level · 68 segments · budget raised from 400 to 5778 tasks · "
        "3 units deferred at the budget ceiling"
    )
    assert all(key != "partial_coarse_plan" for key, _ in partial_reasons(model))
