# SPDX-License-Identifier: MIT
"""Run history and dashboard tests."""

import json

from kalkan.cli import main
from kalkan.report.history import history


def report(root, day=1, **extra):
    name = f"202612{day:02d}T120000Z-shop-a1b2"
    folder = root / name / "report"
    folder.mkdir(parents=True)
    doc = {
        "run_id": name,
        "profile": "deep",
        "complete": True,
        "partial": True,
        "counts": {"by_verdict": {"confirmed": 2, "needs_validation": 1}},
        **extra,
    }
    path = folder / "summary.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_run_history_reads_only_summaries(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("KALKAN_RUNS_DIR", str(tmp_path))
    report(tmp_path)
    report(tmp_path, 2).write_text("broken", encoding="utf-8")
    report(tmp_path, 3).unlink()
    report(tmp_path, 4, run={"usage": {"tokens": {"input_tokens": 10, "output_tokens": 5}}})
    assert main(["run", "history", "--json", "--filter", "SHOP"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["missing"]) == len(data["invalid"]) == 1
    assert [row["tokens"] for row in data["runs"]] == [15, None]
    assert history(tmp_path, limit=1)["runs"] == data["runs"][:1]
    assert not history(tmp_path, query="never")["runs"]
    assert main(["run", "history"]) == 0
    assert "2 reports" in capsys.readouterr().out
    assert not (tmp_path / "LATEST").exists()


def test_coverage_counts_reports_and_manifest_occurrences_separately(tmp_path):
    report(
        tmp_path,
        coverage={"units": 18, "open": 4, "by_status": {"blocked": 3, "deferred": 1}},
        partial_reasons=[{"code": "ledger_open"}] * 2,
        coverage_gaps={"unchecked_manifests": [{"ecosystem": "NuGet"}] * 3},
    )
    report(tmp_path, 2, coverage=None)
    data = history(tmp_path)
    assert data["partial_reasons"] == {"ledger_open": 1}
    assert data["unchecked_manifests"] == {"NuGet": 3}
    assert data["runs"][0]["coverage"]["open"] is None
    assert data["runs"][1]["coverage"]["blocked"] == 3


def test_engine_shares_use_only_measured_time_in_each_group(tmp_path):
    report(
        tmp_path,
        engines=[
            {"group": "scans", "engine": "one", "duration_seconds": 3},
            {"group": "scans", "engine": "two", "duration_seconds": 1},
            {"group": "scans", "engine": "skip", "status": "skipped", "duration_seconds": 4},
            {"group": "scans", "engine": "bad", "duration_seconds": -1},
            {"group": "sca", "engine": "three", "duration_seconds": 0},
        ],
    )
    timings = history(tmp_path)["engine_times"]
    assert [item["share_percent"] for item in timings] == [75, 25, None]


def test_dashboard_escapes_report_data_and_uses_no_remote_assets(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("KALKAN_RUNS_DIR", str(tmp_path))
    report(tmp_path, profile="<script>bad()</script>", target={"source": "hidden-target"})
    assert main(["run", "history", "--html", "--lang", "tr"]) == 0
    html = capsys.readouterr().out
    assert "Denetim geçmişi" in html and "&lt;script&gt;" in html
    assert html.count("<script>") == 1 and "hidden-target" not in html
    assert "https://" not in html and "src=" not in html


def test_coverage_follow_up_counts_gaps_and_preserves_old_summaries(tmp_path):
    report(tmp_path, partial_reasons=[{"code": "ledger_open", "n": 5}] * 2)
    report(tmp_path, 2, complete=False, partial_reasons=[{"code": "ledger_open"}])
    report(tmp_path, 3, partial=False)
    report(tmp_path, 4)
    data = history(tmp_path)
    assert data["completed_partial"] == 2
    assert data["coverage_follow_up"] == [
        {"code": "ledger_open", "reports": 2, "items": None},
        {"code": "unknown", "reports": 1, "items": None},
    ]
    assert data["runs"][-1]["coverage"]["reason_counts"] == {"ledger_open": 5}
    assert history(tmp_path, limit=1)["completed_partial"] == 1


def test_dashboard_filter_uses_opaque_keys_and_escapes_labels(tmp_path):
    from kalkan.report.dashboard import render_dashboard

    report(tmp_path, partial_reasons=[{"code": '"><script>bad()</script>', "n": 2}])
    report(tmp_path, 2, partial_reasons=[{"code": "unchecked_manifests", "n": 3}])
    data = history(tmp_path)
    for lang, title in (("en", "Coverage follow-up"), ("tr", "Kapsam takibi")):
        html = render_dashboard(data, lang)
        assert title in html
        assert 'data-show="0"' in html and 'data-gaps="0 partial"' in html
        assert "&lt;script&gt;" in html and html.count("<script>") == 1
        assert 'value="partial"' in html
    assert "3 kayıt" in html
    assert "Kilit dosyalarını" in html


def test_nuget_details_preserve_unknowns_and_omit_paths(tmp_path):
    from kalkan.report.dashboard import render_dashboard

    report(
        tmp_path,
        coverage_gaps={
            "unchecked_manifests": [
                {"ecosystem": "NuGet", "file": "private.csproj", "exact_pins": 3, "ranges": 1},
                {"ecosystem": "NuGet", "exact_pins": 4},
                {"ecosystem": "npm", "exact_pins": 9},
            ]
        },
    )
    data = history(tmp_path)
    assert data["runs"][0]["coverage"]["nuget"] == {"manifests": 2, "exact_pins": 7, "ranges": None}
    html = render_dashboard(data, "tr")
    assert "7 sabit sürüm" in html and "— sürüm aralığı" in html
    assert "private.csproj" not in html and "private.csproj" not in json.dumps(data)


def test_history_estimates_keep_samples_separate_and_hold_out_latest(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("KALKAN_RUNS_DIR", str(tmp_path))
    for n in (1, 2, 3, 4):
        report(
            tmp_path,
            n,
            complete=n != 4,
            run={
                "usage": {
                    "rounds": 2,
                    "rounds_with_cost": 2 if n != 2 else 1,
                    "cost_usd": n,
                    "active_seconds": 10 * n,
                    "tokens": {"input_tokens": n, "output_tokens": 2},
                    "rounds_with_tokens": 2 if n == 2 else 1,
                }
            },
        )
    args = ["run", "history", "--estimate", "deep", "--json"]
    assert main(args) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["completed"] == data["partial"] == 3
    metrics = data["metrics"]
    assert metrics["active_seconds"]["last_minus_prior_median"] == 15
    assert metrics["estimated_cost_usd"]["range"] == [1, 3]
    assert metrics["complete_tokens"]["median"] is None
    assert main([*args, "--filter", "never"]) == 0
    assert json.loads(capsys.readouterr().out)["completed"] == 0
