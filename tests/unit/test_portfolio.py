# SPDX-License-Identifier: MIT
"""Cross-run reporting, human attribution and decision expiry."""

import json
from datetime import date
from pathlib import Path

import pytest

from kalkan.cli import main
from kalkan.errors import ValidationError
from kalkan.report.portfolio import portfolio, render, template

TODAY = date(2026, 12, 14)


@pytest.fixture
def runs(tmp_path, monkeypatch):
    monkeypatch.setenv("KALKAN_RUNS_DIR", str(tmp_path))
    source = Path(__file__).resolve().parents[1] / "golden/report/expected/findings.json"
    data = json.loads(source.read_text(encoding="utf-8"))
    result = []
    for i in (1, 2):
        folder = tmp_path / f"2026120{i}T120000Z-shop-a1b2"
        report = folder / "report"
        report.mkdir(parents=True)
        result.append(folder)
        (report / "findings.json").write_text(json.dumps(data))
        summary = {
            "run_id": folder.name,
            "complete": True,
            "partial": i == 2,
            "counts": {"by_verdict": {"confirmed": 2, "needs_validation": 1, "rejected": 1}},
        }
        (report / "summary.json").write_text(json.dumps(summary))
    return result


def test_portfolio_has_reversible_grouping(runs, capsys):
    args = ["run", "portfolio", *(r.name for r in runs)]
    assert main([*args, "--template"]) == 0
    edit = json.loads(capsys.readouterr().out)
    assert len(edit["assignments"]) == 8
    assert main([*args, "--json"]) == 0
    original = json.loads(capsys.readouterr().out)
    assert original["open_groups"] == 3 and original["open_records"] == 6
    assert original["rejected_records"] == 2
    row = next(g for g in original["groups"] if g["open_records"])
    ref = row["sources"][0]
    edit["assignments"][f"{ref['run_id']}/{ref['id']}"] = "separate"
    assert portfolio(runs, edit, TODAY)["open_groups"] == 4
    assert portfolio(runs, {}, TODAY) == original
    assert main([*args, "--html", "--lang", "tr"]) == 0
    html = capsys.readouterr().out
    assert "Birleşik denetim raporu" in html
    for key in ("confirmed", "needs_validation", "rejected"):
        assert f'href="#{key}"' in html and html.count(f'id="{key}"') == 1
    assert "Yeniden inceleme bekleyen karar" in html


def test_decisions_expire_without_changing_the_sources(runs):
    edit = template(portfolio(runs, {}, TODAY))
    key = next(iter(edit["decisions"]))
    edit["decisions"][key] = {
        "state": "accepted",
        "owner": "<script>",
        "review_on": "2026-12-14",
        "reason": "Review again",
    }
    data = portfolio(runs, edit, TODAY)
    assert data["review_due"] == 1
    html = render(data, "en")
    assert "&lt;script&gt;" in html and "<script>" not in html
    edit["decisions"][key].update(state="fixed", verified_run=runs[-1].name, review_on=None)
    assert portfolio(runs, edit, TODAY)["review_due"] == 1
    edit["decisions"][key].update(state="accepted", verified_run=None)
    with pytest.raises(ValidationError):
        portfolio(runs, edit, TODAY)


def test_portfolio_rejects_unknown_review_keys_and_missing_inputs(runs):
    with pytest.raises(ValidationError):
        portfolio(runs, {"assignments": {"unknown": "g"}}, TODAY)
    with pytest.raises(ValidationError):
        portfolio([runs[0], runs[0]], {}, TODAY)
    (runs[1] / "report/findings.json").write_text("[]")
    with pytest.raises(ValidationError, match="counts differ"):
        portfolio(runs, {}, TODAY)


def test_ci_requires_explicit_review_and_current_complete_coverage(runs, capsys):
    from kalkan.report.portfolio import transitions

    report = runs[-1] / "report"
    path = report / "findings.json"
    records = json.loads(path.read_text())
    path.write_text(json.dumps([r for r in records if r["verdict"] != "needs_validation"]))
    summary = report / "summary.json"
    current = json.loads(summary.read_text())
    current["counts"]["by_verdict"]["needs_validation"] = 0
    summary.write_text(json.dumps(current))
    assert main(["run", "portfolio", *(r.name for r in runs), "--ci"]) == 1
    change = json.loads(capsys.readouterr().out)
    assert change["changes"]["unassessed"] == 1
    key = next(g["key"] for g in change["groups"] if g["change"] == "unassessed")
    edit = {
        "decisions": {
            key: {
                "state": "fixed",
                "verified_run": runs[-1].name,
                "owner": "team",
                "reason": "verified independently",
            }
        }
    }
    assert transitions(portfolio(runs, edit, TODAY))["changes"]["unassessed"] == 1
    current["partial"] = False
    summary.write_text(json.dumps(current))
    assert transitions(portfolio(runs, {}, TODAY))["changes"]["not_observed"] == 1
    result = transitions(portfolio(runs, edit, TODAY))
    assert result["changes"]["verified_fixed"] == 1 and not result["needs_review"]


def test_independent_labels_include_missed_groups_and_exclude_unknowns(runs):
    from kalkan.report.portfolio import benchmark

    data = portfolio(runs, {}, TODAY)
    confirmed = [g["key"] for g in data["groups"] if g["verdict"] == "confirmed"]
    result = benchmark(data, {confirmed[0]: True, "missed": True})
    assert result["confirmed_stability"] == 1
    assert result["scores"][0]["recall"] == 0.5
    assert result["scores"][0]["precision"] == 1
    assert result["scores"][0]["unlabeled"] == 1
    result = benchmark(data, {confirmed[0]: True, confirmed[1]: False})
    assert result["scores"][0]["precision"] == 0.5
    assert result["scores"][1]["partial"]
    with pytest.raises(ValidationError):
        benchmark(data, {confirmed[0]: "yes"})


def test_share_omits_arbitrary_user_controlled_text(runs, capsys):
    from kalkan.report.portfolio import share

    data = portfolio(runs, {}, TODAY)
    data["groups"][0]["decision"]["owner"] = "PRIVATE_OWNER"
    data["groups"][0]["decision"]["reason"] = "PRIVATE_REASON"
    data["groups"][0]["sources"][0]["title"] = "PRIVATE_TITLE"
    data["runs"][0]["version"] = "PRIVATE_VERSION"
    html = share(data, "tr", TODAY)
    assert "Denetim özeti" in html and "Kısmi veya yarım" in html
    assert "PRIVATE" not in html and "shop" not in html and "<script" not in html
    assert data["groups"][0]["key"] not in html
    assert main(["run", "portfolio", *(r.name for r in runs), "--share"]) == 0
    assert "Audit overview" in capsys.readouterr().out
