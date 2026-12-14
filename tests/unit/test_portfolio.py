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
    assert "Birleşik denetim raporu" in capsys.readouterr().out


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
