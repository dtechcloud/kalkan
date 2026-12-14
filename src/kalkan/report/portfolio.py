# SPDX-License-Identifier: MIT
"""A local portfolio of archived reports. Original findings and decisions stay separate."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import date
from html import escape
from pathlib import Path
from typing import Any

from kalkan.errors import ValidationError
from kalkan.findings.merge import is_duplicate, read_json, severity_of
from kalkan.findings.validate import validate_findings
from kalkan.report.dashboard import _STYLE
from kalkan.report.history import _row
from kalkan.run.ids import resolve_run

_GROUP = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")
_STATES = ("open", "in_progress", "accepted", "fixed")


def register(commands: argparse._SubParsersAction) -> None:
    parser = commands.add_parser("portfolio", help="Group findings across related saved reports.")
    parser.add_argument("runs", nargs="+", metavar="RUN_ID", help="related runs, oldest first")
    parser.add_argument("--review", type=Path, help="local grouping and decision JSON")
    parser.add_argument("--lang", choices=("en", "tr"), default="en", help="HTML language")
    formats = parser.add_mutually_exclusive_group()
    formats.add_argument("--template", action="store_true", help="write editable JSON to stdout")
    formats.add_argument("--html", action="store_true", help="write a local portfolio to stdout")
    formats.add_argument("--json", action="store_true", help="write grouped records to stdout")
    formats.add_argument("--ci", action="store_true", help="JSON changes for same-scope revisions")
    formats.add_argument(
        "--benchmark", type=Path, metavar="LABELS", help="score against human labels"
    )
    formats.add_argument(
        "--share",
        action="store_true",
        help="export a standalone aggregate-only HTML summary to stdout",
    )
    parser.set_defaults(func=_command)


def _read(run: Path) -> tuple[dict, list]:
    try:
        summary = _row(run)
        findings = read_json(
            run / "report/findings.json", max_bytes=64 * 1024 * 1024, enforce_limits=False
        )
        if validate_findings(findings):
            raise ValidationError(f"{run.name}: invalid saved findings")
    except (OSError, RecursionError, ValueError) as exc:
        raise ValidationError(f"{run.name}: cannot read the saved report") from exc
    items = [f for f in findings if not is_duplicate(f)]
    counts = Counter(f["verdict"] for f in items)
    if (counts["confirmed"], counts["needs_validation"], counts["rejected"]) != (
        summary["confirmed"],
        summary["pending"],
        summary["rejected"],
    ):
        raise ValidationError(f"{run.name}: saved findings and summary counts differ")
    return summary, items


def _decision(raw: object, last: str, current: bool, today: date) -> dict:
    if not isinstance(raw, dict) or raw.keys() - {
        "owner",
        "state",
        "reason",
        "review_on",
        "verified_run",
    }:
        raise ValidationError("invalid decision fields")
    owner, reason = raw.get("owner", ""), raw.get("reason", "")
    state = raw.get("state", "open")
    if state not in _STATES or not all(
        isinstance(v, str) and len(v) <= 500 and v.isprintable() for v in (owner, reason)
    ):
        raise ValidationError("invalid owner, state or reason")
    deadline = raw.get("review_on")
    when = None
    if deadline is not None:
        try:
            when = date.fromisoformat(deadline)
        except (TypeError, ValueError) as exc:
            raise ValidationError("review_on must be an ISO date") from exc
        if when.isoformat() != deadline:
            raise ValidationError("review_on must use YYYY-MM-DD")
    verified = raw.get("verified_run")
    if state != "open" and not (owner.strip() and reason.strip()):
        raise ValidationError("a decision needs an owner and reason")
    if state == "accepted" and not deadline:
        raise ValidationError("accepted risk requires review_on")
    if state == "fixed" and (not isinstance(verified, str) or not verified):
        raise ValidationError("a verified fix requires verified_run")
    if state != "fixed" and verified is not None:
        raise ValidationError("verified_run applies only to fixed decisions")
    due = when is not None and when <= today
    if state == "fixed" and (last != verified or current):
        due = True
    return {
        "state": state,
        "owner": owner,
        "reason": reason,
        "review_on": deadline,
        "verified_run": verified,
        "review_due": due,
    }


def portfolio(runs: list[Path], review: dict, today: date) -> dict[str, Any]:
    if len(runs) < 2 or len(set(runs)) != len(runs):
        raise ValidationError("select at least two distinct runs in the same project")
    if not isinstance(review, dict) or review.keys() - {"assignments", "decisions"}:
        raise ValidationError("use assignments and decisions in the review file")
    overrides = review.get("assignments", {})
    decisions = review.get("decisions", {})
    if not isinstance(overrides, dict) or not isinstance(decisions, dict):
        raise ValidationError("expected JSON objects for assignments and decisions")
    groups = defaultdict(list)
    summaries = []
    assignments = {}
    for run in runs:
        summary, items = _read(run)
        summaries.append(summary)
        for item in items:
            ref = f"{run.name}/{item['id']}"
            if ref in assignments:
                raise ValidationError("ambiguous finding ID in a saved report")
            identity = item.get("fingerprint") or ref
            digest = hashlib.sha256(identity.encode()).hexdigest()[:24]
            key = overrides.get(ref, digest)
            if not isinstance(key, str) or not _GROUP.fullmatch(key):
                raise ValidationError("expected a short group ID with letters, digits, . - or _")
            assignments[ref] = key
            groups[key].append(
                {
                    "run_id": run.name,
                    "id": item["id"],
                    "title": item["title"],
                    "verdict": item["verdict"],
                    "severity": severity_of(item),
                }
            )
    if overrides.keys() - assignments.keys() or decisions.keys() - groups.keys():
        raise ValidationError("review references unknown records or groups")
    rows = []
    last = runs[-1].name
    run_ids = {run.name for run in runs}
    for key, sources in groups.items():
        active = {s["run_id"] for s in sources if s["verdict"] != "rejected"}
        decision = _decision(decisions.get(key, {}), last, last in active, today)
        if decision["state"] == "fixed":
            if decision["verified_run"] not in run_ids:
                raise ValidationError("verified_run must be among the selected runs")
            if not summaries[-1]["complete"] or summaries[-1]["partial"]:
                decision["review_due"] = True
        verdicts = {s["verdict"] for s in sources}
        verdict = next(v for v in ("confirmed", "needs_validation", "rejected") if v in verdicts)
        rows.append(
            {
                "key": key,
                "verdict": verdict,
                "mixed": len(verdicts) > 1,
                "open_records": sum(s["verdict"] != "rejected" for s in sources),
                "sources": sources,
                "decision": decision,
            }
        )
    rows.sort(key=lambda row: (row["verdict"], -row["open_records"], row["key"]))
    return {
        "runs": [
            {
                k: r[k]
                for k in (
                    "run_id",
                    "profile",
                    "version",
                    "partial",
                    "complete",
                    "active_seconds",
                    "estimated_cost_usd",
                    "complete_tokens",
                )
            }
            for r in summaries
        ],
        "confirmed_groups": sum(row["verdict"] == "confirmed" for row in rows),
        "pending_groups": sum(row["verdict"] == "needs_validation" for row in rows),
        "mixed_groups": sum(row["mixed"] for row in rows),
        "open_records": sum(row["open_records"] for row in rows),
        "open_groups": sum(bool(row["open_records"]) for row in rows),
        "rejected_records": sum(r["rejected"] for r in summaries),
        "review_due": sum(row["decision"]["review_due"] for row in rows),
        "groups": rows,
    }


def template(data: dict) -> dict:
    return {
        "assignments": {
            f"{s['run_id']}/{s['id']}": row["key"] for row in data["groups"] for s in row["sources"]
        },
        "decisions": {
            row["key"]: {k: v for k, v in row["decision"].items() if k != "review_due"}
            for row in data["groups"]
        },
    }


def render(data: dict, lang: str) -> str:
    def t(en, tr):
        return tr if lang == "tr" else en

    title = t("Combined audit report", "Birleşik denetim raporu")
    cards = [
        (t("Reports", "Rapor"), len(data["runs"])),
        (t("Open records", "Açık kayıt"), data["open_records"]),
        (t("Groups with open records", "Açık kayıt içeren grup"), data["open_groups"]),
        (t("Rejected records", "Reddedilen kayıt"), data["rejected_records"]),
    ]
    stats = "".join(
        f"<article><span>{label}</span><strong>{n}</strong></article>" for label, n in cards
    )
    rows = []
    sections = []
    last_verdict = None
    states = {
        "open": t("Open", "Açık"),
        "in_progress": t("In progress", "İşlemde"),
        "accepted": t("Accepted risk", "Kabul edilen risk"),
        "fixed": t("Marked fixed", "Düzeltildi olarak işaretlendi"),
    }
    for row in data["groups"]:
        d = row["decision"]
        values = [d["owner"], d["reason"], d["review_on"], d["verified_run"]]
        meta = " · ".join(escape(v) for v in values if v)
        due = t("Review due", "İnceleme gerekli") if d["review_due"] else ""
        sources = row["sources"]
        first = next(s for s in sources if s["verdict"] == row["verdict"])
        verdict = {
            "confirmed": t("Confirmed", "Doğrulanmış"),
            "needs_validation": t("Pending", "Bekleyen"),
            "rejected": t("Rejected", "Reddedilmiş"),
        }[row["verdict"]]
        if last_verdict != row["verdict"]:
            last_verdict = row["verdict"]
            sections.append(f'<a href="#{last_verdict}">{verdict}</a>')
            rows.append(f'<h2 id="{last_verdict}">{verdict}</h2>')
        if row["mixed"]:
            verdict += t(" · mixed verdicts", " · farklı kararlar")
        state = states[d["state"]] if row["open_records"] or d["state"] != "open" else ""
        status = " · ".join(v for v in (verdict, due or state) if v)
        info_line = " · ".join(v for v in (escape(row["key"]), state, meta) if v)
        detail = "".join(
            f"<p><small>{escape(s['run_id'])} / {escape(s['id'])}</small><br>"
            f"{escape(s['title'])} · {escape(s['verdict'])} · {escape(s['severity'] or '—')}</p>"
            for s in sources
        )
        rows.append(
            f'<details class="box"><summary>{escape(first["title"])} · '
            f"{len(sources)} {t('records', 'kayıt')} · <em>{status}</em>"
            f"</summary><p>{info_line}</p>{detail}</details>"
        )
    partial = sum(r["partial"] or not r["complete"] for r in data["runs"])
    note = t("Partial or unfinished reports", "Kısmi veya yarım rapor")
    info = t(
        "Check group membership before acting. Original verdicts are preserved.",
        "Grupları karar vermeden önce kontrol et. Kaynak kararları korunur.",
    )
    return f"""<!doctype html><html lang="{lang}"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{title}</title><style>{_STYLE}details p{{max-width:none}}
nav{{display:flex;gap:18px;margin-top:24px;flex-wrap:wrap}}a{{color:#ffb882}}
h2{{margin:28px 0 0}}details.box{{margin-top:10px;padding:14px}}</style>
<main><header><b>◆ kalkan</b></header><h1>{title}</h1><section>{stats}</section>
<p>{t("Confirmed groups", "Doğrulanmış gruplar")} · {data["confirmed_groups"]}
 · {t("Pending groups", "Bekleyen gruplar")} · {data["pending_groups"]}
 · {t("Decisions due for review", "Yeniden inceleme bekleyen karar")} · {data["review_due"]}</p>
<p>{note} · {partial} / {len(data["runs"])} · {info}</p>
<nav>{"".join(sections)}</nav>{"".join(rows)}</main></html>"""


def transitions(data: dict) -> dict:
    """Compare the final two scopes only when the caller requests a chronological view."""
    previous, latest = data["runs"][-2:]
    old, new = previous["run_id"], latest["run_id"]
    changes = Counter()
    results = []
    incomplete = any(r["partial"] or not r["complete"] for r in (previous, latest))
    for group in data["groups"]:
        decision = group["decision"]
        active = {s["run_id"] for s in group["sources"] if s["verdict"] != "rejected"}
        if new in active:
            change = "continuing" if old in active else "reappeared" if len(active) > 1 else "new"
        elif old in active:
            if decision["state"] == "fixed" and not decision["review_due"]:
                change = "verified_fixed"
            elif any(s["run_id"] == new for s in group["sources"]):
                change = "rejected"
            else:
                change = "unassessed" if incomplete else "not_observed"
        else:
            change = "historical"
        changes[change] += 1
        results.append(
            {"key": group["key"], "change": change, "review_due": decision["review_due"]}
        )
    return {
        "partial_or_incomplete": incomplete,
        "needs_review": bool(
            incomplete
            or data["review_due"]
            or changes["new"]
            or changes["reappeared"]
            or changes["not_observed"]
        ),
        "changes": dict(changes),
        "groups": results,
    }


def benchmark(data: dict, labels: dict) -> dict:
    """Evaluate confirmed groups against independent positive and negative labels."""
    if (
        not isinstance(labels, dict)
        or not labels
        or not all(_GROUP.fullmatch(key) and type(value) is bool for key, value in labels.items())
    ):
        raise ValidationError("expected a nonempty JSON object of group IDs to boolean labels")
    positives = {k for k, value in labels.items() if value}
    predictions = {r["run_id"]: set() for r in data["runs"]}
    for group in data["groups"]:
        for source in group["sources"]:
            if source["verdict"] == "confirmed":
                predictions[source["run_id"]].add(group["key"])
    scores = []
    for run in data["runs"]:
        found = predictions[run["run_id"]]
        labeled = found.intersection(labels)
        tp = len(labeled & positives)
        scores.append(
            {
                **run,
                "true_positive": tp,
                "false_positive": len(labeled) - tp,
                "false_negative": len(positives) - tp,
                "unlabeled": len(found - labeled),
                "precision": round(tp / len(labeled), 4) if labeled else None,
                "recall": round(tp / len(positives), 4) if positives else None,
            }
        )
    samples = list(predictions.values())
    union = set.union(*samples)
    return {
        "scores": scores,
        "label_count": len(labels),
        "confirmed_stability": round(len(set.intersection(*samples)) / len(union), 4)
        if union
        else None,
    }


def share(data: dict, lang: str, today: date) -> str:
    """Render only static labels and numeric aggregates. No source strings or embedded JSON."""
    from kalkan import __version__

    def t(en: str, tr: str) -> str:
        return tr if lang == "tr" else en

    title = t("Audit overview", "Denetim özeti")
    total = len(data["runs"])
    gaps = sum(r["partial"] or not r["complete"] for r in data["runs"])
    cards = [
        (t("Reports", "Rapor"), total),
        (t("Partial or unfinished", "Kısmi veya yarım"), gaps),
        (t("Confirmed groups", "Doğrulanmış grup"), data["confirmed_groups"]),
        (t("Pending groups", "Bekleyen grup"), data["pending_groups"]),
    ]
    stats = "".join(
        f"<article><span>{label}</span><strong>{n}</strong></article>" for label, n in cards
    )
    metrics = [
        (t("Non-rejected records", "Reddedilmeyen kayıt"), data["open_records"]),
        (
            t("Distinct groups with active records", "Aktif kayıt içeren tekil grup"),
            data["open_groups"],
        ),
        (t("Groups with different verdicts", "Farklı kararlar içeren grup"), data["mixed_groups"]),
        (t("Rejected records", "Reddedilen kayıt"), data["rejected_records"]),
        (t("Decisions due for review", "Yeniden inceleme bekleyen karar"), data["review_due"]),
    ]
    lines = "".join(
        f'<div class="bar"><span>{label}</span><b>{value}</b></div>' for label, value in metrics
    )
    note = t(
        "Counts cover the selected reports only. A confirmed group has at least one "
        "confirmed record. Historical records may have since been resolved.",
        "Sayılar yalnız seçilen raporları kapsar. Doğrulanmış bir grupta en az bir "
        "doğrulanmış kayıt bulunur. Geçmiş kayıtlar sonradan çözümlenmiş olabilir.",
    )
    return f"""<!doctype html><html lang="{lang}"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{title}</title><style>{_STYLE}</style>
<main><header><b>◆ kalkan</b><small>{today.isoformat()} · v{__version__}</small></header>
<h1>{title}</h1><section>{stats}</section><div class="box">{lines}</div>
<p>{note}</p></main></html>"""


def _command(args: argparse.Namespace) -> int:
    try:
        review = read_json(args.review, enforce_limits=False) if args.review else {}
    except (OSError, ValueError, RecursionError) as exc:
        raise ValidationError("cannot load review file") from exc
    data = portfolio([resolve_run(name) for name in args.runs], review, date.today())
    if args.share:
        print(share(data, args.lang, date.today()))
        return 0
    if args.benchmark:
        try:
            labels = read_json(args.benchmark, enforce_limits=False)
        except (OSError, ValueError, RecursionError) as exc:
            raise ValidationError("cannot load independent labels") from exc
        print(json.dumps(benchmark(data, labels), sort_keys=True))
        return 0
    if args.ci:
        result = transitions(data)
        print(json.dumps(result, sort_keys=True))
        return int(result["needs_review"])
    if args.html:
        print(render(data, args.lang))
    elif args.json or args.template:
        print(json.dumps(template(data) if args.template else data, ensure_ascii=False, indent=2))
    else:
        print(
            f"{data['open_records']} open records in {data['open_groups']} groups, "
            f"{data['rejected_records']} rejected records, {data['review_due']} reviews due"
        )
    return 0
