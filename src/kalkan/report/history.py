# SPDX-License-Identifier: MIT
"""Local run history. Read only existing summary files, never targets or finding text."""

from __future__ import annotations

import stat
from collections import Counter
from pathlib import Path
from statistics import median
from typing import Any

from kalkan.errors import KalkanError, ValidationError
from kalkan.findings.merge import read_json
from kalkan.run import ids


def _count(value: object) -> int | None:
    return value if type(value) is int and 0 <= value < 2**63 else None


def _map(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _label(value: object) -> str:
    return "".join(c for c in value[:80] if c.isprintable()) if isinstance(value, str) else ""


def _nuget(gaps: object) -> dict[str, int | None] | None:
    """Count manifest occurrences, without retaining project names or local paths."""
    if not isinstance(gaps, list):
        return None
    rows = [item for item in gaps if _map(item).get("ecosystem") == "NuGet"]
    if not rows:
        return None
    result: dict[str, int | None] = {"manifests": len(rows)}
    for key in ("exact_pins", "ranges"):
        values = [_count(row.get(key)) for row in rows]
        result[key] = None if None in values else sum(values)
    return result


def _coverage(doc: dict[str, Any]) -> dict[str, Any]:
    ledger = _map(doc.get("coverage"))
    by_status = _map(ledger.get("by_status"))
    reasons = doc.get("partial_reasons")
    gaps = _map(doc.get("coverage_gaps")).get("unchecked_manifests")
    counts = {}
    if isinstance(reasons, list):
        for reason in reasons:
            code = _label(_map(reason).get("code")) or "unknown"
            n = _count(_map(reason).get("n"))
            if code in counts and counts[code] != n:
                n = None
            counts[code] = n
    if "ledger_open" in counts and counts["ledger_open"] is None:
        counts["ledger_open"] = _count(ledger.get("open"))
    if "unchecked_manifests" in counts and counts["unchecked_manifests"] is None and gaps:
        if isinstance(gaps, list):
            counts["unchecked_manifests"] = len(gaps)
    return {
        "units": _count(ledger.get("units")),
        "open": _count(ledger.get("open")),
        "blocked": _count(by_status.get("blocked")) if ledger else None,
        "deferred": _count(by_status.get("deferred")) if ledger else None,
        "reasons": sorted(counts),
        "reason_counts": counts,
        "nuget": _nuget(gaps),
        "unchecked_manifests": dict(
            Counter(_label(_map(gap).get("ecosystem")) or "unknown" for gap in gaps)
        )
        if isinstance(gaps, list)
        else {},
    }


def _timings(doc: dict[str, Any]) -> list[dict[str, Any]]:
    entries = doc.get("engines")
    values = []
    if isinstance(entries, list):
        for entry in entries:
            engine = _map(entry)
            seconds = engine.get("duration_seconds")
            name = _label(engine.get("engine"))
            if not name or type(seconds) not in (int, float) or not 0 <= seconds < 2**63:
                continue
            if engine.get("status") == "skipped":
                continue
            values.append(
                {
                    "engine": name,
                    "group": _label(engine.get("group")) or "other",
                    "seconds": seconds,
                }
            )
    return values


def _breakdown(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    totals = Counter()
    samples = Counter()
    groups = Counter()
    for row in rows:
        for event in row["timings"]:
            key = event["group"], event["engine"]
            totals[key] += event["seconds"]
            samples[key] += 1
            groups[key[0]] += event["seconds"]
    return [
        {
            "group": group,
            "engine": engine,
            "samples": samples[group, engine],
            "seconds": round(seconds, 3),
            "share_percent": round(100 * seconds / groups[group], 1) if groups[group] else None,
        }
        for (group, engine), seconds in totals.most_common()
    ]


def _accounting(usage: dict[str, Any]) -> dict[str, Any]:
    rounds = _count(usage.get("rounds"))
    cost = usage.get("cost_usd")
    tokens = _map(usage.get("tokens"))
    full_cost = (
        rounds
        and _count(usage.get("rounds_with_cost")) == rounds
        and type(cost) in (int, float)
        and 0 <= cost < 2**63
    )
    full_tokens = (
        rounds
        and _count(usage.get("rounds_with_tokens")) == rounds
        and {"input_tokens", "output_tokens"} <= tokens.keys()
        and all(_count(value) is not None for value in tokens.values())
    )
    return {
        "estimated_cost_usd": cost if full_cost else None,
        "complete_tokens": sum(tokens.values()) if full_tokens else None,
    }


def estimates(rows: list[dict], profile: str) -> dict:
    """Use only observed measurements. History rows arrive in descending run order."""
    pool = [r for r in rows if r["complete"] and r["profile"] == profile]
    metrics = {}
    for key in ("active_seconds", "complete_tokens", "estimated_cost_usd"):
        values = [r[key] for r in pool if r[key] is not None]
        metrics[key] = {
            "samples": len(values),
            "range": [min(values), max(values)] if len(values) >= 2 else None,
            "median": median(values) if len(values) >= 2 else None,
            "last_minus_prior_median": (
                round(values[0] - median(values[1:]), 4)
                if len(values) >= 3 and pool[0][key] is not None
                else None
            ),
        }
    return {
        "profile": profile,
        "completed": len(pool),
        "partial": sum(r["partial"] for r in pool),
        "metrics": metrics,
    }


def format_estimates(data: dict) -> str:
    lines = [
        f"{data['profile']}: {data['completed']} completed, {data['partial']} partial",
        "Observed ranges only. Select comparable runs. Costs are estimates.",
    ]
    for name, metric in data["metrics"].items():
        text = f"{name} ({metric['samples']} samples): "
        if metric["range"] is None:
            lines.append(text + "insufficient data")
        else:
            low, high = metric["range"]
            lines.append(text + f"{low} to {high}, median {metric['median']}")
    return "\n".join(lines)


def _row(folder: Path) -> dict[str, Any]:
    report = folder / "report"
    info = report.lstat()
    if not stat.S_ISDIR(info.st_mode) or (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValidationError("not a report directory")
    doc = read_json(report / "summary.json", max_bytes=16 * 1024 * 1024, enforce_limits=False)
    if not isinstance(doc, dict) or doc.get("run_id") != folder.name:
        raise ValidationError("invalid summary")
    counts = _map(_map(doc.get("counts")).get("by_verdict"))
    run = _map(doc.get("run"))
    usage = _map(run.get("usage"))
    tokens = _map(usage.get("tokens"))
    if not counts or type(doc.get("complete")) is not bool or type(doc.get("partial")) is not bool:
        raise ValidationError("missing report counts or status")
    return {
        "run_id": folder.name,
        "profile": _label(doc.get("profile")),
        "version": _label(doc.get("kalkan_version")),
        "renderer_sha256": _label(doc.get("renderer_sha256")) or None,
        "complete": doc["complete"],
        "partial": doc["partial"],
        "coverage": _coverage(doc),
        "timings": _timings(doc),
        "confirmed": _count(counts.get("confirmed")),
        "pending": _count(counts.get("needs_validation")),
        "rejected": _count(counts.get("rejected")),
        **_accounting(usage),
        "active_seconds": _count(usage.get("active_seconds")),
        "elapsed_seconds": _count(run.get("elapsed_seconds")),
        "tokens": sum(_count(value) or 0 for value in tokens.values())
        if tokens and usage.get("rounds_with_tokens", 1)
        else None,
    }


def history(root: Path, *, query: str = "", limit: int | None = None) -> dict[str, Any]:
    """Return newest reports first. Report missing and invalid summaries separately."""
    rows = []
    missing = []
    invalid = []
    try:
        names = sorted(
            (
                p.name
                for p in root.iterdir()
                if ids.is_run_id(p.name) and query.casefold() in p.name
            ),
            reverse=True,
        )
    except FileNotFoundError:
        names = []
    except OSError as exc:
        raise KalkanError("cannot list the runs directory") from exc
    for name in names:
        try:
            rows.append(_row(ids.resolve_run(name, root)))
        except FileNotFoundError:
            missing.append(name)
        except (OSError, KalkanError, RecursionError, ValueError):
            invalid.append(name)
        if limit and len(rows) >= limit:
            break
    reasons = Counter(code for row in rows for code in row["coverage"]["reasons"])
    follow_up = Counter()
    totals = Counter()
    measured = Counter()
    for row in rows:
        counts = row["coverage"]["reason_counts"]
        if row["partial"] and not counts:
            follow_up["unknown"] += 1
        for code, n in counts.items():
            follow_up[code] += 1
            if n is not None:
                totals[code] += n
                measured[code] += 1
    gaps = Counter()
    for row in rows:
        gaps.update(row["coverage"]["unchecked_manifests"])
    return {
        "runs": rows,
        "engine_times": _breakdown(rows),
        "missing": missing,
        "invalid": invalid,
        "partial_reasons": dict(reasons.most_common()),
        "completed_partial": sum(row["complete"] and row["partial"] for row in rows),
        "coverage_follow_up": [
            {
                "code": code,
                "reports": count,
                "items": totals[code] if measured[code] == count else None,
            }
            for code, count in follow_up.most_common()
        ],
        "unchecked_manifests": dict(gaps.most_common()),
    }


def format_history(data: dict[str, Any]) -> str:
    """Summarize reports without conflating completion with coverage."""
    lines = ["RUN  PROFILE  COMPLETE  PARTIAL  CONFIRMED  PENDING  ACTIVE(s)  TOKENS"]
    for row in data["runs"]:
        lines.append(
            "  ".join(
                str(row[key]) if row[key] is not None else "-"
                for key in (
                    "run_id",
                    "profile",
                    "complete",
                    "partial",
                    "confirmed",
                    "pending",
                    "active_seconds",
                    "tokens",
                )
            )
        )
    lines.append(f"Completed with partial coverage  {data['completed_partial']}")
    for key, label in (
        ("partial_reasons", "Reports by gap"),
        ("unchecked_manifests", "Manifests by ecosystem"),
    ):
        if data[key]:
            lines.append(label + "  " + ", ".join(f"{k} {n}" for k, n in data[key].items()))
    groups = set()
    for timing in data["engine_times"]:
        group = timing["group"]
        if group not in groups and timing["share_percent"] is not None:
            groups.add(group)
            lines.append(
                f"Most time in {group}  {timing['engine']}  "
                f"{timing['seconds']}s ({timing['share_percent']}%)"
            )
    lines.append(
        f"{len(data['runs'])} reports, {len(data['missing'])} missing, "
        f"{len(data['invalid'])} invalid"
    )
    return "\n".join(lines)
