# SPDX-License-Identifier: MIT
"""Self-contained, bilingual dashboard for saved report summaries."""

from __future__ import annotations

from html import escape
from typing import Any

_STYLE = """
*{box-sizing:border-box}body{margin:0;color:#f6f6f8;background:#111316;
font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
main{max-width:1240px;margin:auto;padding:36px 4%}
header,section,.head,.bar{display:flex;align-items:center;justify-content:space-between;gap:14px}
header{padding-bottom:20px;border-bottom:1px solid #34363a;font-size:21px;font-weight:700}
header b,em{color:#ff8d43}small,p,th,span{color:#b6bdc6}small{font:13px monospace}
h1{font-size:clamp(30px,4vw,48px);letter-spacing:-.04em;margin:30px 0 18px}
h2{font-size:19px;margin:0 0 15px}section{align-items:stretch;margin:14px 0}
article,.box{flex:1;min-width:0;padding:20px;background:#1c1f24;
border:1px solid #333842;border-radius:14px;overflow-wrap:anywhere}
strong{display:block;font-size:31px;font-weight:600;font-variant-numeric:tabular-nums}
.bar{padding:6px 0;font-variant-numeric:tabular-nums}.bar span{flex:1}
i{height:6px;width:36%;background:#343b45;border-radius:6px;overflow:hidden}
i b{display:block;background:#ff883c;height:100%}article+article i b{background:#61d4ba}
.box{margin-top:22px}.head{flex-wrap:wrap}.head h2{margin:0}
input,select{max-width:100%;font:inherit;background:#131519;color:inherit;padding:8px 12px;
border:1px solid #474e58;border-radius:8px}
.filters{display:flex;gap:8px;flex-wrap:wrap;min-width:0}
.follow{display:grid;align-items:center;grid-template-columns:1fr 1.6fr auto;
gap:12px;padding:14px 0;border-top:1px solid #34363a}
.follow small{display:block;margin-top:4px}.follow span{font-size:14px}
button{font:inherit;color:#ffc39c;padding:6px 12px;border:1px solid #735039;
background:#35271f;border-radius:8px;cursor:pointer}
button:hover,button:focus-visible{background:#523524}
.scroll{overflow:auto}table{width:100%;border-collapse:collapse;margin-top:14px;
font-variant-numeric:tabular-nums;white-space:nowrap}
td,th{text-align:right;padding:14px 9px;border-top:1px solid #31363d}
td:first-child,th:first-child{text-align:left;padding-left:0}
th{font-size:13px;font-weight:500}td small{display:block;margin-top:3px;font-size:12px}
summary{cursor:pointer}em{font-style:normal}.ok{color:#70d7bb}
details p{font-size:13px;white-space:normal;max-width:320px}
p{font-size:14px;margin:12px 0 0}footer{margin-top:18px}
@media(max-width:760px){.follow{display:block}.follow span{display:block;margin:8px 0}
.filters>*{width:100%}section{flex-wrap:wrap}article{flex:1 1 42%;padding:14px}
section.charts article{flex:1 1 100%}.box{padding:14px}main{padding:18px 4%}strong{font-size:24px}}
"""
_FILTER = """
const q = document.querySelector("input");
const rows = Array.from(document.querySelectorAll("tbody tr"));
const gap = document.querySelector("select");
function filter() {
  const term = q.value.trim().toLowerCase();
  for (const row of rows) {
    const match = !gap.value || row.dataset.gaps.split(" ").includes(gap.value);
    row.hidden = !match || !row.textContent.toLowerCase().includes(term);
  }
  document.querySelector("output").textContent = rows.filter(r => !r.hidden).length;
}
q.addEventListener("input", filter);
gap.addEventListener("change", filter);
for (const button of document.querySelectorAll("button[data-show]")) {
  button.addEventListener("click", () => {
    q.value = "";
    gap.value = button.dataset.show;
    filter();
    gap.focus();
    gap.scrollIntoView({block:"center"});
  });
}
filter();
"""


def render_dashboard(data: dict[str, Any], lang: str = "en") -> str:
    """Render a history result. Only fixed script text is executable."""

    def t(en: str, tr: str) -> str:
        return tr if lang == "tr" else en

    def num(value: int | None) -> str:
        if value is None:
            return "—"
        text = f"{value:,}"
        return text.replace(",", ".") if lang == "tr" else text

    def duration(seconds: int | None) -> str:
        return "—" if seconds is None else f"{seconds // 3600:02}:{seconds % 3600 // 60:02}"

    def bar(label: str, width: float, text: str) -> str:
        return (
            f'<div class="bar"><span>{escape(label)}</span><i>'
            f'<b style="width:{width:.2f}%"></b></i>{text}</div>'
        )

    rows = data["runs"]
    count = len(rows)
    title = t("Audit history", "Denetim geçmişi")
    stats = [
        (t("Reports", "Rapor"), num(count)),
        (t("Completed", "Tamamlanan"), num(sum(r["complete"] for r in rows))),
        (t("Partial coverage", "Kısmi kapsam"), num(sum(r["partial"] for r in rows))),
        (
            t("Known active time (h:mm)", "Kayıtlı aktif süre (sa:dk)"),
            duration(sum(r["active_seconds"] or 0 for r in rows))
            if any(r["active_seconds"] is not None for r in rows)
            else "—",
        ),
    ]
    cards = "".join(
        f"<article><span>{label}</span><strong>{v}</strong></article>" for label, v in stats
    )
    labels = {
        "history": t("Missing Git history", "Git geçmişi eksik"),
        "ledger_open": t("Open coverage units", "Açık kapsam birimleri"),
        "unchecked_manifests": t("Incomplete dependencies", "Eksik bağımlılık kapsamı"),
        "dead_tasks": t("Failed tasks", "Başarısız görevler"),
        "tools_only": t("Tools only", "Yalnızca araçlar"),
        "unvalidated": t("Unverified candidates", "Doğrulanmamış adaylar"),
        "reason": t("Other", "Diğer"),
        "unknown": t("Unspecified gap", "Nedeni belirtilmemiş"),
        "database_gaps": t("Missing databases", "Eksik veritabanları"),
        "no_state": t("Missing run state", "Denetim durumu eksik"),
        "fast": t("Fast profile", "Hızlı profil"),
        "budget": t("Budget reached", "Bütçe doldu"),
        "not_done": t("Unfinished run", "Yarım kalan denetim"),
        "coarse_plan": t("Grouped scope", "Gruplanmış kapsam"),
    }
    advice = {
        "ledger_open": t(
            "Review blocked and deferred units.", "Engellenen ve ertelenen birimleri incele."
        ),
        "unchecked_manifests": t(
            "Check lockfiles and unresolved dependencies.",
            "Kilit dosyalarını ve çözümlenmemiş bağımlılıkları kontrol et.",
        ),
        "history": t(
            "Check whether the source includes Git history.",
            "Kaynakta Git geçmişinin bulunup bulunmadığını kontrol et.",
        ),
        "dead_tasks": t(
            "Review failed tasks in the run log.", "Günlükte başarısız görevleri incele."
        ),
        "tools_only": t(
            "Record that agent review was omitted.", "Ajan incelemesinin yapılmadığını kayda geçir."
        ),
        "unvalidated": t("Check candidates awaiting review.", "İnceleme bekleyen adaylara bak."),
        "database_gaps": t(
            "Check database availability and dates.",
            "Veritabanlarını ve güncelliklerini kontrol et.",
        ),
        "no_state": t(
            "Check whether run metadata was archived.", "Denetim bilgilerinin arşivini kontrol et."
        ),
        "fast": t(
            "Check whether the limited review meets your needs.",
            "Sınırlı incelemenin yeterli olup olmadığını değerlendir.",
        ),
        "budget": t("Review recorded usage and limits.", "Kayıtlı kullanımı ve limitleri incele."),
        "not_done": t("Check the last recorded phase.", "Son kaydedilen aşamayı incele."),
        "coarse_plan": t(
            "Check the scope grouping in the report.", "Rapordaki kapsam gruplarını incele."
        ),
    }
    options = [f'<option value="">{t("All reports", "Tüm raporlar")}</option>']
    completed = t("Completed with gaps", "Eksik kapsamla biten")
    options.append(f'<option value="partial">{completed} ({data["completed_partial"]})</option>')
    follow = []
    keys = {}
    gap_bars = []
    for index, entry in enumerate(data["coverage_follow_up"]):
        code = entry["code"]
        key = keys[code] = str(index)
        label = escape(labels.get(code, code))
        count_text = f"{num(entry['reports'])} {t('reports', 'rapor')}"
        if entry["items"] is not None:
            count_text += f" · {num(entry['items'])} {t('items', 'kayıt')}"
        options.append(f'<option value="{key}">{label} ({entry["reports"]})</option>')
        action = advice.get(code, t("Read the coverage notes.", "Kapsam notlarını oku."))
        follow.append(
            f'<div class="follow"><div>{label}<small>{count_text}</small></div>'
            f'<span>{action}</span><button data-show="{key}" aria-label="{label}">'
            f"{t('Show runs', 'Denetimleri göster')} ↓</button></div>"
        )
    panel = ""
    if follow:
        panel = f"""<div class="box"><h2>{t("Coverage follow-up", "Kapsam takibi")}</h2>
<p>{completed} · {num(data["completed_partial"])} / {num(count)}</p>
{"".join(follow)}</div>"""
    gaps = "".join(gap_bars)
    timings = [r for r in data["engine_times"] if r["group"] == "scans" and r["share_percent"]]
    bars = "".join(
        bar(r["engine"], r["share_percent"], f"{r['share_percent']:.1f}%") for r in timings[:5]
    )
    headings = [
        t("Run · UTC", "Denetim · UTC"),
        t("Progress", "Durum"),
        t("Open / units", "Açık / birim"),
        t("Confirmed", "Doğrulanan"),
        t("Pending", "Bekleyen"),
        t("Active", "Aktif"),
        "Token",
    ]
    cols = "".join(f"<th>{v}</th>" for v in headings)
    body = []
    for row in rows:
        rid = row["run_id"]
        coverage = row["coverage"]
        state = t("Done", "Bitti") if row["complete"] else t("Incomplete", "Yarım")
        scope = (
            t("Partial", "Kısmi") if row["partial"] else t("No gaps reported", "Eksik bildirilmedi")
        )
        color = "" if row["partial"] else "ok"
        filters = [keys[code] for code in coverage["reasons"]]
        if row["partial"] and not filters:
            filters.append(keys["unknown"])
        if row["complete"] and row["partial"]:
            filters.append("partial")
        reasons = []
        for code in coverage["reasons"]:
            quantity = coverage["reason_counts"][code]
            suffix = f" ({num(quantity)})" if quantity is not None else ""
            reasons.append(labels.get(code, code) + suffix)
        reasons += [f"{k} ({n})" for k, n in coverage["unchecked_manifests"].items()]
        if nuget := coverage.get("nuget"):
            reasons.append(
                f"NuGet · {num(nuget['exact_pins'])} {t('exact pins', 'sabit sürüm')} · "
                f"{num(nuget['ranges'])} {t('version ranges', 'sürüm aralığı')}"
            )
        reasons.append(f"{row['profile']} · v{row['version']} · {rid}")
        details = escape(" · ".join(reasons))
        stamp = f"{rid[:4]}-{rid[4:6]}-{rid[6:8]} {rid[9:11]}:{rid[11:13]}"
        body.append(f"""<tr data-gaps="{" ".join(filters)}"><td><details>
<summary>{escape(rid[17:-5])}
<small>{stamp} · {escape(row["profile"])}</small></summary><p>{details}</p></details></td>
<td>{state}<br><em class="{color}">{scope}</em></td>
<td>{num(coverage["open"])} / {num(coverage["units"])}</td>
<td>{num(row["confirmed"])}</td><td>{num(row["pending"])}</td>
<td>{duration(row["active_seconds"])}</td><td>{num(row["tokens"])}</td></tr>""")
    missing = t("Missing reports", "Eksik rapor")
    invalid = t("Invalid", "Geçersiz")
    search = t("Filter table", "Tabloda ara")
    note = t(
        "Counts belong to individual runs. The same finding may recur. A dash means unknown.",
        "Sayılar denetim bazındadır. Aynı bulgu tekrarlanabilir. Çizgi, eksik veriyi gösterir.",
    )
    return f"""<!doctype html>
<html lang="{escape(lang)}"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy"
 content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';
 base-uri 'none'">
<title>kalkan · {title}</title><style>{_STYLE}</style>
<body><main><header><div><b>◆</b> kalkan</div>
<small>{t("LOCAL REPORT", "YEREL RAPOR")}</small></header>
<h1>{title}</h1><section>{cards}</section>
<section class="charts"><article>
<h2>{t("Reports by coverage gap", "Kapsam eksiğine göre raporlar")}</h2>
{gaps or "—"}</article><article>
<h2>{t("Share of scanner time", "Tarayıcı sürelerinin dağılımı")}</h2>
{bars or "—"}</article></section>
{panel}
<div class="box"><div class="head"><h2>{t("Runs", "Denetimler")} · <output>{count}</output></h2>
<div class="filters"><select aria-label="{t("Coverage gap", "Kapsam eksiği")}">
{"".join(options)}</select>
<input type="search" aria-label="{search}" placeholder="{search}"></div></div>
<div class="scroll"><table><thead><tr>{cols}</tr></thead>
<tbody>{"".join(body)}</tbody></table></div>
<p>{note}</p></div>
<footer><small>{missing} {len(data["missing"])} · {invalid} {len(data["invalid"])}
</small></footer></main><script>{_FILTER}</script></body></html>"""
