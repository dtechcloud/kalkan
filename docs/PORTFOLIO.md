# Review related audit reports
[Türkçe](PORTFOLIO.tr.md)

Choose runs from a single project. The IDs are positional and explicit. The command reads
`report/summary.json` and `report/findings.json`, including archived reports after cleanup.
It does not open the target or contact a model. If a file is missing, invalid or the counts
disagree, the command stops. A partial report remains partial.

```sh
kalkan run portfolio FIRST_RUN SECOND_RUN --html > combined.html
kalkan run portfolio FIRST_RUN SECOND_RUN --template > review.json
kalkan run portfolio FIRST_RUN SECOND_RUN --review review.json --html > reviewed.html
```

## Correct the grouping

A record is identified by `RUN_ID/FINDING_ID`. Default groups use a digest of the exact
fingerprint. A common fingerprint across unrelated projects can be coincidental. A renamed
file can also split a group. The count is a starting point for review. Every source ID
remains visible. The command excludes duplicates folded by the original report and lists
rejected records separately in the totals.

The template contains two maps. In `assignments` give records the same group ID to join them,
or a distinct ID to split them. Keep IDs to 80 ASCII letters, digits, underscores, periods
and hyphens, starting with a letter or digit. Remove decisions for any groups emptied by
the edit. Omit `--review` to restore default grouping. Keep the private review file outside
the audited project. A new template goes to stdout. Use a different filename when reading
an existing review.

## Follow up

In `decisions` the keys are group IDs. Unlisted groups default to `open`. Each entry can carry
an owner, reason, state and optional review date. For example, this accepts a risk temporarily.

```json
{
  "owner": "platform",
  "state": "accepted",
  "reason": "Revisit during the next release review",
  "review_on": "2027-01-15"
}
```

`in_progress`, `accepted` and `fixed` require an owner and reason. Accepted risks need a
review date. Reviews become due on the local calendar day specified. A human confirming
a fix must set `verified_run` to a selected run ID. A fix requires review again when the
latest run changes, has partial coverage, is unfinished or still lists an active record.
Use chronological ordering for decisions about fixes. Original verdicts remain in the
report and all historical counts. A missing observation alone never closes a finding.

## CI change review

Use `kalkan run portfolio OLD_RUN NEW_RUN --review review.json --ci` only for successive
versions with comparable scope. The final two arguments determine the transition.
Earlier runs distinguish reappearing groups from new ones. This mode emits JSON with group
IDs, changes and review flags. It returns 1 when either of the two reports has gaps, a
review is due, an observation is new or reappears, or an earlier record disappears without
verification. A missing observation under incomplete coverage is `unassessed`. A reviewed
fix needs a complete latest run. A rejected record retains its separate status.

## Estimate resource use before a run

`kalkan run history --filter shop --estimate deep --json` reports observed minimum,
median and maximum by metric across matching completed runs of that profile. Select a
comparable project and scope with the filter. Partial runs are counted separately within
the sample. An estimate needs at least two observations. Incomplete token or price
accounting is excluded from its metric. Older summaries may lack round counts.
`last_minus_prior_median` holds out the latest matching run and compares its usage
with at least two earlier measurements. Positive values mean higher usage. These ranges
are historical observations. They do not predict a guaranteed budget or invoice.

## Measure quality

Use `kalkan run portfolio RUN_A RUN_B RUN_C --benchmark labels.json` for independent
repeats of a fixed commit, scope and configuration. Keep a copy of the labels and any
grouping file with the results. Supply `--review` when using custom group IDs.
The labels file maps group IDs to human decisions, for example `{"known-1": true, "noise": false}`.
Include known positives that no run found. Scores use confirmed groups. Unlabeled predictions
are counted separately and excluded from precision. Recall includes all labeled positives.
Empty denominators yield null. Stability is the intersection divided by the union of
confirmed groups. Scores include coverage flags, engine version, profile and available usage.
Only use these numbers for a comparable dataset. A customer's manual labels must stay local.

## Share a summary

`kalkan run portfolio FIRST_RUN SECOND_RUN --share --lang tr > overview.html` writes
an aggregate HTML page with the date, renderer version, counts and coverage limitations.
It omits report identifiers, paths, titles, evidence, group IDs, ownership, free text,
models and costs. Review the numbers before distribution. This command does not send
the file. The detailed `--html` page and JSON outputs are for internal use.
