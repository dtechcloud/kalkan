# SPDX-License-Identifier: MIT
"""Check the static host tabs and their installation and data handling links."""

from pathlib import Path

SITE = Path(__file__).resolve().parents[2] / "site"


def test_codex_setup_links_and_languages():
    home = (SITE / "index.html").read_text(encoding="utf-8")
    for host in ("claude", "codex"):
        assert f'data-tab="{host}"' in home and f'data-pane="{host}"' in home
    docs = (SITE / "docs.html").read_text(encoding="utf-8")
    security = (SITE / "security.html").read_text(encoding="utf-8")
    assert 'href="docs#codex"' in home and 'id="codex"' in docs
    assert "bootstrap.ps1" in docs and "bootstrap.sh" in docs
    assert 'href="security#codex"' in docs and 'id="codex"' in security
    for line in ("trusted", "güvendiğin", "--tools-only"):
        assert line in security


def test_headless_examples_require_explicit_consent():
    import re

    from kalkan.cli import build_parser

    parser = build_parser()
    for file in ("AGENTS.md", "docs/CODEX.md"):
        text = (SITE.parent / file).read_text(encoding="utf-8")
        examples = re.findall(
            r"(?:scripts/run-unattended\.(?:ps1|sh)|kalkan unattended) "
            r"([^`\n]*--host codex[^`\n]*)",
            text,
        )
        assert examples
        for example in examples:
            example = example.replace("<run-id>", "20261016T151915Z-shop-5fc6")
            args = parser.parse_args(["unattended", *example.split()])
            assert args.host == "codex" and args.accept_codex_risk


def test_site_deep_budget_matches_engine():
    from kalkan.run.segments import DEFAULT_CEILING, SEGMENT_FILES

    for file in ("docs.html", "usage.html"):
        text = (SITE / file).read_text(encoding="utf-8")
        ceiling = f"{DEFAULT_CEILING:,}"
        assert ceiling in text and ceiling.replace(",", ".") in text
        assert "At most 400 agent tasks" not in text
        if file == "docs.html":
            assert f"{2 * SEGMENT_FILES} code files" in text
            assert "--max-tokens" in text
