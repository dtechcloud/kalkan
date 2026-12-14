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
