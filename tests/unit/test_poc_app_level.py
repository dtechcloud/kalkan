# SPDX-License-Identifier: MIT
"""A deep run with a compose stack and the build network prefers an app-level PoC."""

from __future__ import annotations

from types import SimpleNamespace

from kalkan.run import phases


def ctx(profile="deep", network=True):
    return SimpleNamespace(options={"profile": profile, "allow_build_network": network})


def test_app_level_is_preferred_only_with_deep_compose_and_network():
    facts = {"compose_files": ["compose.yml"]}
    idor = {"class": "idor"}
    assert phases.app_level_preferred(ctx(), idor, facts)
    assert not phases.app_level_preferred(ctx(profile="standard"), idor, facts)
    assert not phases.app_level_preferred(ctx(network=False), idor, facts)
    assert not phases.app_level_preferred(ctx(), idor, {"compose_files": []})
    assert not phases.app_level_preferred(ctx(), {"class": "crypto"}, facts)
    assert not phases.app_level_preferred(ctx(), {"class": "memory-safety"}, facts)


def test_the_prompt_names_the_preference():
    from importlib import resources

    text = resources.files("kalkan.prompts").joinpath("poc_build.md").read_text(encoding="utf-8")
    assert "app_level_preferred: true" in text
