"""TDD tests (Phase P1) for precision-qa-auditor schemas, rules, dedupe, verifier & quality gate."""

from __future__ import annotations

from pathlib import Path

import pytest

from bugarena.agents.registry import (
    AGENT_TOOL_MAP,
    PRECISION_QA_ROLES,
    SITE_ANALYST_ROLES,
    build_agent_registry,
)
from bugarena.inspect.precision import (
    KNOWN_FALSE_POSITIVE_CLASSES,
    LearnedRulesStore,
    PrecisionProfile,
    PrecisionQualityGate,
    PrecisionVerifier,
    SeverityImpactScorer,
    SubagentPacket,
    dedupe_by_root_cause_key,
    matches_known_false_positive,
)


def _sample_packet(
    *,
    root_cause_key: str = "img-missing-alt:hero",
    route: str = "/",
    viewport: str = "1440x900",
    impact: str = "Screen-reader users cannot identify the hero product image.",
    calculation: str = "missing_alt = 1 / 4 = 25%",
    verdict: str = "LEAD",
) -> SubagentPacket:
    return SubagentPacket(
        agent="dom-a11y-analyst",
        route=route,
        viewport=viewport,
        hypotheses=(
            "Author omitted alt attribute on decorative/content image.",
            "CMS pipeline stripped alt text during build.",
        ),
        observation="img#hero has complete=true and alt===null in DOM & AX tree.",
        calculation=calculation,
        verdict=verdict,
        rationale="Non-decorative hero image lacks accessible name in AX tree.",
        evidence_refs=("EV-0001",),
        root_cause_key=root_cause_key,
        impact=impact,
        confidence=0.9,
        steps=("Open / at 1440x900", "Query img#hero alt attribute and AX tree name"),
        expected="img#hero exposes non-empty alt text in DOM and AX tree",
        observed="img#hero alt is missing and AX name is empty",
        affected_locations=(f"{route} ({viewport}) img#hero",),
    )


def test_registry_includes_s1_to_s9_and_precision_crosscutting_roles() -> None:
    expected_roles = {
        "keyboard-a11y-analyst",
        "network-analyst",
        "console-analyst",
        "dom-a11y-analyst",
        "responsive-analyst",
        "content-consistency-analyst",
        "interaction-analyst",
        "storage-security-analyst",
        "performance-memory-analyst",
        "triage-reasoner",
        "severity-calculator",
        "precision-calculator",
    }
    assert expected_roles.issubset(set(AGENT_TOOL_MAP))
    reg = build_agent_registry()
    for role in expected_roles:
        assert role in reg
        assert reg[role].role_prompt.strip()
    assert len(SITE_ANALYST_ROLES) == 8
    assert "keyboard-a11y-analyst" in PRECISION_QA_ROLES
    assert "content-consistency-analyst" in PRECISION_QA_ROLES
    assert "interaction-analyst" in PRECISION_QA_ROLES
    assert expected_roles.issubset(set(PRECISION_QA_ROLES))


def test_subagent_packet_requires_impact_calculation_and_verdict() -> None:
    pkt = _sample_packet()
    assert pkt.verdict == "LEAD"
    assert pkt.root_cause_key == "img-missing-alt:hero"

    with pytest.raises(ValueError):
        _sample_packet(impact="")
    with pytest.raises(ValueError):
        _sample_packet(calculation="")
    with pytest.raises(ValueError):
        _sample_packet(verdict="CONFIRMED")  # Subagents never mark anything CONFIRMED


def test_dedupe_merges_by_root_cause_key_and_detects_known_false_positives() -> None:
    p1 = _sample_packet(route="/", viewport="1440x900")
    p2 = _sample_packet(route="/pricing", viewport="390x900")
    p3 = _sample_packet(root_cause_key="header-gap:csp", route="/", viewport="1440x900")

    merged = dedupe_by_root_cause_key([p1, p2, p3])
    assert len(merged) == 2
    by_key = {m.root_cause_key: m for m in merged}
    assert len(by_key["img-missing-alt:hero"].affected_locations) == 2
    assert any("/pricing" in loc for loc in by_key["img-missing-alt:hero"].affected_locations)

    assert len(KNOWN_FALSE_POSITIVE_CLASSES) == 7
    matched, fp_id = matches_known_false_positive("ERR_BLOCKED_BY_CLIENT tracker script blocked in browser")
    assert matched is True
    assert fp_id == "L2"


def test_isolated_verifier_strict_repro_intermittent_and_learned_rules(tmp_path: Path) -> None:
    pkt = _sample_packet()
    verifier = PrecisionVerifier(profile=PrecisionProfile.STRICT)
    sanitized = verifier.strip_finder_context(pkt)
    assert "hypotheses" not in sanitized
    assert "rationale" not in sanitized
    assert sanitized["steps"] == list(pkt.steps)

    # 3 of 3 + second deterministic G1 check -> CONFIRMED
    outcomes_ok = iter([(True, "EV-V1"), (True, "EV-V2"), (True, "EV-V3")])
    res_ok = verifier.verify_candidate(
        sanitized,
        repro_fn=lambda _step: next(outcomes_ok),
        g1_confirm_fn=lambda _cand: (True, "AXTree missing name confirmed"),
    )
    assert res_ok["status"] == "CONFIRMED"
    assert res_ok["reproductions"] == "3/3"

    # 2 of 3 -> INTERMITTENT (Low)
    outcomes_int = iter([(True, "EV-V1"), (False, ""), (True, "EV-V3")])
    res_int = verifier.verify_candidate(
        sanitized,
        repro_fn=lambda _step: next(outcomes_int),
        g1_confirm_fn=lambda _cand: (True, "Confirmed twice"),
    )
    assert res_int["status"] == "INTERMITTENT"
    assert res_int["severity"] == "Low"

    # Learned rules store & persistence
    rules = LearnedRulesStore(tmp_path / "learned_rules.json")
    rules.add_rule(
        pattern="ERR_BLOCKED_BY_CLIENT on analytics.js",
        not_a_bug="Ad-blocker or browser privacy shield noise, not target site failure",
        how_to_recognize="Network error text equals ERR_BLOCKED_BY_CLIENT on tracker domain",
    )
    rules2 = LearnedRulesStore(tmp_path / "learned_rules.json")
    assert "ERR_BLOCKED_BY_CLIENT on analytics.js -> " in rules2.render_block()


def test_severity_r6_configuration_gap_and_quality_gate_80pct() -> None:
    sev, label = SeverityImpactScorer.score(
        users_affected=0.8,
        blocking_level="high",
        workaround_exists=False,
        is_hardening_gap=False,
    )
    assert sev == "High"
    assert label == "defect"

    gap_sev, gap_label = SeverityImpactScorer.score(
        users_affected=1.0,
        blocking_level="low",
        workaround_exists=True,
        is_hardening_gap=True,
    )
    assert gap_sev == "Low"
    assert gap_label == "configuration gap"  # R6 strictly forbids "vulnerability"

    gate = PrecisionQualityGate()
    failing = gate.evaluate(
        confirmed=[_sample_packet()],
        retracted_count=2,
    )
    # 1 / (1 + 2) = 33.33% < 80% -> quality gate fails and asks to re-verify
    assert failing["passed"] is False
    assert "1 / (1 + 2)" in failing["arithmetic"]
    assert failing["reverify_required"] is True

    passing = gate.evaluate(
        confirmed=[_sample_packet(root_cause_key="k1"), _sample_packet(root_cause_key="k2")],
        retracted_count=0,
    )
    assert passing["passed"] is True
