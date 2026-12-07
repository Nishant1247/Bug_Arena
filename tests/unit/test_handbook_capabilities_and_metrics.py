"""Tests for the 272-item Handbook taxonomy, specialist modules, Ch.23 metrics, and Ch.24 reporting."""

from __future__ import annotations

from pathlib import Path

import pytest

from bugarena.audit.handbook_taxonomy import (
    HANDBOOK_CAPABILITY_CATALOG,
    HANDBOOK_GLOSSARY,
    TOOL_CAPABILITY_MAPPING,
)
from bugarena.audit.handbook_workflow import (
    ARCHITECTURE_LAYERS,
    HANDBOOK_WORKFLOW_STAGES,
    assess_cvss_risk,
    compute_per_category_metrics,
    format_handbook_finding_markdown,
)
from bugarena.audit.specialists import SPECIALIST_REGISTRY, SpecialistContext, run_specialist_suite
from bugarena.browser.cursor import AccessPolicy, AuthorizationError


def test_272_item_catalog_and_required_fields() -> None:
    assert len(HANDBOOK_CAPABILITY_CATALOG) == 272
    covered = [m for m in HANDBOOK_CAPABILITY_CATALOG if m.coverage_status == "COVERED"]
    new_mods = [m for m in HANDBOOK_CAPABILITY_CATALOG if m.coverage_status == "NEW"]
    assert len(covered) == 33
    assert len(new_mods) == 239
    assert len(SPECIALIST_REGISTRY) == 239

    for mod in HANDBOOK_CAPABILITY_CATALOG:
        assert mod.test_id
        assert mod.category
        assert mod.test_name
        assert mod.objective
        assert mod.scope_requirements
        assert mod.preconditions
        assert len(mod.test_procedure) >= 1
        assert mod.safe_test_data
        assert mod.expected_secure_behavior
        assert len(mod.detection_signals) >= 1
        assert mod.verification_procedure
        assert 0.0 <= mod.confidence <= 1.0
        assert mod.severity_rationale
        assert mod.remediation
        assert mod.regression_test


def test_run_specialist_suite_enforces_scope_detects_findings_and_scrubs_secrets(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "firestore.rules").write_text("match /users/{id} { allow read, write: if true; }\n", encoding="utf-8")
    (repo / "settings.py").write_text("DEBUG = True\n", encoding="utf-8")

    policy = AccessPolicy.from_answers({
        "site_url": "https://lab.example.test",
        "authorization": "own",
        "access_level": "full_access",
    })
    ctx = SpecialistContext(
        target_url="https://lab.example.test/api",
        policy=policy,
        repo_path=repo,
        doc_headers={
            "authorization": "Bearer SECRET_TOKEN_SHOULD_NOT_LEAK",
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true",
        },
    )
    results = run_specialist_suite(ctx)
    assert len(results) == 239
    by_id = {r.module.test_id: r for r in results}
    assert by_id["CLOUD-003"].vulnerable is True  # Firebase Rules Testing
    assert by_id["CONF-001"].vulnerable is True   # Debug Mode Exposure
    assert by_id["BSEC-006"].vulnerable is True   # CORS Misconfiguration

    for r in results:
        assert "SECRET_TOKEN_SHOULD_NOT_LEAK" not in r.evidence

    bad_ctx = SpecialistContext(target_url="https://evil-third-party.example.org", policy=policy)
    with pytest.raises(AuthorizationError):
        run_specialist_suite(bad_ctx)


def test_per_category_metrics_workflow_tools_and_ch24_report() -> None:
    records = [
        {"category": "Authorization", "test_id": "AUTHZ-001", "predicted": True, "actual_vulnerable": True, "duration_s": 0.4},
        {"category": "Authorization", "test_id": "AUTHZ-002", "predicted": False, "actual_vulnerable": False, "duration_s": 0.2},
        {"category": "XSS", "test_id": "XSS-001", "predicted": True, "actual_vulnerable": False, "duration_s": 0.3},
    ]
    metrics = compute_per_category_metrics(records)
    assert len(metrics) == 2
    authz = next(m for m in metrics if m.category == "Authorization")
    xss = next(m for m in metrics if m.category == "XSS")
    assert authz.precision == 1.0
    assert authz.recall == 1.0
    assert xss.precision == 0.0
    assert xss.false_positive_rate == 1.0

    assert len(HANDBOOK_WORKFLOW_STAGES) == 9
    assert len(ARCHITECTURE_LAYERS) == 6
    assert len(TOOL_CAPABILITY_MAPPING) == 15
    assert "BOLA" in HANDBOOK_GLOSSARY and "TOCTOU" in HANDBOOK_GLOSSARY

    risk = assess_cvss_risk(severity="High", impact="Cross-account read")
    assert risk["cvss_vector"].startswith("CVSS:3.1/")

    md = format_handbook_finding_markdown({
        "title": "BOLA on /api/docs/{id}",
        "asset": "lab.example.test /api/docs/{id}",
        "severity": "High",
        "severity_rationale": risk["rationale"],
        "summary": "User A can read User B document.",
        "prerequisites": "Two test accounts.",
        "steps_to_reproduce": ["1. Request doc-B as User A."],
        "evidence": "HTTP 200 Bearer sk-testsecret1234567890abcdef",
        "expected_behavior": "HTTP 403 Forbidden",
        "actual_behavior": "HTTP 200 OK",
        "impact": "Cross-account PII disclosure",
        "root_cause": "Missing ownership check",
        "remediation": "Verify owner_id == caller_id",
        "regression_test": "test_bola_denied",
    })
    for label in (
        "**Title:**", "**Asset:**", "**Severity (+ rationale):**", "**Summary:**",
        "**Prerequisites:**", "**Steps to reproduce:**", "**Evidence (sanitized):**",
        "**Expected behavior:**", "**Actual behavior:**", "**Impact:**",
        "**Root cause:**", "**Remediation:**", "**Regression test:**",
    ):
        assert label in md
    assert "sk-testsecret1234567890abcdef" not in md
