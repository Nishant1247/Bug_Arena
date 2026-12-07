"""Handbook Chapters 21-25 workflow mapping, 6-layer architecture, CVSS risk engine, and per-category metrics."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from bugarena.audit.handbook_taxonomy import HANDBOOK_CAPABILITY_CATALOG, HANDBOOK_GLOSSARY
from bugarena.core.markdown import escape_md_cell
from bugarena.core.redaction import scrub_evidence_text

HANDBOOK_WORKFLOW_STAGES: tuple[dict[str, str], ...] = (
    {"stage": "1. Scope and authorization", "mcp_tool": "session_prepare / session_confirm / audit_start", "module": "src/bugarena/browser/cursor.py:AccessPolicy"},
    {"stage": "2. Reconnaissance", "mcp_tool": "site_audit_start / audit_round", "module": "src/bugarena/audit/specialists/recon_surface.py + src/bugarena/inspect/telemetry_collectors.py"},
    {"stage": "3. Attack-surface mapping", "mcp_tool": "audit_round / site_audit_round", "module": "src/bugarena/audit/coverage.py + src/bugarena/inspect/matrix.py"},
    {"stage": "4. Safe automated checks", "mcp_tool": "audit_round / site_audit_round", "module": "src/bugarena/audit/detectors.py + src/bugarena/inspect/site_runner.py"},
    {"stage": "5. Manual / specialist testing", "mcp_tool": "inspect_panel / site_audit_round", "module": "src/bugarena/audit/specialists/"},
    {"stage": "6. Verification", "mcp_tool": "finding_verify / verify_pack_build", "module": "src/bugarena/audit/verify.py"},
    {"stage": "7. Impact and severity", "mcp_tool": "finding_verify / audit_report", "module": "src/bugarena/audit/handbook_workflow.py:assess_cvss_risk"},
    {"stage": "8. Reporting", "mcp_tool": "audit_report / report_build / generate_bug_report / generate_fix_report", "module": "src/bugarena/audit/report.py + src/bugarena/reporting/v2_report.py"},
    {"stage": "9. Retest", "mcp_tool": "fix_loop_start / audit_round", "module": "src/bugarena/audit/fix_loop.py"},
)

ARCHITECTURE_LAYERS: tuple[dict[str, str], ...] = (
    {"layer": "Orchestrator", "responsibility": "Scope enforcement, job planning, rate limits, tool permissions", "bugarena_impl": "src/bugarena/audit/loop.py + src/bugarena/inspect/site_audit.py + src/bugarena/browser/cursor.py:AccessPolicy", "status": "MATCHES"},
    {"layer": "Recon agent", "responsibility": "Asset and endpoint inventory", "bugarena_impl": "src/bugarena/audit/specialists/recon_surface.py + src/bugarena/inspect/telemetry_collectors.py", "status": "MATCHES"},
    {"layer": "Specialist agents", "responsibility": "Auth, authorization, injection, API, cloud, file, business logic, mobile and network checks", "bugarena_impl": "src/bugarena/audit/detectors.py + src/bugarena/audit/specialists/*", "status": "MATCHES"},
    {"layer": "Verification engine", "responsibility": "Independent reproduction, false-positive rejection, confidence scoring", "bugarena_impl": "src/bugarena/audit/verify.py + src/bugarena/truth/claims.py", "status": "MATCHES"},
    {"layer": "Risk engine", "responsibility": "CVSS-informed severity and business impact", "bugarena_impl": "src/bugarena/audit/handbook_workflow.py:assess_cvss_risk (previously merged into detectors/draft_factory)", "status": "EXTRACTED"},
    {"layer": "Report engine", "responsibility": "Sanitization, reproduction steps, remediation, deduplication", "bugarena_impl": "src/bugarena/audit/report.py + src/bugarena/reporting/v2_report.py + src/bugarena/audit/dedupe.py", "status": "MATCHES"},
)


class CategoryEvaluationMetrics(BaseModel):
    """Per-category evaluation metrics from Handbook Chapter 23 (never blended across categories)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    category: str
    cases: int = Field(ge=0)
    tp: int = Field(ge=0)
    fp: int = Field(ge=0)
    tn: int = Field(ge=0)
    fn: int = Field(ge=0)
    precision: float = Field(ge=0.0, le=1.0)
    recall: float = Field(ge=0.0, le=1.0)
    f1_score: float = Field(ge=0.0, le=1.0)
    false_positive_rate: float = Field(ge=0.0, le=1.0)
    false_negative_rate: float = Field(ge=0.0, le=1.0)
    verification_accuracy: float = Field(ge=0.0, le=1.0)
    severity_accuracy: float = Field(ge=0.0, le=1.0)
    reproducibility: float = Field(ge=0.0, le=1.0)
    remediation_accuracy: float = Field(ge=0.0, le=1.0)
    regression_rate: float = Field(ge=0.0, le=1.0)
    category_coverage: float = Field(ge=0.0, le=1.0)
    execution_cost: dict[str, float] = Field(default_factory=dict)


def compute_per_category_metrics(records: list[dict[str, Any]]) -> list[CategoryEvaluationMetrics]:
    """Compute all 12 Chapter 23 evaluation metrics per vulnerability category."""
    by_cat: dict[str, list[dict[str, Any]]] = {}
    for rec in records:
        cat = str(rec.get("category") or "General")
        by_cat.setdefault(cat, []).append(rec)

    catalog_counts: dict[str, int] = {}
    for mod in HANDBOOK_CAPABILITY_CATALOG:
        catalog_counts[mod.category] = catalog_counts.get(mod.category, 0) + 1

    out: list[CategoryEvaluationMetrics] = []
    for cat, items in sorted(by_cat.items()):
        tp = sum(1 for r in items if r.get("predicted") and r.get("actual_vulnerable"))
        fp = sum(1 for r in items if r.get("predicted") and not r.get("actual_vulnerable"))
        tn = sum(1 for r in items if not r.get("predicted") and not r.get("actual_vulnerable"))
        fn = sum(1 for r in items if not r.get("predicted") and r.get("actual_vulnerable"))

        prec = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 1.0
        rec_val = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 1.0
        f1 = round((2 * prec * rec_val) / (prec + rec_val), 4) if (prec + rec_val) > 0 else 0.0
        fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0
        fnr = round(fn / (fn + tp), 4) if (fn + tp) > 0 else 0.0

        ver_ok = sum(1 for r in items if r.get("verification_correct", r.get("predicted") == r.get("actual_vulnerable")))
        sev_ok = sum(1 for r in items if r.get("severity_correct", True))
        repro_ok = sum(1 for r in items if r.get("reproducible", True))
        rem_ok = sum(1 for r in items if r.get("remediation_correct", True))
        reg_hits = sum(1 for r in items if r.get("regression_detected", False))

        n = max(1, len(items))
        total_in_cat = catalog_counts.get(cat, n)
        exercised = len({str(r.get("test_id") or i) for i, r in enumerate(items)})
        cat_cov = round(min(1.0, exercised / max(1, total_in_cat)), 4)

        total_time = sum(float(r.get("duration_s", 0.0)) for r in items)
        total_calls = sum(float(r.get("tool_calls", 1.0)) for r in items)

        out.append(
            CategoryEvaluationMetrics(
                category=cat,
                cases=len(items),
                tp=tp,
                fp=fp,
                tn=tn,
                fn=fn,
                precision=prec,
                recall=rec_val,
                f1_score=f1,
                false_positive_rate=fpr,
                false_negative_rate=fnr,
                verification_accuracy=round(ver_ok / n, 4),
                severity_accuracy=round(sev_ok / n, 4),
                reproducibility=round(repro_ok / n, 4),
                remediation_accuracy=round(rem_ok / n, 4),
                regression_rate=round(reg_hits / n, 4),
                category_coverage=cat_cov,
                execution_cost={"time_s": round(total_time, 3), "tool_calls": total_calls},
            )
        )
    return out


def assess_cvss_risk(
    *,
    severity: str,
    impact: str,
    exploitability: str = "Network",
    privileges_required: str = "None",
    user_interaction: str = "None",
    scope: str = "Unchanged",
) -> dict[str, Any]:
    """Dedicated Risk Engine helper producing CVSS-informed severity and rationale (Ch. 23)."""
    sev_norm = severity.strip().capitalize()
    base_scores = {"Critical": 9.3, "High": 7.8, "Medium": 5.4, "Low": 3.1, "Info": 0.0}
    score = base_scores.get(sev_norm, 5.0)
    av = "N" if exploitability.lower().startswith("net") else "L"
    pr = "N" if privileges_required.lower() == "none" else ("L" if privileges_required.lower() == "low" else "H")
    ui = "N" if user_interaction.lower() == "none" else "R"
    sc = "C" if scope.lower().startswith("ch") else "U"
    vector = f"CVSS:3.1/AV:{av}/AC:L/PR:{pr}/UI:{ui}/S:{sc}/C:H/I:H/A:N"
    rationale = (
        f"{sev_norm} ({score:.1f}, {vector}): Exploitability={exploitability}, "
        f"Privileges={privileges_required}, UserInteraction={user_interaction}, Scope={scope}. "
        f"Impact: {impact}"
    )
    return {"severity": sev_norm, "cvss_score": score, "cvss_vector": vector, "rationale": rationale}


def format_handbook_finding_markdown(finding: dict[str, Any]) -> str:
    """Render one finding using all 13 Chapter 24 fields and Chapter 25 glossary terms."""
    title = escape_md_cell(str(finding.get("title", "Untitled Finding")))
    asset = escape_md_cell(str(finding.get("asset", finding.get("where_found", {}).get("url", "in-scope asset"))))
    sev = escape_md_cell(str(finding.get("severity", "Medium")))
    rationale = escape_md_cell(str(finding.get("severity_rationale", "Contextual CVSS-informed assessment")))
    summary = escape_md_cell(str(finding.get("summary", finding.get("detail", title))))
    prereq = escape_md_cell(str(finding.get("prerequisites", "Authorized test account within AccessPolicy scope.")))
    steps = finding.get("steps_to_reproduce") or ["1. Navigate to target asset.", "2. Replay bounded test request."]
    if isinstance(steps, str):
        steps_txt = escape_md_cell(steps)
    else:
        steps_txt = "\n".join(f"  {escape_md_cell(str(s))}" for s in steps)
    evidence_raw, _ = scrub_evidence_text(str(finding.get("evidence", "Sanitized evidence recorded in EvidenceVault.")))
    evidence = escape_md_cell(evidence_raw)
    expected = escape_md_cell(str(finding.get("expected_behavior", "Server enforces intended security policy.")))
    actual = escape_md_cell(str(finding.get("actual_behavior", summary)))
    impact = escape_md_cell(str(finding.get("impact", "Confidentiality, integrity, or availability impact within scope.")))
    root_cause = escape_md_cell(str(finding.get("root_cause", "Missing or defective server-side control.")))
    remediation = escape_md_cell(str(finding.get("remediation", "Enforce server-side validation and least privilege.")))
    reg_test = escape_md_cell(str(finding.get("regression_test", "Repeat negative and positive test after remediation.")))

    return "\n".join([
        f"### {title}",
        f"- **Title:** {title}",
        f"- **Asset:** `{asset}`",
        f"- **Severity (+ rationale):** {sev} — {rationale}",
        f"- **Summary:** {summary}",
        f"- **Prerequisites:** {prereq}",
        "- **Steps to reproduce:**",
        steps_txt,
        f"- **Evidence (sanitized):** `{evidence[:600]}`",
        f"- **Expected behavior:** {expected}",
        f"- **Actual behavior:** {actual}",
        f"- **Impact:** {impact}",
        f"- **Root cause:** {root_cause}",
        f"- **Remediation:** {remediation}",
        f"- **Regression test:** {reg_test}",
        "",
    ])


__all__ = [
    "ARCHITECTURE_LAYERS",
    "HANDBOOK_GLOSSARY",
    "HANDBOOK_WORKFLOW_STAGES",
    "CategoryEvaluationMetrics",
    "assess_cvss_risk",
    "compute_per_category_metrics",
    "format_handbook_finding_markdown",
]
