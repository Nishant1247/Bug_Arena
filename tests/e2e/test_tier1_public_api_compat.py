"""Tier 1: Public Python API backward-compatibility across all 20 packages and external callers."""

from __future__ import annotations

import importlib

import pytest

SUBPACKAGES_WITH_ALL: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "bugarena.agents",
        (
            "AGENT_TOOL_MAP",
            "SITE_ANALYST_ROLES",
            "SWEEP_ROLES",
            "AgentRunResult",
            "AgentRunner",
            "AgentSpec",
            "build_agent_registry",
            "get_agent_spec",
        ),
    ),
    (
        "bugarena.audit",
        (
            "AgentEvaluator",
            "AgentScorecard",
            "CoverageMatrix",
            "EvidenceType",
            "Finding",
            "FindingDraft",
            "FindingLedger",
            "FindingLocation",
            "FindingRepro",
            "FindingState",
            "LoopOperator",
            "LoopState",
            "ModuleCoverage",
            "RoundSummary",
            "SeverityLevel",
            "apply_severity_rubric",
            "build_coverage_matrix",
            "classify_area",
            "find_duplicate_in_ledger",
            "generate_audit_report",
            "mark_area_coverage",
            "merge_or_insert_draft",
            "root_cause_fingerprint",
            "run_isolated_probe",
            "split_bundled_finding",
            "verify_finding",
        ),
    ),
    (
        "bugarena.browser",
        (
            "QUESTIONNAIRE_ITEMS",
            "AccessPolicy",
            "AuthorizationError",
            "BrowserCursor",
            "BrowserInstall",
            "CDPClient",
            "CDPError",
            "CursorIsolationError",
            "SessionManager",
            "discover_browsers",
        ),
    ),
    (
        "bugarena.discovery",
        (
            "BugDiscoveryEngine",
            "locate_faulty_ast_slice",
            "parse_python_traceback",
        ),
    ),
    (
        "bugarena.evaluation",
        (
            "PatchEvaluator",
            "calculate_cyclomatic_delta",
            "compute_churn_score",
            "compute_complexity_score",
            "compute_patch_score",
        ),
    ),
    (
        "bugarena.inspect",
        (
            "ALL_PANELS",
            "InspectCoverageMatrix",
            "PanelCoverage",
            "SiteAuditCoordinator",
            "capture_screenshots",
            "collect_cross_browser_diff",
            "run_full_site_inspection",
        ),
    ),
    (
        "bugarena.linking",
        (
            "decode_vlq_segment",
            "link_site_and_project_findings",
            "resolve_source_location",
        ),
    ),
    (
        "bugarena.models",
        (
            "AgentPersona",
            "BugSpec",
            "CandidatePatch",
            "ExecutionOutcome",
            "FaultTrace",
            "FixReport",
            "PatchEvaluation",
            "PersonaType",
            "ReproTestSpec",
            "SuspectLocation",
            "TournamentRecord",
        ),
    ),
    (
        "bugarena.reporting",
        (
            "build_v2_report_bundle",
            "format_bug_diagnostic_markdown",
            "format_markdown_report",
            "save_markdown_report",
        ),
    ),
    (
        "bugarena.sandbox",
        (
            "EphemeralSandboxManager",
            "SecurityViolationError",
            "run_sandboxed_command",
            "sanitize_command_args",
            "sanitize_env",
            "scrub_sensitive_data",
            "validate_safe_path",
        ),
    ),
    (
        "bugarena.skills_merge",
        (
            "BUGARENA_PRIMARY_TOOLS",
            "merge_both_skills",
        ),
    ),
    (
        "bugarena.synthesizer",
        (
            "ReproductionFalsePositiveError",
            "generate_reproduction_test_code",
            "validate_red_baseline",
        ),
    ),
    (
        "bugarena.tournament",
        (
            "PatchValidationError",
            "TournamentRunner",
            "get_persona_prompt",
            "parse_and_validate_patch",
        ),
    ),
    (
        "bugarena.tournament.personas",
        (
            "PERSONA_PROMPTS",
            "get_persona_prompt",
        ),
    ),
    (
        "bugarena.tournament.providers",
        (
            "MultiModelDispatcher",
            "build_repair_prompt",
            "extract_diff_and_explanation",
            "get_recommended_model_for_persona",
        ),
    ),
    (
        "bugarena.truth",
        (
            "AgentScore",
            "AgentScoreboard",
            "CitationChecker",
            "Claim",
            "ClaimLedger",
            "ClaimStatus",
            "EvidenceEntry",
            "EvidenceVault",
            "TranscriptLogger",
            "apply_site_severity_rubric",
            "scrub_evidence_text",
        ),
    ),
    (
        "bugarena.verify",
        ("build_verify_pack",),
    ),
    (
        "bugarena.watch",
        (
            "ANTI_THROTTLE_FLAGS",
            "ControlState",
            "InteractionMode",
            "PaceMode",
            "PageShield",
            "PlanStep",
            "RunController",
            "RunEvent",
            "RunEventBus",
            "RunPlanManager",
            "ScopeWideningError",
            "ScreencastRecorder",
            "StepState",
            "WatchDashboardServer",
            "apply_window_bounds",
            "build_launch_args",
            "build_offline_replay",
            "compute_tile_bounds",
            "enumerate_pid_windows",
            "get_foreground_hwnd",
            "get_monitors",
            "has_display",
            "html_safe_json",
            "inject_watch_chrome",
            "install_page_shield",
            "is_blank_frame",
            "is_window_minimized",
            "remove_watch_chrome",
            "sanitize_frame_metadata",
        ),
    ),
    (
        "bugarena.watch.dashboard",
        (
            "WatchDashboardServer",
            "html_safe_json",
        ),
    ),
)


def test_root_package_version_and_server_exports() -> None:
    import bugarena
    from bugarena.config import load_env_file
    from bugarena.rpc_worker import main, mcp

    assert bugarena.__version__ == "0.1.0"
    assert callable(load_env_file)
    assert callable(main)
    assert mcp.name == "bugarena"


@pytest.mark.parametrize(("pkg_name", "expected_symbols"), SUBPACKAGES_WITH_ALL)
def test_subpackage_all_exports_resolvable(
    pkg_name: str,
    expected_symbols: tuple[str, ...],
) -> None:
    mod = importlib.import_module(pkg_name)
    exported = getattr(mod, "__all__", None)
    assert isinstance(exported, (list, tuple))
    expected_set = set(expected_symbols)
    exported_set = set(exported)
    missing = expected_set - exported_set
    assert not missing, f"{pkg_name}.__all__ missing expected exports: {sorted(missing)}"
    assert expected_set.issubset(exported_set)
    for sym in expected_symbols:
        assert hasattr(mod, sym), f"{pkg_name} missing expected attribute {sym!r}"
    for sym in exported:
        assert hasattr(mod, sym), f"{pkg_name}.__all__ lists missing attribute {sym!r}"


def test_external_benchmark_suite_import_contracts() -> None:
    """Verify exact imports used by D:\\bugarena_benchmarks remain intact."""
    from bugarena.discovery.engine import BugDiscoveryEngine
    from bugarena.evaluation.scorer import compute_patch_score
    from bugarena.skills_merge import merge_both_skills
    from bugarena.skills_merge.pipeline import BUGARENA_PRIMARY_TOOLS

    assert callable(BugDiscoveryEngine)
    assert callable(compute_patch_score)
    assert callable(merge_both_skills)
    assert len(BUGARENA_PRIMARY_TOOLS) == 38


def test_repo_scripts_import_contracts() -> None:
    """Verify exact imports used by scripts/check_api_keys.py and scripts/update_project_report.py."""
    from bugarena import rpc_worker as mcp
    from bugarena.audit.ledger import FindingLedger, FindingState
    from bugarena.audit.loop import LoopOperator
    from bugarena.audit.tools import tool_git_ls
    from bugarena.config import load_env_file
    from bugarena.reporting.markdown_formatter import save_markdown_report
    from bugarena.sandbox.security import scrub_sensitive_data

    assert all([
        FindingLedger,
        FindingState,
        LoopOperator,
        tool_git_ls,
        load_env_file,
        save_markdown_report,
        scrub_sensitive_data,
        mcp,
    ])


def test_key_direct_submodule_imports_preserved() -> None:
    """Verify direct submodule exports used across internal callers and tests."""
    from bugarena.agents.registry import PRECISION_QA_ROLES, PROMPTS_DIR
    from bugarena.agents.runner import AgentRunner
    from bugarena.audit.fix_loop import run_fix_loop_session
    from bugarena.audit.ledger import AuditApiSync
    from bugarena.browser.discovery import _probe_version
    from bugarena.browser.questionnaire import WATCH_QUESTIONNAIRE_ITEMS
    from bugarena.discovery.ecc_heuristics import detect_ecc_suspects
    from bugarena.evaluation.ast_metrics import _count_ast_branches
    from bugarena.evaluation.test_runner import _apply_evidence_gate, _has_complete_evidence
    from bugarena.inspect.collectors import _same_origin
    from bugarena.inspect.precision import (
        KNOWN_FALSE_POSITIVE_CLASSES,
        LearnedRulesStore,
        PrecisionBrain,
        PrecisionProfile,
        PrecisionQualityGate,
        PrecisionRun,
        PrecisionVerifier,
        SeverityImpactScorer,
        SubagentPacket,
        dedupe_by_root_cause_key,
        matches_known_false_positive,
    )
    from bugarena.inspect.site_audit import SiteAuditCoordinator
    from bugarena.models.tournament import EvidenceRecord
    from bugarena.reporting.v2_report import build_precision_report, build_v2_report_bundle
    from bugarena.skills_merge.pipeline import _static_security_scan
    from bugarena.tournament.providers.cross_vendor import analyze_findings_cross_vendor
    from bugarena.truth import ClaimLedger, EvidenceVault
    from bugarena.verify import build_verify_pack
    from bugarena.watch.windows import load_layout_pref, save_layout_pref

    assert len(PRECISION_QA_ROLES) >= 9
    assert PROMPTS_DIR.is_dir()
    assert len(WATCH_QUESTIONNAIRE_ITEMS) == 7
    assert callable(AgentRunner)
    assert callable(run_fix_loop_session)
    assert callable(AuditApiSync)
    assert callable(_probe_version)
    assert callable(detect_ecc_suspects)
    assert callable(_count_ast_branches)
    assert callable(_apply_evidence_gate)
    assert callable(_has_complete_evidence)
    assert callable(_same_origin)
    assert len(KNOWN_FALSE_POSITIVE_CLASSES) == 7
    assert all([
        LearnedRulesStore,
        PrecisionBrain,
        PrecisionProfile,
        PrecisionQualityGate,
        PrecisionRun,
        PrecisionVerifier,
        SeverityImpactScorer,
        SubagentPacket,
        dedupe_by_root_cause_key,
        matches_known_false_positive,
        SiteAuditCoordinator,
        EvidenceRecord,
        build_precision_report,
        build_v2_report_bundle,
        _static_security_scan,
        analyze_findings_cross_vendor,
        ClaimLedger,
        EvidenceVault,
        build_verify_pack,
        load_layout_pref,
        save_layout_pref,
    ])
