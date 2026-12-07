"""Specialist detectors for Chapters 9 (API), 10 (File Upload/Download), 11 (Business Logic), and 15 (Race Conditions)."""

from __future__ import annotations

from bugarena.audit.specialists.common import (
    SpecialistContext,
    SpecialistResult,
    make_result,
    scan_repo_patterns,
)

_MOD = "src/bugarena/audit/specialists/api_files_logic.py"


def _check_flag_or_pat(ctx: SpecialistContext, ref: str, flag: str, patterns: tuple[str, ...] = (), sev: str = "Medium") -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, patterns) if patterns else []
    vuln = bool(ctx.extra.get(flag) or hits)
    ev = "; ".join(hits[:5]) or (str(ctx.extra[flag]) if ctx.extra.get(flag) else "")
    return make_result(ref, ctx, vulnerable=vuln, severity=sev, evidence=ev)


def check_api_bola(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_api_bola", "api_bola", sev="High")


def check_api_bfla(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_api_bfla", "api_bfla", sev="High")


def check_api_bopla(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_api_bopla", "api_bopla", sev="Medium")


def check_broken_api_auth(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_broken_api_auth", "broken_api_auth", sev="Critical")


def check_api_mass_assignment(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_api_mass_assignment", "api_mass_assignment", ("extra=\"allow\"",), sev="High")


def check_excessive_data_exposure(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_excessive_data_exposure", "excessive_data_exposure", sev="Medium")


def check_rate_limit(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_rate_limit", "missing_rate_limit", sev="Medium")


def check_resource_consumption(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_resource_consumption", "unbounded_resource_consumption", sev="Medium")


def check_api_inventory(ctx: SpecialistContext) -> SpecialistResult:
    shadow = [e.get("url") for e in ctx.har_entries if "/v0/" in str(e.get("url", "")) or "/beta/" in str(e.get("url", ""))]
    return make_result(f"{_MOD}:check_api_inventory", ctx, vulnerable=bool(shadow or ctx.extra.get("shadow_api")), severity="Low", evidence=str(shadow[:5]))


def check_api_version(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_api_version", "legacy_api_version_exposed", sev="Medium")


def check_graphql_introspection(ctx: SpecialistContext) -> SpecialistResult:
    gql = [e.get("url") for e in ctx.har_entries if "graphql" in str(e.get("url", "")).lower()]
    return make_result(f"{_MOD}:check_graphql_introspection", ctx, vulnerable=bool(ctx.extra.get("graphql_introspection_enabled")), severity="Low", evidence=str(gql[:3]))


def check_graphql_authorization(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_graphql_authorization", "graphql_authz_gap", sev="High")


def check_graphql_batching(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_graphql_batching", "graphql_batching_unbounded", sev="Medium")


def check_websocket_authorization(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_websocket_authorization", "ws_authz_gap", sev="High")


def check_websocket_origin(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_websocket_origin", "ws_origin_unvalidated", sev="High")


def check_unsafe_third_party_api(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_unsafe_third_party_api", "unsafe_third_party_api", sev="Medium")


def check_api_schema_validation(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_api_schema_validation", "api_schema_validation_gap", sev="Medium")


def check_unrestricted_file_upload(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_unrestricted_file_upload", "unrestricted_upload", sev="Critical")


def check_mime_type_validation(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_mime_type_validation", "mime_validation_gap", sev="Medium")


def check_extension_validation(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_extension_validation", "extension_validation_gap", sev="High")


def check_double_extension(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_double_extension", "double_extension_bypass", sev="High")


def check_zip_slip(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_zip_slip", "zip_slip", ("extractall(",), sev="High")


def check_stored_file_xss(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_stored_file_xss", "stored_file_xss", sev="High")


def check_file_overwrite(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_file_overwrite", "file_overwrite", sev="High")


def check_unauthorized_file_download(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_unauthorized_file_download", "unauthorized_download", sev="High")


def check_public_file_exposure(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_public_file_exposure", "public_file_exposure", sev="Medium")


def check_malware_scanning(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_malware_scanning", "missing_malware_scan", sev="Medium")


def check_file_size_restriction(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_file_size_restriction", "missing_file_size_limit", sev="Low")


def check_price_manipulation(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_price_manipulation", "price_manipulation", sev="Critical")


def check_quantity_manipulation(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_quantity_manipulation", "quantity_manipulation", sev="High")


def check_coupon_abuse(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_coupon_abuse", "coupon_abuse", sev="Medium")


def check_payment_bypass(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_payment_bypass", "payment_bypass", sev="Critical")


def check_payment_replay(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_payment_replay", "payment_replay", sev="High")


def check_workflow_bypass(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_workflow_bypass", "workflow_bypass", sev="High")


def check_negative_value(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_negative_value", "negative_value_accepted", sev="High")


def check_limit_manipulation(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_limit_manipulation", "limit_manipulation", sev="Medium")


def check_account_balance_manipulation(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_account_balance_manipulation", "balance_manipulation", sev="Critical")


def check_referral_abuse(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_referral_abuse", "referral_abuse", sev="Low")


def check_free_trial_abuse(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_free_trial_abuse", "free_trial_abuse", sev="Low")


def check_reservation_abuse(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_reservation_abuse", "reservation_abuse", sev="Medium")


def check_inventory_race(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_inventory_race", "inventory_race", sev="High")


def check_privilege_workflow_abuse(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_privilege_workflow_abuse", "privilege_workflow_abuse", sev="High")


def check_refund_abuse(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_refund_abuse", "refund_abuse", sev="High")


def check_toctou(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_toctou", "toctou", sev="High")


def check_double_spending(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_double_spending", "double_spending", sev="Critical")


def check_double_redemption(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_double_redemption", "double_redemption", sev="High")


def check_duplicate_purchase(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_duplicate_purchase", "duplicate_purchase", sev="Medium")


def check_race_password_reset(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_race_password_reset", "race_password_reset", sev="High")


def check_race_account_creation(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_race_account_creation", "race_account_creation", sev="Medium")


def check_payment_callback_race(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_payment_callback_race", "payment_callback_race", sev="High")


def check_file_write_race(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_file_write_race", "file_write_race", sev="Medium")


def check_state_transition_race(ctx: SpecialistContext) -> SpecialistResult:
    return _check_flag_or_pat(ctx, f"{_MOD}:check_state_transition_race", "state_transition_race", sev="High")
