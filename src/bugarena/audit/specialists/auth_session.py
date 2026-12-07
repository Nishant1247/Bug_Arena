"""Specialist detectors for Chapters 2 (Authentication), 3 (Authorization), and 4 (Session Management)."""

from __future__ import annotations

from bugarena.audit.specialists.common import (
    SpecialistContext,
    SpecialistResult,
    make_result,
    scan_repo_patterns,
)

_MOD = "src/bugarena/audit/specialists/auth_session.py"


def _extra_flag(ctx: SpecialistContext, ref: str, key: str, sev: str = "High") -> SpecialistResult:
    val = ctx.extra.get(key)
    return make_result(ref, ctx, vulnerable=bool(val), severity=sev, evidence=str(val)[:300] if val else "")


def check_username_enumeration(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("User not found", "Invalid username", "email does not exist"))
    return make_result(f"{_MOD}:check_username_enumeration", ctx, vulnerable=bool(hits or ctx.extra.get("username_enumeration")), severity="Medium", evidence="; ".join(hits[:5]))


def check_weak_password_policy(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("min_length=4", "minLength: 4", "len(password) < 6"))
    return make_result(f"{_MOD}:check_weak_password_policy", ctx, vulnerable=bool(hits or ctx.extra.get("weak_password_policy")), severity="Medium", evidence="; ".join(hits[:5]))


def check_brute_force_protection(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_brute_force_protection", "missing_brute_force_protection", "High")


def check_account_lockout(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_account_lockout", "account_lockout_gap", "Medium")


def check_credential_stuffing_protection(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_credential_stuffing_protection", "credential_stuffing_gap", "Medium")


def check_password_reset_security(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("reset_token = str(user.id)", "random.randint("))
    return make_result(f"{_MOD}:check_password_reset_security", ctx, vulnerable=bool(hits or ctx.extra.get("weak_reset_token")), severity="High", evidence="; ".join(hits[:5]))


def check_password_reset_token_leakage(ctx: SpecialistContext) -> SpecialistResult:
    leaked = [e.get("url", "") for e in ctx.har_entries if "reset" in str(e.get("url", "")).lower() and "token=" in str(e.get("url", "")).lower()]
    return make_result(f"{_MOD}:check_password_reset_token_leakage", ctx, vulnerable=bool(leaked), severity="High", evidence="; ".join(leaked[:3]))


def check_mfa_bypass(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_mfa_bypass", "mfa_bypass", "Critical")


def check_mfa_fatigue(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_mfa_fatigue", "mfa_fatigue_gap", "Medium")


def check_otp_reuse(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_otp_reuse", "otp_reuse", "High")


def check_otp_expiration(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_otp_expiration", "otp_no_expiry", "High")


def check_otp_rate_limiting(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_otp_rate_limiting", "otp_no_rate_limit", "High")


def check_remember_me_security(ctx: SpecialistContext) -> SpecialistResult:
    weak = [c.get("name") for c in ctx.cookies if "remember" in str(c.get("name", "")).lower() and (not c.get("httpOnly") or not c.get("secure"))]
    return make_result(f"{_MOD}:check_remember_me_security", ctx, vulnerable=bool(weak), severity="Medium", evidence=str(weak))


def check_oauth_misconfiguration(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("redirect_uri_allow_wildcard", "state_check=False", "verify_state = False"))
    return make_result(f"{_MOD}:check_oauth_misconfiguration", ctx, vulnerable=bool(hits or ctx.extra.get("oauth_misconfig")), severity="High", evidence="; ".join(hits[:5]))


def check_account_recovery_abuse(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_account_recovery_abuse", "account_recovery_abuse", "High")


def check_email_verification_bypass(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_email_verification_bypass", "email_verification_bypass", "Medium")


def check_registration_abuse(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_registration_abuse", "registration_abuse", "Medium")


def check_authentication_downgrade(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_authentication_downgrade", "auth_downgrade", "High")


def check_idor(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_idor", "idor_detected", "High")


def check_bola(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_bola", "bola_detected", "High")


def check_bfla(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_bfla", "bfla_detected", "High")


def check_bopla(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_bopla", "bopla_detected", "Medium")


def check_horizontal_privilege_escalation(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_horizontal_privilege_escalation", "horizontal_privesc", "High")


def check_vertical_privilege_escalation(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_vertical_privilege_escalation", "vertical_privesc", "Critical")


def check_forced_browsing(ctx: SpecialistContext) -> SpecialistResult:
    exposed = [e.get("url") for e in ctx.har_entries if "/admin" in str(e.get("url", "")).lower() and e.get("status") == 200]
    return make_result(f"{_MOD}:check_forced_browsing", ctx, vulnerable=bool(exposed or ctx.extra.get("forced_browsing")), severity="High", evidence=str(exposed[:5]))


def check_missing_authorization(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_missing_authorization", "missing_authorization", "High")


def check_role_manipulation(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_role_manipulation", "role_manipulation", "High")


def check_tenant_isolation(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_tenant_isolation", "tenant_isolation_breach", "Critical")


def check_file_access_control(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_file_access_control", "file_access_control_gap", "High")


def check_admin_endpoint_exposure(ctx: SpecialistContext) -> SpecialistResult:
    exposed = [e.get("url") for e in ctx.har_entries if any(k in str(e.get("url", "")).lower() for k in ("/admin", "/internal/")) and e.get("status") == 200]
    return make_result(f"{_MOD}:check_admin_endpoint_exposure", ctx, vulnerable=bool(exposed), severity="High", evidence=str(exposed[:5]))


def check_object_ownership_validation(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_object_ownership_validation", "ownership_validation_gap", "High")


def check_mass_assignment(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("**request.json", "model_validate(raw)", "extra=\"allow\""))
    return make_result(f"{_MOD}:check_mass_assignment", ctx, vulnerable=bool(ctx.extra.get("mass_assignment") or hits), severity="High", evidence="; ".join(hits[:5]))


def check_session_fixation(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_session_fixation", "session_fixation", "High")


def check_session_hijacking_exposure(ctx: SpecialistContext) -> SpecialistResult:
    insec = [c.get("name") for c in ctx.cookies if not c.get("httpOnly") or not c.get("secure")]
    return make_result(f"{_MOD}:check_session_hijacking_exposure", ctx, vulnerable=bool(insec), severity="Medium", evidence=str(insec))


def check_session_expiration(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_session_expiration", "session_no_expiration", "Medium")


def check_logout_invalidation(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_logout_invalidation", "logout_not_invalidated", "Medium")


def check_concurrent_session_testing(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_concurrent_session_testing", "concurrent_session_violation", "Low")


def check_token_predictability(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("random.choice(", "random.randint(", "math.random("))
    return make_result(f"{_MOD}:check_token_predictability", ctx, vulnerable=bool(hits), severity="High", evidence="; ".join(hits[:5]))


def check_jwt_expiration(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ('"verify_exp": False', "verify_exp=False"))
    return make_result(f"{_MOD}:check_jwt_expiration", ctx, vulnerable=bool(hits), severity="High", evidence="; ".join(hits[:5]))


def check_jwt_signature_validation(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ('"verify_signature": False', "verify_signature=False"))
    return make_result(f"{_MOD}:check_jwt_signature_validation", ctx, vulnerable=bool(hits), severity="Critical", evidence="; ".join(hits[:5]))


def check_jwt_algorithm_confusion(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ('algorithms=["none"]', "alg\": \"none\"", "jwt.decode("))
    unsafe = [h for h in hits if "none" in h or "algorithms=" not in h]
    return make_result(f"{_MOD}:check_jwt_algorithm_confusion", ctx, vulnerable=bool(unsafe and ctx.extra.get("jwt_alg_confusion", True) and any("none" in u for u in unsafe)), severity="Critical", evidence="; ".join(unsafe[:5]))


def check_refresh_token_rotation(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_refresh_token_rotation", "refresh_token_not_rotated", "Medium")


def check_csrf_token_validation(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_csrf_token_validation", "missing_csrf_validation", "Medium")


def check_session_revocation(ctx: SpecialistContext) -> SpecialistResult:
    return _extra_flag(ctx, f"{_MOD}:check_session_revocation", "session_not_revoked", "Medium")
