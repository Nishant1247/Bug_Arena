"""Specialist detectors for Chapters 12 (Crypto), 13 (Misconfig), 14 (Info Disclosure), and 16 (Client-Side)."""

from __future__ import annotations

import re

from bugarena.audit.specialists.common import (
    SpecialistContext,
    SpecialistResult,
    make_result,
    scan_repo_patterns,
)

_MOD = "src/bugarena/audit/specialists/crypto_config_disclosure.py"


def _pat(ctx: SpecialistContext, ref: str, patterns: tuple[str, ...], flag: str = "", sev: str = "Medium") -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, patterns) if patterns else []
    vuln = bool(hits or (flag and ctx.extra.get(flag)))
    ev = "; ".join(hits[:5]) or (str(ctx.extra[flag]) if flag and ctx.extra.get(flag) else "")
    return make_result(ref, ctx, vulnerable=vuln, severity=sev, evidence=ev)


def check_weak_encryption(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_weak_encryption", ("DES", "RC4", "AES.MODE_ECB"), "weak_encryption", "High")


def check_weak_hashing(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_weak_hashing", ("hashlib.md5(", "hashlib.sha1("), "weak_hashing", "Medium")


def check_password_storage(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_password_storage", ("plaintext_password",), "plaintext_password_storage", "Critical")


def check_api_key_exposure(ctx: SpecialistContext) -> SpecialistResult:
    js_hits = [u for u, txt in ctx.scripts if re.search(r"(?:AIza[0-9A-Za-z_-]{20,}|sk-[0-9A-Za-z]{20,})", txt)]
    return make_result(f"{_MOD}:check_api_key_exposure", ctx, vulnerable=bool(js_hits), severity="High", evidence="; ".join(js_hits[:5]))


def check_private_key_exposure(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_private_key_exposure", ("-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----"), "private_key_exposed", "Critical")


def check_tls_configuration(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_tls_configuration", ("PROTOCOL_TLSv1", "SSLv23"), "weak_tls", "High")


def check_certificate_validation(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_certificate_validation", ("verify=False", "NODE_TLS_REJECT_UNAUTHORIZED"), "cert_validation_disabled", "High")


def check_sensitive_data_in_urls(ctx: SpecialistContext) -> SpecialistResult:
    leaks = [e.get("url", "") for e in ctx.har_entries if re.search(r"[?&](?:token|key|secret|password|ssn)=", str(e.get("url", "")), re.IGNORECASE)]
    return make_result(f"{_MOD}:check_sensitive_data_in_urls", ctx, vulnerable=bool(leaks), severity="Medium", evidence="; ".join(leaks[:5]))


def check_sensitive_data_in_logs(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_sensitive_data_in_logs", ("logger.info(f\"password", "print(secret"), "sensitive_logs", "Medium")


def check_insecure_randomness(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_insecure_randomness", ("random.random(", "Math.random("), "insecure_random", "Medium")


def check_encryption_key_management(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_encryption_key_management", ("hardcoded_key =",), "key_management_gap", "High")


def check_debug_mode_exposure(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_debug_mode_exposure", ("DEBUG = True", "app.run(debug=True)"), "debug_mode", "High")


def check_default_credentials(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_default_credentials", ("admin:admin", "password123"), "default_credentials", "Critical")


def check_directory_listing(ctx: SpecialistContext) -> SpecialistResult:
    hits = [e.get("url") for e in ctx.har_entries if "Index of /" in str(e.get("preview", ""))]
    return make_result(f"{_MOD}:check_directory_listing", ctx, vulnerable=bool(hits or ctx.extra.get("directory_listing")), severity="Low", evidence=str(hits[:5]))


def check_verbose_error_messages(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_verbose_error_messages", ("Traceback (most recent call last)",), "verbose_errors", "Low")


def check_stack_trace_exposure(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_stack_trace_exposure", ("traceback.format_exc()",), "stack_trace_exposed", "Low")


def check_http_methods(ctx: SpecialistContext) -> SpecialistResult:
    allow = ctx.safe_headers().get("allow", "")
    dangerous = [m for m in ("TRACE", "TRACK", "PUT", "DELETE") if m in allow.upper()]
    return make_result(f"{_MOD}:check_http_methods", ctx, vulnerable=bool(dangerous), severity="Low", evidence=f"Allow: {allow}")


def check_admin_interface_exposure(ctx: SpecialistContext) -> SpecialistResult:
    exposed = [e.get("url") for e in ctx.har_entries if "/admin" in str(e.get("url", "")).lower() and e.get("status") == 200]
    return make_result(f"{_MOD}:check_admin_interface_exposure", ctx, vulnerable=bool(exposed), severity="High", evidence=str(exposed[:5]))


def check_unnecessary_services(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_unnecessary_services", (), "unnecessary_services", "Low")


def check_insecure_defaults(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_insecure_defaults", ("SESSION_COOKIE_SECURE = False",), "insecure_defaults", "Medium")


def check_dependency_vulnerabilities(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_dependency_vulnerabilities", (), "vulnerable_dependencies", "Medium")


def check_container_misconfiguration(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_container_misconfiguration", ("privileged: true", "USER root"), "container_misconfig", "High")


def check_cicd_misconfiguration(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_cicd_misconfiguration", ("pull_request_target",), "cicd_misconfig", "High")


def check_pii_exposure(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_pii_exposure", (), "pii_exposed", "High")


def check_email_disclosure(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_email_disclosure", (), "email_disclosed", "Low")


def check_internal_ip_disclosure(ctx: SpecialistContext) -> SpecialistResult:
    hdrs = " ".join(ctx.safe_headers().values())
    ips = re.findall(r"\b(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)\b", hdrs)
    return make_result(f"{_MOD}:check_internal_ip_disclosure", ctx, vulnerable=bool(ips), severity="Low", evidence=str(ips[:5]))


def check_git_history_exposure(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_git_history_exposure", (), "git_history_secret", "High")


def check_error_based_disclosure(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_error_based_disclosure", (), "error_disclosure", "Low")


def check_database_error_disclosure(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_database_error_disclosure", ("PG::Error", "mysql_fetch"), "db_error_disclosure", "Medium")


def check_cloud_config_exposure(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_cloud_config_exposure", (), "cloud_config_exposed", "High")


def check_pii_in_search_results(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_pii_in_search_results", (), "pii_in_search", "Medium")


def check_backup_data_exposure(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_backup_data_exposure", (), "backup_data_exposed", "High")


def check_prototype_pollution(ctx: SpecialistContext) -> SpecialistResult:
    js_hits = [u for u, txt in ctx.scripts if "__proto__" in txt or "constructor.prototype" in txt]
    return make_result(f"{_MOD}:check_prototype_pollution", ctx, vulnerable=bool(js_hits or ctx.extra.get("prototype_pollution")), severity="High", evidence="; ".join(js_hits[:5]))


def check_indexeddb_exposure(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_indexeddb_exposure", ("indexedDB.open(",), "indexeddb_exposure", "Low")


def check_client_side_authorization(ctx: SpecialistContext) -> SpecialistResult:
    return _pat(ctx, f"{_MOD}:check_client_side_authorization", ("isAdmin ===",), "client_side_authz", "High")


def check_browser_cache_exposure(ctx: SpecialistContext) -> SpecialistResult:
    cc = ctx.safe_headers().get("cache-control", "").lower()
    vuln = bool(cc) and "no-store" not in cc and "private" not in cc
    return make_result(f"{_MOD}:check_browser_cache_exposure", ctx, vulnerable=vuln, severity="Low", evidence=f"Cache-Control: {cc}")
