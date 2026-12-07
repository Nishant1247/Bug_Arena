"""Specialist detectors for Chapters 19 (Advanced/Emerging, LLM/MCP, Supply Chain) and 20 (Validation)."""

from __future__ import annotations

from bugarena.audit.specialists.common import (
    SpecialistContext,
    SpecialistResult,
    make_result,
    scan_repo_patterns,
)

_MOD = "src/bugarena/audit/specialists/advanced_validation.py"


def _adv(ctx: SpecialistContext, ref: str, flag: str, patterns: tuple[str, ...] = (), sev: str = "High") -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, patterns) if patterns else []
    vuln = bool(ctx.extra.get(flag) or hits)
    ev = "; ".join(hits[:5]) or (str(ctx.extra[flag]) if ctx.extra.get(flag) else "")
    return make_result(ref, ctx, vulnerable=vuln, severity=sev, evidence=ev)


def check_http_request_smuggling(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_http_request_smuggling", "http_request_smuggling", sev="Critical")


def check_http_response_splitting(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_http_response_splitting", "http_response_splitting", sev="High")


def check_host_header_injection(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_host_header_injection", "host_header_injection", ("request.headers.get(\"Host\")",), sev="Medium")


def check_password_reset_poisoning(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_password_reset_poisoning", "password_reset_poisoning", sev="High")


def check_insecure_deserialization(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_insecure_deserialization", "insecure_deserialization", ("pickle.loads(", "yaml.load("), sev="Critical")


def check_webassembly_security(ctx: SpecialistContext) -> SpecialistResult:
    wasm_hits = [u for u, txt in ctx.scripts if "WebAssembly.instantiate" in txt]
    return make_result(f"{_MOD}:check_webassembly_security", ctx, vulnerable=bool(ctx.extra.get("wasm_unsafe")), severity="Medium", evidence="; ".join(wasm_hits[:3]))


def check_cache_key_confusion(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_cache_key_confusion", "cache_key_confusion", sev="Medium")


def check_oauth_account_linking(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_oauth_account_linking", "oauth_account_linking", sev="High")


def check_web_llm_prompt_injection(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_web_llm_prompt_injection", "llm_prompt_injection", sev="High")


def check_indirect_prompt_injection(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_indirect_prompt_injection", "indirect_prompt_injection", sev="High")


def check_mcp_tool_authorization(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_mcp_tool_authorization", "mcp_tool_authz_gap", sev="High")


def check_mcp_tool_input_validation(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_mcp_tool_input_validation", "mcp_tool_input_gap", sev="High")


def check_mcp_confused_deputy(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_mcp_confused_deputy", "mcp_confused_deputy", sev="Critical")


def check_mcp_data_exfiltration(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_mcp_data_exfiltration", "mcp_data_exfiltration", sev="Critical")


def check_dependency_confusion(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_dependency_confusion", "dependency_confusion", sev="High")


def check_software_supply_chain(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_software_supply_chain", "supply_chain_tamper", sev="High")


def check_auth_requirement_test(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_auth_requirement_test", "unauthenticated_access_confirmed", sev="High")


def check_privilege_requirement_test(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_privilege_requirement_test", "low_privilege_access_confirmed", sev="High")


def check_remediation_validation(ctx: SpecialistContext) -> SpecialistResult:
    return _adv(ctx, f"{_MOD}:check_remediation_validation", "remediation_incomplete", sev="Medium")
