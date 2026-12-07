"""Specialist detectors for Chapters 5 (Injection), 6 (XSS), 7 (CSRF/Browser), and 8 (SSRF)."""

from __future__ import annotations

from bugarena.audit.specialists.common import (
    SpecialistContext,
    SpecialistResult,
    make_result,
    scan_repo_patterns,
)

_MOD = "src/bugarena/audit/specialists/injection_xss_csrf.py"


def _pattern_or_flag(ctx: SpecialistContext, ref: str, patterns: tuple[str, ...], flag: str, sev: str = "High") -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, patterns)
    ev = "; ".join(hits[:5]) or (str(ctx.extra[flag]) if ctx.extra.get(flag) else "")
    return make_result(ref, ctx, vulnerable=bool(hits or ctx.extra.get(flag)), severity=sev, evidence=ev)


def check_sqli(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_sqli", ('execute(f"', 'execute("SELECT ', "cursor.execute(sql +"), "sqli", "Critical")


def check_blind_sqli(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_blind_sqli", ("blind_sqli",), "blind_sqli", "Critical")


def check_time_based_sqli(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_time_based_sqli", ("pg_sleep", "WAITFOR DELAY"), "time_based_sqli", "High")


def check_union_based_sqli(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_union_based_sqli", ("UNION SELECT",), "union_sqli", "Critical")


def check_error_based_sqli(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_error_based_sqli", ("SQL syntax", "sqlite3.OperationalError", "psycopg2.errors"), "error_sqli", "High")


def check_nosql_injection(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_nosql_injection", ("$where", "$ne", "$gt"), "nosql_injection", "High")


def check_ldap_injection(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_ldap_injection", ("ldap.search_s(f", "(&(uid="), "ldap_injection", "High")


def check_xpath_injection(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_xpath_injection", ("xpath(f\"", ".find(f\"//"), "xpath_injection", "High")


def check_ssti(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_ssti", ("render_template_string(", "jinja2.Template("), "ssti", "Critical")


def check_expression_language_injection(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_expression_language_injection", ("SpelExpressionParser", "Ognl.getValue"), "el_injection", "Critical")


def check_crlf_injection(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_crlf_injection", ("\\r\\n",), "crlf_injection", "Medium")


def check_http_header_injection(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_http_header_injection", ("response.headers[",), "header_injection", "Medium")


def check_xxe(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_xxe", ("xml.etree.ElementTree", "resolve_entities=True"), "xxe", "High")


def check_csv_injection(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_csv_injection", ("csv.writer(",), "csv_injection", "Low")


def check_email_header_injection(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_email_header_injection", ("smtplib", "Bcc:"), "email_header_injection", "Medium")


def check_ssi_injection(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_ssi_injection", ("<!--#exec", "Options +Includes"), "ssi_injection", "High")


def check_reflected_xss(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_reflected_xss", ("mark_safe(", "dangerouslySetInnerHTML"), "reflected_xss", "High")


def check_stored_xss(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_stored_xss", ("innerHTML =", "v-html="), "stored_xss", "High")


def check_dom_xss(ctx: SpecialistContext) -> SpecialistResult:
    js_hits = [u for u, txt in ctx.scripts if "innerHTML" in txt and "location." in txt]
    return make_result(f"{_MOD}:check_dom_xss", ctx, vulnerable=bool(js_hits or ctx.extra.get("dom_xss")), severity="High", evidence="; ".join(js_hits[:5]))


def check_blind_xss(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_blind_xss", (), "blind_xss", "High")


def check_self_xss(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_self_xss", (), "self_xss", "Low")


def check_mutation_xss(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_mutation_xss", ("DOMParser().parseFromString",), "mutation_xss", "High")


def check_html_injection(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_html_injection", ("outerHTML =", "insertAdjacentHTML("), "html_injection", "Medium")


def check_js_injection(ctx: SpecialistContext) -> SpecialistResult:
    js_hits = [u for u, txt in ctx.scripts if "eval(" in txt or "new Function(" in txt]
    return make_result(f"{_MOD}:check_js_injection", ctx, vulnerable=bool(js_hits or ctx.extra.get("js_injection")), severity="High", evidence="; ".join(js_hits[:5]))


def check_attribute_injection(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_attribute_injection", ("setAttribute(",), "attribute_injection", "Medium")


def check_context_based_xss(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_context_based_xss", (), "context_xss", "Medium")


def check_csrf(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_csrf", ("csrf_exempt", "CSRF_ENABLED = False"), "csrf", "Medium")


def check_login_csrf(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_login_csrf", (), "login_csrf", "Medium")


def check_logout_csrf(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_logout_csrf", (), "logout_csrf", "Low")


def check_cors_misconfiguration(ctx: SpecialistContext) -> SpecialistResult:
    hdrs = ctx.safe_headers()
    acao = hdrs.get("access-control-allow-origin", "")
    acac = hdrs.get("access-control-allow-credentials", "").lower()
    vuln = acao == "*" and acac == "true"
    return make_result(f"{_MOD}:check_cors_misconfiguration", ctx, vulnerable=vuln or bool(ctx.extra.get("cors_misconfig")), severity="High", evidence=f"ACAO={acao} ACAC={acac}")


def check_origin_validation_bypass(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_origin_validation_bypass", (".endswith(", "origin in "), "origin_bypass", "High")


def check_postmessage(ctx: SpecialistContext) -> SpecialistResult:
    js_hits = [u for u, txt in ctx.scripts if "postMessage(" in txt and "event.origin" not in txt]
    return make_result(f"{_MOD}:check_postmessage", ctx, vulnerable=bool(js_hits or ctx.extra.get("postmessage")), severity="Medium", evidence="; ".join(js_hits[:5]))


def check_open_redirect(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_open_redirect", ("redirect(request.args", "RedirectResponse(url="), "open_redirect", "Medium")


def check_dom_clobbering(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_dom_clobbering", ("window.defaultConfig", "document.currentScript"), "dom_clobbering", "Medium")


def check_web_cache_deception(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_web_cache_deception", (), "cache_deception", "Medium")


def check_web_cache_poisoning(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_web_cache_poisoning", ("X-Forwarded-Host",), "cache_poisoning", "High")


def check_basic_ssrf(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_basic_ssrf", ("requests.get(url", "httpx.get(url"), "basic_ssrf", "High")


def check_blind_ssrf(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_blind_ssrf", (), "blind_ssrf", "High")


def check_internal_network_ssrf(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_internal_network_ssrf", ("127.0.0.1", "10.0.0."), "internal_ssrf", "High")


def check_cloud_metadata_ssrf(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_cloud_metadata_ssrf", ("169.254.169.254", "metadata.google.internal"), "metadata_ssrf", "Critical")


def check_dns_based_ssrf(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_dns_based_ssrf", (), "dns_ssrf", "High")


def check_redirect_based_ssrf(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_redirect_based_ssrf", ("follow_redirects=True", "allow_redirects=True"), "redirect_ssrf", "Medium")


def check_ssrf_filter_bypass(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_ssrf_filter_bypass", (), "ssrf_bypass", "High")


def check_protocol_based_ssrf(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_protocol_based_ssrf", ("file://", "gopher://"), "protocol_ssrf", "High")


def check_host_validation_bypass(ctx: SpecialistContext) -> SpecialistResult:
    return _pattern_or_flag(ctx, f"{_MOD}:check_host_validation_bypass", (), "host_bypass", "Medium")
