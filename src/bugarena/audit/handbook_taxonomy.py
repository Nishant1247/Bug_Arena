"""Complete 272-item Bug Bounty Security Testing Handbook taxonomy, test module schema, and tool mapping."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

HANDBOOK_GLOSSARY: dict[str, str] = {
    "Asset": "A system, domain, application, API, host, account or data store that has value and may be in scope.",
    "Attack surface": "The collection of reachable entry points and trust boundaries an attacker could interact with.",
    "Authentication": "The process of verifying an identity.",
    "Authorization": "The process of deciding what an authenticated identity is permitted to do.",
    "BOLA": "Broken Object Level Authorization; API object access is not properly authorized.",
    "BFLA": "Broken Function Level Authorization; a caller can invoke a function beyond their role.",
    "BOPLA": "Broken Object Property Level Authorization; object fields are exposed or modifiable beyond permission.",
    "CORS": "Cross-Origin Resource Sharing; browser policy controlling cross-origin access to responses.",
    "CSRF": "Cross-Site Request Forgery; a browser is induced to send an authenticated request without intended user action.",
    "CSP": "Content Security Policy; browser policy controlling permitted resource and script execution.",
    "CVSS": "Common Vulnerability Scoring System; a standardized framework for expressing vulnerability severity.",
    "IDOR": "Insecure Direct Object Reference; a reference to an object is exposed and access checks are missing or inadequate.",
    "MFA": "Multi-Factor Authentication; authentication using more than one factor.",
    "OWASP": "Open Worldwide Application Security Project; community focused on application security guidance and standards.",
    "PII": "Personally Identifiable Information; information that identifies or can be linked to an individual.",
    "RLS": "Row Level Security; database policies that restrict rows visible or modifiable by a database role.",
    "SSRF": "Server-Side Request Forgery; user input causes a server to make an unintended request.",
    "SSTI": "Server-Side Template Injection; untrusted input is interpreted as template instructions.",
    "TOCTOU": "Time-of-check/time-of-use; a resource changes between validation and use.",
    "WSTG": "OWASP Web Security Testing Guide; a structured methodology for web application security testing.",
}


class HandbookTestModule(BaseModel):
    """Required test module structure from Handbook Chapter 23."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    test_id: str
    category: str
    test_name: str
    objective: str
    scope_requirements: str
    preconditions: str
    test_procedure: tuple[str, ...]
    safe_test_data: str
    expected_secure_behavior: str
    detection_signals: tuple[str, ...]
    verification_procedure: str
    evidence: str = ""
    confidence: float = Field(default=0.85, ge=0.0, le=1.0)
    severity_rationale: str
    remediation: str
    regression_test: str
    coverage_status: Literal["COVERED", "NEW", "NOT_YET_POSSIBLE"]
    module_ref: str
    glossary_terms: tuple[str, ...] = ()


TOOL_CAPABILITY_MAPPING: tuple[dict[str, str], ...] = (
    {"tool": "Burp Suite", "category": "Proxy / HTTP history / Repeater", "bugarena_equivalent": "src/bugarena/inspect/telemetry_collectors.py:collect_network_and_security + src/bugarena/browser/cdp.py", "status": "INTERNAL"},
    {"tool": "OWASP ZAP", "category": "Passive + active web scanning", "bugarena_equivalent": "src/bugarena/inspect/site_runner.py:run_full_site_inspection + src/bugarena/audit/specialists/injection_xss_csrf.py", "status": "INTERNAL"},
    {"tool": "Nmap", "category": "Network discovery & service enumeration", "bugarena_equivalent": "src/bugarena/audit/specialists/recon_surface.py:check_network_surface (authorized loopback/in-scope socket/header checks)", "status": "INTERNAL"},
    {"tool": "Nuclei", "category": "Template-based checks", "bugarena_equivalent": "src/bugarena/audit/specialists/crypto_config_disclosure.py + src/bugarena/audit/specialists/recon_surface.py", "status": "INTERNAL"},
    {"tool": "Subfinder", "category": "Passive subdomain discovery", "bugarena_equivalent": "src/bugarena/audit/specialists/recon_surface.py:check_subdomain_dns_surface", "status": "INTERNAL"},
    {"tool": "Amass", "category": "Attack-surface mapping & DNS intelligence", "bugarena_equivalent": "src/bugarena/audit/specialists/recon_surface.py:check_subdomain_dns_surface", "status": "INTERNAL"},
    {"tool": "httpx", "category": "HTTP probing & metadata collection", "bugarena_equivalent": "src/bugarena/inspect/telemetry_collectors.py:collect_robots_and_sitemap + src/bugarena/inspect/precision_observer.py", "status": "INTERNAL"},
    {"tool": "Katana", "category": "Web crawling & endpoint discovery", "bugarena_equivalent": "src/bugarena/inspect/perf_interaction_collectors.py:collect_interaction_and_memory + src/bugarena/audit/specialists/recon_surface.py", "status": "INTERNAL"},
    {"tool": "SQLmap", "category": "Automated SQL injection testing", "bugarena_equivalent": "src/bugarena/audit/specialists/injection_xss_csrf.py:check_injection_patterns (safe lab/static+response analysis)", "status": "INTERNAL"},
    {"tool": "Nikto", "category": "Web server misconfiguration checks", "bugarena_equivalent": "src/bugarena/inspect/telemetry_collectors.py:collect_network_and_security + src/bugarena/audit/specialists/crypto_config_disclosure.py", "status": "INTERNAL"},
    {"tool": "Semgrep", "category": "SAST against source code", "bugarena_equivalent": "src/bugarena/audit/security_detectors.py:_detect_security + src/bugarena/audit/specialists/", "status": "INTERNAL"},
    {"tool": "Gitleaks", "category": "Secret detection in repos & history", "bugarena_equivalent": "src/bugarena/audit/security_detectors.py:_detect_security + src/bugarena/audit/specialists/crypto_config_disclosure.py", "status": "INTERNAL"},
    {"tool": "Trivy", "category": "Dependency, container, filesystem & config scanning", "bugarena_equivalent": "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_supply_chain_and_containers", "status": "INTERNAL"},
    {"tool": "Postman", "category": "API request construction & assertions", "bugarena_equivalent": "src/bugarena/audit/specialists/api_files_logic.py:check_api_security", "status": "INTERNAL"},
    {"tool": "MobSF", "category": "Static & dynamic mobile app analysis", "bugarena_equivalent": "Out of scope for web/browser MCP when no Android/iOS binary or mobile emulator is attached; static manifest/config checks only in recon_surface.py", "status": "PARTIAL_OUT_OF_SCOPE"},
)


# Format: (chapter_num, chapter_title, prefix, items)
# Each item: (test_name, coverage_status, module_ref, glossary_terms)
_RAW_CHAPTERS: tuple[tuple[int, str, str, tuple[tuple[str, str, str, tuple[str, ...]], ...]], ...] = (
    (1, "1. Reconnaissance and Attack-Surface Discovery", "RECON", (
        ("Subdomain Enumeration", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_subdomain_enumeration", ("Asset", "Attack surface")),
        ("DNS Enumeration", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_dns_enumeration", ("Asset", "Attack surface")),
        ("Passive Reconnaissance", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_passive_recon", ("Asset", "Attack surface")),
        ("Active Reconnaissance", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_robots_and_sitemap", ("Asset", "Attack surface")),
        ("Port Scanning", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_port_scanning", ("Asset", "Attack surface")),
        ("Technology Fingerprinting", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_network_and_security", ("Asset", "Attack surface")),
        ("Web Crawling", "COVERED", "src/bugarena/inspect/perf_interaction_collectors.py:collect_interaction_and_memory", ("Attack surface", "WSTG")),
        ("Directory Enumeration", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_directory_enumeration", ("Attack surface", "WSTG")),
        ("Endpoint Discovery", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_sources", ("Attack surface",)),
        ("Parameter Discovery", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_parameter_discovery", ("Attack surface",)),
        ("JavaScript Analysis", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_sources", ("Attack surface",)),
        ("Source Map Exposure", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_sources", ("Attack surface",)),
        ("Git Exposure", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_git_exposure", ("Asset",)),
        ("Backup File Discovery", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_backup_file_discovery", ("Asset",)),
        ("Cloud Asset Discovery", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_cloud_asset_discovery", ("Asset", "Attack surface")),
    )),
    (2, "2. Authentication Testing", "AUTHN", (
        ("Username Enumeration", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_username_enumeration", ("Authentication", "WSTG")),
        ("Weak Password Policy", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_weak_password_policy", ("Authentication", "OWASP")),
        ("Brute-Force Protection", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_brute_force_protection", ("Authentication",)),
        ("Account Lockout", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_account_lockout", ("Authentication",)),
        ("Credential-Stuffing Protection", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_credential_stuffing_protection", ("Authentication",)),
        ("Password Reset Security", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_password_reset_security", ("Authentication",)),
        ("Password-Reset Token Leakage", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_password_reset_token_leakage", ("Authentication",)),
        ("MFA Bypass", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_mfa_bypass", ("Authentication", "MFA")),
        ("MFA Fatigue", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_mfa_fatigue", ("Authentication", "MFA")),
        ("OTP Reuse", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_otp_reuse", ("Authentication", "MFA")),
        ("OTP Expiration", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_otp_expiration", ("Authentication", "MFA")),
        ("OTP Rate Limiting", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_otp_rate_limiting", ("Authentication", "MFA")),
        ("Remember-Me Security", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_remember_me_security", ("Authentication",)),
        ("OAuth Misconfiguration", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_oauth_misconfiguration", ("Authentication", "CSRF")),
        ("Account-Recovery Abuse", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_account_recovery_abuse", ("Authentication",)),
        ("Email-Verification Bypass", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_email_verification_bypass", ("Authentication",)),
        ("Registration Abuse", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_registration_abuse", ("Authentication",)),
        ("Authentication Downgrade", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_authentication_downgrade", ("Authentication",)),
    )),
    (3, "3. Authorization and Access-Control Testing", "AUTHZ", (
        ("IDOR", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_idor", ("Authorization", "IDOR")),
        ("BOLA", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_bola", ("Authorization", "BOLA")),
        ("BFLA", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_bfla", ("Authorization", "BFLA")),
        ("BOPLA", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_bopla", ("Authorization", "BOPLA")),
        ("Horizontal Privilege Escalation", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_horizontal_privilege_escalation", ("Authorization", "IDOR")),
        ("Vertical Privilege Escalation", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_vertical_privilege_escalation", ("Authorization", "BFLA")),
        ("Forced Browsing", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_forced_browsing", ("Authorization", "WSTG")),
        ("Missing Authorization", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_missing_authorization", ("Authorization",)),
        ("Role Manipulation", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_role_manipulation", ("Authorization", "BOPLA")),
        ("Tenant Isolation", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_tenant_isolation", ("Authorization", "RLS")),
        ("File Access Control", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_file_access_control", ("Authorization",)),
        ("Admin Endpoint Exposure", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_admin_endpoint_exposure", ("Authorization", "BFLA")),
        ("Object Ownership Validation", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_object_ownership_validation", ("Authorization", "BOLA")),
        ("Mass Assignment", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_mass_assignment", ("Authorization", "BOPLA")),
    )),
    (4, "4. Session Management Testing", "SESS", (
        ("Session Fixation", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_session_fixation", ("Authentication", "WSTG")),
        ("Session Hijacking Exposure", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_session_hijacking_exposure", ("Authentication",)),
        ("Session Expiration", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_session_expiration", ("Authentication",)),
        ("Logout Invalidation", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_logout_invalidation", ("Authentication",)),
        ("Concurrent Session Testing", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_concurrent_session_testing", ("Authentication",)),
        ("Cookie Security", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_application", ("WSTG",)),
        ("Token Predictability", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_token_predictability", ("Authentication",)),
        ("JWT Expiration", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_jwt_expiration", ("Authentication",)),
        ("JWT Signature Validation", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_jwt_signature_validation", ("Authentication",)),
        ("JWT Algorithm Confusion", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_jwt_algorithm_confusion", ("Authentication",)),
        ("Refresh Token Rotation", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_refresh_token_rotation", ("Authentication",)),
        ("CSRF Token Validation", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_csrf_token_validation", ("CSRF",)),
        ("Session Revocation", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_session_revocation", ("Authentication",)),
    )),
    (5, "5. Injection Vulnerability Testing", "INJ", (
        ("SQL Injection (SQLi)", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_sqli", ("OWASP", "WSTG")),
        ("Blind SQL Injection", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_blind_sqli", ("OWASP", "WSTG")),
        ("Time-Based SQL Injection", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_time_based_sqli", ("OWASP", "WSTG")),
        ("Union-Based SQL Injection", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_union_based_sqli", ("OWASP", "WSTG")),
        ("Error-Based SQL Injection", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_error_based_sqli", ("OWASP", "WSTG")),
        ("NoSQL Injection", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_nosql_injection", ("OWASP",)),
        ("LDAP Injection", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_ldap_injection", ("OWASP",)),
        ("XPath Injection", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_xpath_injection", ("OWASP",)),
        ("OS Command Injection", "COVERED", "src/bugarena/audit/security_detectors.py:_detect_security", ("OWASP",)),
        ("Server-Side Template Injection (SSTI)", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_ssti", ("SSTI", "OWASP")),
        ("Expression Language Injection", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_expression_language_injection", ("SSTI",)),
        ("CRLF Injection", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_crlf_injection", ("OWASP",)),
        ("HTTP Header Injection", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_http_header_injection", ("OWASP",)),
        ("XML External Entity (XXE)", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_xxe", ("OWASP",)),
        ("Code Injection", "COVERED", "src/bugarena/audit/security_detectors.py:_detect_security", ("OWASP",)),
        ("CSV Injection", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_csv_injection", ("OWASP",)),
        ("Email Header Injection", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_email_header_injection", ("OWASP",)),
        ("Server-Side Includes Injection", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_ssi_injection", ("OWASP",)),
    )),
    (6, "6. Cross-Site Scripting (XSS) Testing", "XSS", (
        ("Reflected XSS", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_reflected_xss", ("OWASP", "CSP")),
        ("Stored XSS", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_stored_xss", ("OWASP", "CSP")),
        ("DOM-Based XSS", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_dom_xss", ("OWASP", "CSP")),
        ("Blind XSS", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_blind_xss", ("OWASP",)),
        ("Self-XSS", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_self_xss", ("OWASP",)),
        ("Mutation XSS", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_mutation_xss", ("OWASP",)),
        ("HTML Injection", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_html_injection", ("OWASP",)),
        ("JavaScript Injection", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_js_injection", ("OWASP",)),
        ("Attribute Injection", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_attribute_injection", ("OWASP",)),
        ("Context-Based XSS", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_context_based_xss", ("OWASP",)),
        ("CSP Bypass", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_network_and_security", ("CSP",)),
    )),
    (7, "7. CSRF and Browser Security", "BSEC", (
        ("CSRF", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_csrf", ("CSRF",)),
        ("Login CSRF", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_login_csrf", ("CSRF",)),
        ("Logout CSRF", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_logout_csrf", ("CSRF",)),
        ("SameSite Cookie Misconfiguration", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_application", ("CSRF",)),
        ("Clickjacking", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_network_and_security", ("CSP",)),
        ("CORS Misconfiguration", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_cors_misconfiguration", ("CORS",)),
        ("Origin Validation Bypass", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_origin_validation_bypass", ("CORS",)),
        ("PostMessage Vulnerability", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_postmessage", ("WSTG",)),
        ("Open Redirect", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_open_redirect", ("WSTG",)),
        ("DOM Clobbering", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_dom_clobbering", ("WSTG",)),
        ("Web Cache Deception", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_web_cache_deception", ("WSTG",)),
        ("Web Cache Poisoning", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_web_cache_poisoning", ("WSTG",)),
    )),
    (8, "8. Server-Side Request Forgery (SSRF)", "SSRF", (
        ("Basic SSRF", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_basic_ssrf", ("SSRF",)),
        ("Blind SSRF", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_blind_ssrf", ("SSRF",)),
        ("Internal Network SSRF", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_internal_network_ssrf", ("SSRF",)),
        ("Cloud Metadata SSRF", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_cloud_metadata_ssrf", ("SSRF",)),
        ("DNS-Based SSRF", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_dns_based_ssrf", ("SSRF",)),
        ("Redirect-Based SSRF", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_redirect_based_ssrf", ("SSRF",)),
        ("SSRF Filter Bypass", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_ssrf_filter_bypass", ("SSRF",)),
        ("Protocol-Based SSRF", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_protocol_based_ssrf", ("SSRF",)),
        ("Host Validation Bypass", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_host_validation_bypass", ("SSRF",)),
    )),
    (9, "9. API Security Testing", "API", (
        ("BOLA", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_api_bola", ("BOLA", "OWASP")),
        ("BFLA", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_api_bfla", ("BFLA", "OWASP")),
        ("BOPLA", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_api_bopla", ("BOPLA", "OWASP")),
        ("Broken API Authentication", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_broken_api_auth", ("Authentication", "OWASP")),
        ("Mass Assignment", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_api_mass_assignment", ("BOPLA", "OWASP")),
        ("Excessive Data Exposure", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_excessive_data_exposure", ("BOPLA", "PII")),
        ("Rate-Limit Testing", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_rate_limit", ("OWASP",)),
        ("Resource-Consumption Testing", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_resource_consumption", ("OWASP",)),
        ("API Inventory Testing", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_api_inventory", ("Asset", "Attack surface")),
        ("API Version Testing", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_api_version", ("Attack surface",)),
        ("GraphQL Introspection", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_graphql_introspection", ("Attack surface",)),
        ("GraphQL Authorization", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_graphql_authorization", ("Authorization", "BOLA")),
        ("GraphQL Batching", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_graphql_batching", ("OWASP",)),
        ("WebSocket Authorization", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_websocket_authorization", ("Authorization",)),
        ("WebSocket Origin Validation", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_websocket_origin", ("CORS",)),
        ("Unsafe Third-Party API Consumption", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_unsafe_third_party_api", ("OWASP",)),
        ("API Schema Validation", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_api_schema_validation", ("OWASP",)),
    )),
    (10, "10. File Upload and Download Security", "FILE", (
        ("Unrestricted File Upload", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_unrestricted_file_upload", ("OWASP",)),
        ("MIME Type Validation", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_mime_type_validation", ("OWASP",)),
        ("Extension Validation", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_extension_validation", ("OWASP",)),
        ("Double Extension Testing", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_double_extension", ("OWASP",)),
        ("Path Traversal", "COVERED", "src/bugarena/audit/security_detectors.py:_detect_security", ("OWASP",)),
        ("Zip Slip", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_zip_slip", ("OWASP",)),
        ("Stored File XSS", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_stored_file_xss", ("OWASP",)),
        ("File Overwrite", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_file_overwrite", ("Authorization",)),
        ("Unauthorized File Download", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_unauthorized_file_download", ("Authorization", "IDOR")),
        ("Public File Exposure", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_public_file_exposure", ("Authorization",)),
        ("Malware Scanning", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_malware_scanning", ("OWASP",)),
        ("File Size Restriction", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_file_size_restriction", ("OWASP",)),
    )),
    (11, "11. Business Logic Testing", "BIZ", (
        ("Price Manipulation", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_price_manipulation", ("WSTG",)),
        ("Quantity Manipulation", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_quantity_manipulation", ("WSTG",)),
        ("Coupon Abuse", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_coupon_abuse", ("WSTG",)),
        ("Payment Bypass", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_payment_bypass", ("WSTG",)),
        ("Payment Replay", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_payment_replay", ("WSTG",)),
        ("Workflow Bypass", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_workflow_bypass", ("WSTG",)),
        ("Negative Value Testing", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_negative_value", ("WSTG",)),
        ("Limit Manipulation", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_limit_manipulation", ("WSTG",)),
        ("Account Balance Manipulation", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_account_balance_manipulation", ("WSTG",)),
        ("Referral Abuse", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_referral_abuse", ("WSTG",)),
        ("Free Trial Abuse", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_free_trial_abuse", ("WSTG",)),
        ("Reservation Abuse", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_reservation_abuse", ("WSTG",)),
        ("Inventory Race", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_inventory_race", ("TOCTOU",)),
        ("Privilege Workflow Abuse", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_privilege_workflow_abuse", ("Authorization",)),
        ("Refund Abuse", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_refund_abuse", ("WSTG",)),
    )),
    (12, "12. Cryptography and Sensitive Data", "CRYPTO", (
        ("Weak Encryption", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_weak_encryption", ("OWASP",)),
        ("Weak Hashing", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_weak_hashing", ("OWASP",)),
        ("Password Storage", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_password_storage", ("OWASP",)),
        ("Hardcoded Secrets", "COVERED", "src/bugarena/audit/security_detectors.py:_detect_security", ("OWASP",)),
        ("API Key Exposure", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_api_key_exposure", ("OWASP",)),
        ("Private Key Exposure", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_private_key_exposure", ("OWASP",)),
        ("TLS Configuration", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_tls_configuration", ("OWASP",)),
        ("Certificate Validation", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_certificate_validation", ("OWASP",)),
        ("Sensitive Data in URLs", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_sensitive_data_in_urls", ("PII",)),
        ("Sensitive Data in Logs", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_sensitive_data_in_logs", ("PII",)),
        ("Insecure Randomness", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_insecure_randomness", ("OWASP",)),
        ("Encryption Key Management", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_encryption_key_management", ("OWASP",)),
    )),
    (13, "13. Security Misconfiguration", "CONF", (
        ("Debug Mode Exposure", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_debug_mode_exposure", ("OWASP",)),
        ("Default Credentials", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_default_credentials", ("Authentication",)),
        ("Directory Listing", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_directory_listing", ("OWASP",)),
        ("Security Headers", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_network_and_security", ("CSP", "WSTG")),
        ("Verbose Error Messages", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_verbose_error_messages", ("OWASP",)),
        ("Stack Trace Exposure", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_stack_trace_exposure", ("OWASP",)),
        ("HTTP Methods Testing", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_http_methods", ("WSTG",)),
        ("Admin Interface Exposure", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_admin_interface_exposure", ("Authorization",)),
        ("CORS Misconfiguration", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_cors_misconfiguration", ("CORS",)),
        ("Backup Exposure", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_backup_file_discovery", ("Asset",)),
        ("Unnecessary Services", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_unnecessary_services", ("Attack surface",)),
        ("Insecure Defaults", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_insecure_defaults", ("OWASP",)),
        ("Dependency Vulnerabilities", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_dependency_vulnerabilities", ("OWASP",)),
        ("Container Misconfiguration", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_container_misconfiguration", ("OWASP",)),
        ("CI/CD Misconfiguration", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_cicd_misconfiguration", ("OWASP",)),
    )),
    (14, "14. Information Disclosure", "INFO", (
        ("PII Exposure", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_pii_exposure", ("PII",)),
        ("Email Disclosure", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_email_disclosure", ("PII",)),
        ("Internal IP Disclosure", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_internal_ip_disclosure", ("Asset",)),
        ("Technology Disclosure", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_network_and_security", ("Asset",)),
        ("Source Code Disclosure", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_sources", ("Attack surface",)),
        ("Environment Variable Exposure", "COVERED", "src/bugarena/audit/security_detectors.py:_detect_security", ("OWASP",)),
        ("Git History Exposure", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_git_history_exposure", ("Asset",)),
        ("Error-Based Disclosure", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_error_based_disclosure", ("OWASP",)),
        ("Database Error Disclosure", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_database_error_disclosure", ("OWASP",)),
        ("Cloud Configuration Exposure", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_cloud_config_exposure", ("Asset",)),
        ("PII in Search Results", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_pii_in_search_results", ("PII",)),
        ("Backup Data Exposure", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_backup_data_exposure", ("Asset",)),
    )),
    (15, "15. Race Condition Testing", "RACE", (
        ("TOCTOU", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_toctou", ("TOCTOU",)),
        ("Double Spending", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_double_spending", ("TOCTOU",)),
        ("Double Redemption", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_double_redemption", ("TOCTOU",)),
        ("Duplicate Purchase", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_duplicate_purchase", ("TOCTOU",)),
        ("Race in Password Reset", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_race_password_reset", ("TOCTOU", "Authentication")),
        ("Race in Account Creation", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_race_account_creation", ("TOCTOU",)),
        ("Inventory Race", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_inventory_race", ("TOCTOU",)),
        ("Payment Callback Race", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_payment_callback_race", ("TOCTOU",)),
        ("File Write Race", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_file_write_race", ("TOCTOU",)),
        ("State Transition Race", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_state_transition_race", ("TOCTOU",)),
    )),
    (16, "16. Client-Side Security", "CLIENT", (
        ("DOM XSS", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_dom_xss", ("OWASP", "CSP")),
        ("Prototype Pollution", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_prototype_pollution", ("OWASP",)),
        ("Local Storage Exposure", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_application", ("WSTG",)),
        ("Session Storage Exposure", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_application", ("WSTG",)),
        ("IndexedDB Exposure", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_indexeddb_exposure", ("WSTG",)),
        ("Sensitive Data in JavaScript", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_sources", ("OWASP",)),
        ("Client-Side Authorization", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_client_side_authorization", ("Authorization",)),
        ("Insecure postMessage", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_postmessage", ("WSTG",)),
        ("Source Map Exposure", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_sources", ("Attack surface",)),
        ("DOM Clobbering", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_dom_clobbering", ("WSTG",)),
        ("Clickjacking", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_network_and_security", ("CSP",)),
        ("Browser Cache Exposure", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_browser_cache_exposure", ("WSTG",)),
        ("Content Security Policy", "COVERED", "src/bugarena/inspect/telemetry_collectors.py:collect_network_and_security", ("CSP",)),
    )),
    (17, "17. Cloud Security", "CLOUD", (
        ("S3 Bucket Misconfiguration", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_s3_bucket_misconfiguration", ("Asset",)),
        ("Azure Blob Exposure", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_azure_blob_exposure", ("Asset",)),
        ("Firebase Rules Testing", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_firebase_rules", ("Authorization",)),
        ("Supabase RLS Testing", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_supabase_rls", ("RLS", "Authorization")),
        ("IAM Misconfiguration", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_iam_misconfiguration", ("Authorization",)),
        ("Public Database Exposure", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_public_database_exposure", ("Asset",)),
        ("Secret Manager Exposure", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_secret_manager_exposure", ("Authorization",)),
        ("Serverless Function Exposure", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_serverless_function_exposure", ("Authorization",)),
        ("Container Registry Exposure", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_container_registry_exposure", ("Asset",)),
        ("Kubernetes RBAC Testing", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_kubernetes_rbac", ("Authorization",)),
        ("Cloud Metadata Protection", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_cloud_metadata_protection", ("SSRF",)),
        ("Storage Encryption Testing", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_storage_encryption", ("OWASP",)),
    )),
    (18, "18. Network Security", "NET", (
        ("Open Port Testing", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_port_scanning", ("Attack surface",)),
        ("Service Enumeration", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_service_enumeration", ("Attack surface",)),
        ("TLS Weakness Testing", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_tls_configuration", ("OWASP",)),
        ("SSH Configuration Testing", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_ssh_configuration", ("OWASP",)),
        ("DNS Misconfiguration", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_dns_enumeration", ("Asset",)),
        ("Subdomain Takeover", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_subdomain_takeover", ("Asset",)),
        ("Firewall Misconfiguration", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_firewall_misconfiguration", ("Attack surface",)),
        ("Exposed Database Ports", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_public_database_exposure", ("Attack surface",)),
        ("Unnecessary Service Exposure", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_unnecessary_services", ("Attack surface",)),
        ("Network Segmentation Testing", "NEW", "src/bugarena/audit/specialists/recon_surface.py:check_network_segmentation", ("Attack surface",)),
    )),
    (19, "19. Advanced and Emerging Vulnerabilities", "ADV", (
        ("HTTP Request Smuggling", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_http_request_smuggling", ("OWASP",)),
        ("HTTP Response Splitting", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_http_response_splitting", ("OWASP",)),
        ("Web Cache Poisoning", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_web_cache_poisoning", ("WSTG",)),
        ("Web Cache Deception", "NEW", "src/bugarena/audit/specialists/injection_xss_csrf.py:check_web_cache_deception", ("WSTG",)),
        ("Host Header Injection", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_host_header_injection", ("OWASP",)),
        ("Password Reset Poisoning", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_password_reset_poisoning", ("Authentication",)),
        ("Insecure Deserialization", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_insecure_deserialization", ("OWASP",)),
        ("Prototype Pollution", "NEW", "src/bugarena/audit/specialists/crypto_config_disclosure.py:check_prototype_pollution", ("OWASP",)),
        ("GraphQL Security", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_graphql_introspection", ("Authorization",)),
        ("WebSocket Hijacking", "NEW", "src/bugarena/audit/specialists/api_files_logic.py:check_websocket_origin", ("CORS",)),
        ("WebAssembly Security", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_webassembly_security", ("OWASP",)),
        ("Cache Key Confusion", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_cache_key_confusion", ("WSTG",)),
        ("OAuth Account Linking", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_oauth_account_linking", ("Authentication",)),
        ("JWT Key Confusion", "NEW", "src/bugarena/audit/specialists/auth_session.py:check_jwt_algorithm_confusion", ("Authentication",)),
        ("Web LLM Prompt Injection", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_web_llm_prompt_injection", ("OWASP",)),
        ("Indirect Prompt Injection", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_indirect_prompt_injection", ("OWASP",)),
        ("MCP Tool Authorization", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_mcp_tool_authorization", ("Authorization",)),
        ("MCP Tool Input Validation", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_mcp_tool_input_validation", ("OWASP",)),
        ("MCP Confused Deputy", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_mcp_confused_deputy", ("Authorization",)),
        ("MCP Data Exfiltration", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_mcp_data_exfiltration", ("PII",)),
        ("Dependency Confusion", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_dependency_confusion", ("OWASP",)),
        ("Software Supply Chain Security", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_software_supply_chain", ("OWASP",)),
    )),
    (20, "20. Vulnerability Validation and Reporting", "VAL", (
        ("Finding Reproducibility", "COVERED", "src/bugarena/audit/verify.py:verify_finding", ("WSTG",)),
        ("False Positive Validation", "COVERED", "src/bugarena/audit/verify.py:verify_finding", ("WSTG",)),
        ("Impact Validation", "COVERED", "src/bugarena/audit/verify.py:verify_finding", ("CVSS",)),
        ("Root Cause Analysis", "COVERED", "src/bugarena/audit/report.py:generate_audit_report", ("WSTG",)),
        ("Exploitability Assessment", "COVERED", "src/bugarena/audit/verify.py:verify_finding", ("CVSS",)),
        ("Authentication Requirement Test", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_auth_requirement_test", ("Authentication",)),
        ("Privilege Requirement Test", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_privilege_requirement_test", ("Authorization",)),
        ("Scope Validation", "COVERED", "src/bugarena/browser/cursor.py:AccessPolicy.assert_action_allowed", ("Asset",)),
        ("Duplicate Finding Detection", "COVERED", "src/bugarena/audit/dedupe.py:merge_or_insert_draft", ("WSTG",)),
        ("Remediation Validation", "NEW", "src/bugarena/audit/specialists/advanced_validation.py:check_remediation_validation", ("WSTG",)),
        ("Regression Testing", "COVERED", "src/bugarena/audit/fix_loop.py:run_fix_loop", ("WSTG",)),
        ("Severity Assessment", "COVERED", "src/bugarena/audit/report.py:generate_audit_report", ("CVSS",)),
    )),
)


def build_handbook_catalog() -> tuple[HandbookTestModule, ...]:
    """Build all 272 HandbookTestModule records carrying every Chapter 23 required field."""
    modules: list[HandbookTestModule] = []
    for _chap_num, chap_title, prefix, items in _RAW_CHAPTERS:
        for idx, (name, status, mod_ref, terms) in enumerate(items, 1):
            tid = f"{prefix}-{idx:03d}"
            modules.append(
                HandbookTestModule(
                    test_id=tid,
                    category=chap_title,
                    test_name=name,
                    objective=f"Evaluate {name} security controls in authorized scope.",
                    scope_requirements="Owned systems, labs, or explicitly in-scope assets via AccessPolicy.assert_action_allowed.",
                    preconditions="Valid AccessPolicy confirmed via session_confirm; synthetic test accounts/data only.",
                    test_procedure=(
                        "Verify target URL/asset is in authorized scope.",
                        f"Execute bounded, safe {name} check without destructive actions.",
                        "Compare observed server/client behavior against expected secure behavior.",
                    ),
                    safe_test_data="Synthetic identifiers, harmless markers, and non-destructive test inputs only.",
                    expected_secure_behavior=(
                        "Server or client enforces intended security policy, rejects unauthorized or malformed "
                        "operations, and does not disclose data or perform actions outside caller permission."
                    ),
                    detection_signals=(
                        f"Observable {name} control gap in sanitized HTTP/DOM/config/source evidence.",
                    ),
                    verification_procedure="Independently reproduce with sanitized evidence and rule out false positives.",
                    evidence="",
                    confidence=0.85,
                    severity_rationale="Contextual CVSS-informed assessment based on impact, exploitability, privileges, user interaction, and scope.",
                    remediation="Enforce control at trusted server-side boundary; validate inputs via allowlists/schemas; apply least privilege; add regression tests.",
                    regression_test=f"Automated negative and positive check for {name} ({tid}) passes after remediation.",
                    coverage_status=status,  # type: ignore[arg-type]
                    module_ref=mod_ref,
                    glossary_terms=terms,
                )
            )
    return tuple(modules)


HANDBOOK_CAPABILITY_CATALOG: tuple[HandbookTestModule, ...] = build_handbook_catalog()
assert len(HANDBOOK_CAPABILITY_CATALOG) == 272, f"Expected 272 items, got {len(HANDBOOK_CAPABILITY_CATALOG)}"
