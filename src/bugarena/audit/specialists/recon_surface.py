"""Specialist detectors for Chapters 1 (Recon), 17 (Cloud), and 18 (Network)."""

from __future__ import annotations

import re

from bugarena.audit.specialists.common import (
    SpecialistContext,
    SpecialistResult,
    make_result,
    scan_repo_patterns,
)

_MOD = "src/bugarena/audit/specialists/recon_surface.py"


def _check_har_paths(ctx: SpecialistContext, ref: str, tokens: tuple[str, ...], sev: str = "Medium") -> SpecialistResult:
    hits = [
        f"{e.get('status')} {e.get('url')}"
        for e in ctx.har_entries
        if any(t in str(e.get("url", "")).lower() for t in tokens) and int(e.get("status") or 0) in (200, 206, 301, 302)
    ]
    return make_result(ref, ctx, vulnerable=bool(hits), severity=sev, evidence="; ".join(hits[:5]))


def check_subdomain_enumeration(ctx: SpecialistContext) -> SpecialistResult:
    subs = ctx.extra.get("discovered_subdomains", ())
    unapproved = [s for s in subs if not ctx.policy.allow_subdomains]
    return make_result(f"{_MOD}:check_subdomain_enumeration", ctx, vulnerable=bool(unapproved), severity="Low", evidence=str(unapproved[:5]))


def check_dns_enumeration(ctx: SpecialistContext) -> SpecialistResult:
    stale = ctx.extra.get("stale_dns_records", ())
    return make_result(f"{_MOD}:check_dns_enumeration", ctx, vulnerable=bool(stale), severity="Low", evidence=str(stale[:5]))


def check_passive_recon(ctx: SpecialistContext) -> SpecialistResult:
    leaks = ctx.extra.get("passive_intel_hits", ())
    return make_result(f"{_MOD}:check_passive_recon", ctx, vulnerable=bool(leaks), severity="Low", evidence=str(leaks[:5]))


def check_port_scanning(ctx: SpecialistContext) -> SpecialistResult:
    open_ports = ctx.extra.get("unexpected_open_ports", ())
    return make_result(f"{_MOD}:check_port_scanning", ctx, vulnerable=bool(open_ports), severity="Medium", evidence=str(open_ports[:10]))


def check_directory_enumeration(ctx: SpecialistContext) -> SpecialistResult:
    return _check_har_paths(ctx, f"{_MOD}:check_directory_enumeration", ("/admin", "/debug", "/phpinfo", "/.well-known/"), sev="Low")


def check_parameter_discovery(ctx: SpecialistContext) -> SpecialistResult:
    params = [e.get("url", "") for e in ctx.har_entries if "?" in str(e.get("url", ""))]
    sensitive = [u for u in params if re.search(r"[?&](debug|admin|role|redirect|next|url)=", u, re.IGNORECASE)]
    return make_result(f"{_MOD}:check_parameter_discovery", ctx, vulnerable=bool(sensitive), severity="Low", evidence="; ".join(sensitive[:5]))


def check_git_exposure(ctx: SpecialistContext) -> SpecialistResult:
    return _check_har_paths(ctx, f"{_MOD}:check_git_exposure", ("/.git/", "/.git/head", "/.git/config"), sev="High")


def check_backup_file_discovery(ctx: SpecialistContext) -> SpecialistResult:
    return _check_har_paths(ctx, f"{_MOD}:check_backup_file_discovery", (".bak", ".old", ".sql", ".tar.gz", ".zip", "~"), sev="High")


def check_cloud_asset_discovery(ctx: SpecialistContext) -> SpecialistResult:
    blobs = "\n".join(txt for _, txt in ctx.scripts)
    hits = re.findall(r"https?://[a-z0-9.-]*(?:s3\.amazonaws\.com|blob\.core\.windows\.net|storage\.googleapis\.com)[^\s'\"]*", blobs, re.IGNORECASE)
    return make_result(f"{_MOD}:check_cloud_asset_discovery", ctx, vulnerable=bool(hits), severity="Low", evidence="; ".join(hits[:5]))


def check_s3_bucket_misconfiguration(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ('"Principal": "*"', "public-read", "AllUsers"), exts=(".json", ".tf", ".yml", ".yaml"))
    return make_result(f"{_MOD}:check_s3_bucket_misconfiguration", ctx, vulnerable=bool(hits), severity="High", evidence="; ".join(hits[:5]))


def check_azure_blob_exposure(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("PublicAccess.Blob", "PublicAccess.Container", "allowBlobPublicAccess: true"), exts=(".json", ".tf", ".yml", ".yaml", ".bicep"))
    return make_result(f"{_MOD}:check_azure_blob_exposure", ctx, vulnerable=bool(hits), severity="High", evidence="; ".join(hits[:5]))


def check_firebase_rules(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("allow read, write: if true", "allow read: if true", "allow write: if true"), exts=(".rules", ".json"))
    return make_result(f"{_MOD}:check_firebase_rules", ctx, vulnerable=bool(hits), severity="Critical", evidence="; ".join(hits[:5]))


def check_supabase_rls(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("DISABLE ROW LEVEL SECURITY", "USING (true)", "WITH CHECK (true)"), exts=(".sql",))
    return make_result(f"{_MOD}:check_supabase_rls", ctx, vulnerable=bool(hits), severity="High", evidence="; ".join(hits[:5]))


def check_iam_misconfiguration(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ('"Action": "*"', '"Resource": "*"', "AdministratorAccess"), exts=(".json", ".tf", ".yml", ".yaml"))
    return make_result(f"{_MOD}:check_iam_misconfiguration", ctx, vulnerable=bool(hits), severity="High", evidence="; ".join(hits[:5]))


def check_public_database_exposure(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("0.0.0.0/0", "publicly_accessible = true"), exts=(".tf", ".yml", ".yaml", ".json"))
    db_ports = [p for p in ctx.extra.get("unexpected_open_ports", ()) if p in (3306, 5432, 6379, 27017, 1433)]
    ev = "; ".join([*hits[:3], *(f"open db port {p}" for p in db_ports)])
    return make_result(f"{_MOD}:check_public_database_exposure", ctx, vulnerable=bool(ev), severity="Critical", evidence=ev)


def check_secret_manager_exposure(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("secretsmanager:GetSecretValue", "kms:Decrypt"), exts=(".json", ".tf", ".yml", ".yaml"))
    wild = [h for h in hits if "*" in h]
    return make_result(f"{_MOD}:check_secret_manager_exposure", ctx, vulnerable=bool(wild), severity="High", evidence="; ".join(wild[:5]))


def check_serverless_function_exposure(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("FunctionUrlAuthType: NONE", "allow_unauthenticated = true"), exts=(".tf", ".yml", ".yaml", ".json"))
    return make_result(f"{_MOD}:check_serverless_function_exposure", ctx, vulnerable=bool(hits), severity="High", evidence="; ".join(hits[:5]))


def check_container_registry_exposure(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("allUsers", "public_registry = true"), exts=(".tf", ".yml", ".yaml", ".json"))
    return make_result(f"{_MOD}:check_container_registry_exposure", ctx, vulnerable=bool(hits), severity="Medium", evidence="; ".join(hits[:5]))


def check_kubernetes_rbac(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("cluster-admin", "verbs: [\"*\"]", "resources: [\"*\"]"), exts=(".yml", ".yaml"))
    return make_result(f"{_MOD}:check_kubernetes_rbac", ctx, vulnerable=bool(hits), severity="High", evidence="; ".join(hits[:5]))


def check_cloud_metadata_protection(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("http_tokens = \"optional\"", "169.254.169.254"), exts=(".tf", ".yml", ".yaml", ".py", ".js", ".ts"))
    return make_result(f"{_MOD}:check_cloud_metadata_protection", ctx, vulnerable=bool(hits), severity="High", evidence="; ".join(hits[:5]))


def check_storage_encryption(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("encrypted = false", "encryption_enabled: false"), exts=(".tf", ".yml", ".yaml", ".json"))
    return make_result(f"{_MOD}:check_storage_encryption", ctx, vulnerable=bool(hits), severity="Medium", evidence="; ".join(hits[:5]))


def check_service_enumeration(ctx: SpecialistContext) -> SpecialistResult:
    banners = ctx.extra.get("service_banners", ())
    return make_result(f"{_MOD}:check_service_enumeration", ctx, vulnerable=bool(banners), severity="Low", evidence=str(banners[:5]))


def check_ssh_configuration(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("PermitRootLogin yes", "PasswordAuthentication yes"), exts=(".conf", ".cfg", ".yml", ".yaml", "sshd_config"))
    return make_result(f"{_MOD}:check_ssh_configuration", ctx, vulnerable=bool(hits), severity="High", evidence="; ".join(hits[:5]))


def check_subdomain_takeover(ctx: SpecialistContext) -> SpecialistResult:
    dangling = ctx.extra.get("dangling_cnames", ())
    return make_result(f"{_MOD}:check_subdomain_takeover", ctx, vulnerable=bool(dangling), severity="High", evidence=str(dangling[:5]))


def check_firewall_misconfiguration(ctx: SpecialistContext) -> SpecialistResult:
    hits = scan_repo_patterns(ctx.repo_path, ("0.0.0.0/0", "::/0"), exts=(".tf", ".yml", ".yaml"))
    return make_result(f"{_MOD}:check_firewall_misconfiguration", ctx, vulnerable=bool(hits), severity="Medium", evidence="; ".join(hits[:5]))


def check_network_segmentation(ctx: SpecialistContext) -> SpecialistResult:
    cross_zone = ctx.extra.get("unexpected_cross_zone_paths", ())
    return make_result(f"{_MOD}:check_network_segmentation", ctx, vulnerable=bool(cross_zone), severity="Medium", evidence=str(cross_zone[:5]))
