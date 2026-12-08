"""Shared base types, scope enforcement, and zero-retention scrubbing for specialist modules."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bugarena.audit.handbook_taxonomy import HANDBOOK_CAPABILITY_CATALOG, HandbookTestModule
from bugarena.browser.cursor import AccessPolicy
from bugarena.core.redaction import scrub_evidence_text
from bugarena.inspect.collector_common import _scrub_headers

_CATALOG_BY_REF: dict[str, HandbookTestModule] = {
    m.module_ref: m for m in HANDBOOK_CAPABILITY_CATALOG
}


@dataclass(frozen=True)
class SpecialistContext:
    """Authorized, sanitized input context for specialist vulnerability checks."""

    target_url: str
    policy: AccessPolicy
    repo_path: Path | None = None
    doc_headers: dict[str, str] = field(default_factory=dict)
    cookies: tuple[dict[str, Any], ...] = ()
    har_entries: tuple[dict[str, Any], ...] = ()
    scripts: tuple[tuple[str, str], ...] = ()  # (script_url, script_text)
    dom_summary: dict[str, Any] = field(default_factory=dict)
    robots_disallow: tuple[str, ...] = ()
    extra: dict[str, Any] = field(default_factory=dict)

    def assert_scope(self, action: str = "read_network", url: str | None = None) -> None:
        self.policy.assert_action_allowed(
            action,
            target_url=url or self.target_url,
            robots_disallow=self.robots_disallow,
        )

    def safe_headers(self) -> dict[str, str]:
        return _scrub_headers(dict(self.doc_headers))

    @staticmethod
    def sanitize(text: str) -> str:
        return scrub_evidence_text(text)[0] if text else ""


@dataclass(frozen=True)
class SpecialistResult:
    """Result of running one handbook test module."""

    module: HandbookTestModule
    vulnerable: bool
    severity: str  # Critical | High | Medium | Low | Info
    summary: str
    evidence: str
    confidence: float
    asset: str


def make_result(
    module_ref: str,
    ctx: SpecialistContext,
    *,
    vulnerable: bool,
    severity: str = "Medium",
    summary: str = "",
    evidence: str = "",
    confidence: float = 0.85,
) -> SpecialistResult:
    ctx.assert_scope("read_network", ctx.target_url)
    base = _CATALOG_BY_REF[module_ref]
    sanitized_ev = ctx.sanitize(evidence)
    updated = base.model_copy(update={"evidence": sanitized_ev, "confidence": confidence})
    return SpecialistResult(
        module=updated,
        vulnerable=vulnerable,
        severity=severity if vulnerable else "Info",
        summary=ctx.sanitize(summary or (f"Detected {base.test_name} risk" if vulnerable else f"{base.test_name} passed")),
        evidence=sanitized_ev,
        confidence=confidence,
        asset=ctx.target_url,
    )


def scan_repo_patterns(repo_path: Path | None, patterns: tuple[str, ...], *, exts: tuple[str, ...] = (".py", ".js", ".ts", ".yml", ".yaml", ".json", ".tf")) -> list[str]:
    """Read-only bounded scan of repository source/config files for vulnerability patterns (skips .env/.git/.venv)."""
    if repo_path is None or not repo_path.is_dir():
        return []
    hits: list[str] = []
    skip_dirs = {".git", ".venv", "node_modules", "__pycache__", ".bugarena"}
    for p in repo_path.rglob("*"):
        if any(part in skip_dirs for part in p.parts):
            continue
        if not p.is_file() or p.suffix.lower() not in exts or p.name.startswith(".env"):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for pat in patterns:
            if pat in text:
                hits.append(f"{p.relative_to(repo_path).as_posix()}: matched '{pat}'")
                break
        if len(hits) >= 20:
            break
    return hits


SpecialistFn = Callable[[SpecialistContext], SpecialistResult]
