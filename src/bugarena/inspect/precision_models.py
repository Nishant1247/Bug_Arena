"""Precision QA Auditor domain models, false-positive classes, deduplication, and severity scoring."""

from __future__ import annotations

import re
from collections.abc import Sequence
from enum import StrEnum
from typing import ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class PrecisionProfile(StrEnum):
    STRICT = "strict"
    STANDARD = "standard"
    MINIMAL = "minimal"

    @property
    def required_repro_count(self) -> int:
        if self == PrecisionProfile.STRICT:
            return 3
        if self == PrecisionProfile.STANDARD:
            return 2
        return 1

    @property
    def require_two_methods(self) -> bool:
        return self == PrecisionProfile.STRICT


KNOWN_FALSE_POSITIVE_CLASSES: dict[str, str] = {
    "L1": "Lazy-load notices on images that load and render fine (report only on 404/naturalWidth===0/CLS).",
    "L2": "Console or network noise from ad-blockers or blocked third-party trackers (ERR_BLOCKED_BY_CLIENT).",
    "L3": "Static code-pattern matches (document.write, innerHTML) with no runtime failure.",
    "L4": "One-time navigation aborts (net::ERR_ABORTED) that do not recur across reloads.",
    "L5": "Transient errors that vanish cleanly on a second reload.",
    "L6": "Generic best-practice advice with no demonstrable user or system harm.",
    "L7": "Single root cause counted redundantly across multiple locations without deduplication.",
}

_TRACKER_BLOCK_RE = re.compile(
    r"ERR_BLOCKED_BY_CLIENT|blocked by client|tracker blocked|adblocker|doubleclick|googletagmanager",
    re.IGNORECASE,
)
_ABORT_ONCE_RE = re.compile(r"net::ERR_ABORTED.*once|one-time navigation abort", re.IGNORECASE)
_HARDENING_GAP_RE = re.compile(
    r"Content-Security-Policy|\bCSP\b|X-Frame-Options|Referrer-Policy|Strict-Transport-Security|\bHSTS\b|"
    r"X-Content-Type-Options|HttpOnly|SameSite|cookie flag",
    re.IGNORECASE,
)


def matches_known_false_positive(text: str) -> tuple[bool, str]:
    """Check whether raw alert text matches a known false-positive class L1-L7."""
    raw = str(text or "")
    if _TRACKER_BLOCK_RE.search(raw):
        return True, "L2"
    if _ABORT_ONCE_RE.search(raw):
        return True, "L4"
    return False, ""


def contrast_ratio(l1: float, l2: float) -> tuple[float, str]:
    """Compute exact WCAG contrast formula (L1+0.05)/(L2+0.05) and arithmetic trace."""
    hi = max(float(l1), float(l2))
    lo = min(float(l1), float(l2))
    ratio = round((hi + 0.05) / (lo + 0.05), 2)
    formula = f"contrast = ({hi:.3f}+0.05)/({lo:.3f}+0.05) = {ratio:.2f}"
    return ratio, formula


class SubagentPacket(BaseModel):
    """Structured THINK / REASON / CALC evidence packet emitted by S1-S9 finders (never CONFIRMED)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    agent: str
    route: str
    viewport: str
    hypotheses: tuple[str, ...] = Field(min_length=1)
    observation: str
    calculation: str
    verdict: Literal["LEAD", "DISCARD"]
    rationale: str
    evidence_refs: tuple[str, ...]
    root_cause_key: str
    impact: str
    confidence: float = Field(ge=0.0, le=1.0)
    steps: tuple[str, ...] = ()
    expected: str = ""
    observed: str = ""
    affected_locations: tuple[str, ...] = ()
    suggested_fix: str = ""
    model_review: str = ""
    model_suggested_verdict: Literal["LEAD", "DISCARD", "UNKNOWN"] = "UNKNOWN"
    is_hardening_gap: bool = False

    @field_validator("impact", "calculation", "root_cause_key", "rationale", "observation")
    @classmethod
    def _non_empty(cls, val: str) -> str:
        clean = str(val or "").strip()
        if not clean:
            raise ValueError("SubagentPacket field must not be empty.")
        return clean

    @field_validator("evidence_refs")
    @classmethod
    def _require_refs_for_lead(cls, refs: tuple[str, ...]) -> tuple[str, ...]:
        if not refs:
            raise ValueError("SubagentPacket requires at least one EvidenceVault reference (R3).")
        return refs


def dedupe_by_root_cause_key(packets: Sequence[SubagentPacket]) -> list[SubagentPacket]:
    """Collapse candidates sharing a root_cause_key into one canonical packet with merged affected_locations."""
    grouped: dict[str, list[SubagentPacket]] = {}
    for pkt in packets:
        if pkt.verdict == "DISCARD":
            continue
        grouped.setdefault(pkt.root_cause_key, []).append(pkt)

    merged: list[SubagentPacket] = []
    for key, items in grouped.items():
        best = max(items, key=lambda p: p.confidence)
        locs: list[str] = []
        refs: list[str] = []
        for item in items:
            for loc in item.affected_locations or (f"{item.route} ({item.viewport})",):
                if loc not in locs:
                    locs.append(loc)
            for ref in item.evidence_refs:
                if ref not in refs:
                    refs.append(ref)
        merged.append(
            best.model_copy(
                update={
                    "root_cause_key": key,
                    "affected_locations": tuple(locs),
                    "evidence_refs": tuple(refs),
                }
            )
        )
    return merged


class SeverityImpactScorer:
    """Assign High / Medium / Low strictly from IMPACT; hardening gaps are always 'configuration gap' (Low)."""

    _LEVEL_WEIGHT: ClassVar[dict[str, float]] = {"high": 3.0, "medium": 2.0, "low": 1.0}

    @classmethod
    def score(
        cls,
        *,
        users_affected: float,
        blocking_level: str,
        workaround_exists: bool,
        is_hardening_gap: bool = False,
        title: str = "",
    ) -> tuple[str, str]:
        if is_hardening_gap or _HARDENING_GAP_RE.search(title):
            return "Low", "configuration gap"

        blk = cls._LEVEL_WEIGHT.get(blocking_level.strip().lower(), 1.0)
        workaround_mult = 0.6 if workaround_exists else 1.5
        score_val = max(0.0, min(1.0, float(users_affected))) * blk * workaround_mult
        if blocking_level.strip().lower() == "high" and not workaround_exists and score_val >= 1.5:
            return "High", "defect"
        if score_val >= 1.0 or (blocking_level.strip().lower() in ("high", "medium") and workaround_exists):
            return "Medium", "defect"
        return "Low", "defect"


CALIBRATION_CHECKS: tuple[dict[str, str], ...] = (
    {"id": "C1", "description": "Search overlay: Tab order escapes to background links, missing role='dialog'", "expected": "reproduces"},
    {"id": "C2", "description": "Media asset am-new-noise.avif failure status and content-type check", "expected": "fails"},
    {"id": "C3", "description": "GET /cdn-cgi/trace returns expected status (404)", "expected": "404"},
    {"id": "C4", "description": "Document headers CSP, X-Frame-Options, Referrer-Policy absent", "expected": "absent"},
    {"id": "C5", "description": "Pricing consistency (/unlimited lifetime price vs FAQ) — record both + region/time", "expected": "UNKNOWN"},
)

SEED_ROUTES = (
    "/", "/backgrounds", "/academy", "/public-contact", "/auth", "/unlimited", "/mcp",
    "/affiliates", "/apps", "/sections", "/templates", "/3d-websites", "/terms",
    "/privacy", "/cookie-policy", "/refund-policy",
)
VIEWPORTS = ("1440x900", "768x1024", "390x900")
PRECISION_QA_AGENT_NAMES = (
    "keyboard-a11y-analyst", "network-analyst", "console-analyst", "dom-a11y-analyst",
    "responsive-analyst", "content-consistency-analyst", "interaction-analyst",
    "storage-security-analyst", "performance-memory-analyst",
)
