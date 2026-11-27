"""Precision QA Auditor contracts: THINK/REASON/CALC packets, dedupe, isolated verifier & quality gate."""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, ClassVar, Literal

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


class LearnedRulesStore:
    """Thread-safe persistent LEARNED_RULES store across audit runs."""

    SEEDED_RULES: tuple[dict[str, str], ...] = (
        {
            "pattern": "ERR_BLOCKED_BY_CLIENT on analytics/tracker scripts",
            "not_a_bug": "Browser privacy/ad-blocker client block, not target defect (L2)",
            "how_to_recognize": "errorText equals ERR_BLOCKED_BY_CLIENT and URL matches known tracker host",
        },
        {
            "pattern": "Lazy-loaded img before scroll into viewport",
            "not_a_bug": "Normal deferred image loading before intersection (L1)",
            "how_to_recognize": "img has loading='lazy' and loads HTTP 200 when scrolled into view",
        },
    )

    def __init__(self, path: Path | str = ".bugarena/learned_rules.json"):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._rules: list[dict[str, str]] = []
        self._load()

    def _load(self) -> None:
        with self._lock:
            existing: list[dict[str, str]] = []
            if self.path.is_file():
                try:
                    raw = json.loads(self.path.read_text(encoding="utf-8"))
                    if isinstance(raw, list):
                        existing = [dict(r) for r in raw if isinstance(r, dict)]
                except (OSError, ValueError):
                    existing = []
            seen = {r.get("pattern", "") for r in existing}
            for seed in self.SEEDED_RULES:
                if seed["pattern"] not in seen:
                    existing.append(dict(seed))
                    seen.add(seed["pattern"])
            self._rules = existing
            self._save_locked()

    def _save_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self._rules, indent=2), encoding="utf-8")

    def add_rule(self, *, pattern: str, not_a_bug: str, how_to_recognize: str) -> dict[str, str]:
        entry = {
            "pattern": pattern.strip(),
            "not_a_bug": not_a_bug.strip(),
            "how_to_recognize": how_to_recognize.strip(),
            "added_at": datetime.now(UTC).isoformat(timespec="seconds"),
        }
        with self._lock:
            if all(r.get("pattern") != entry["pattern"] for r in self._rules):
                self._rules.append(entry)
                self._save_locked()
        return entry

    def rules(self) -> list[dict[str, str]]:
        with self._lock:
            return [dict(r) for r in self._rules]

    def render_block(self) -> str:
        with self._lock:
            return "\n".join(
                f"- {r['pattern']} -> {r['not_a_bug']} -> {r['how_to_recognize']}"
                for r in self._rules
            )


class PrecisionVerifier:
    """Context-isolated verifier executing deterministic multi-run reproduction & second G1 confirmation."""

    def __init__(self, profile: PrecisionProfile | str = PrecisionProfile.STRICT):
        self.profile = PrecisionProfile(profile)

    @staticmethod
    def strip_finder_context(pkt: SubagentPacket) -> dict[str, Any]:
        """Strip Finder hypotheses, rationale, and calculation to enforce Verifier context isolation."""
        return {
            "root_cause_key": pkt.root_cause_key,
            "route": pkt.route,
            "viewport": pkt.viewport,
            "steps": list(pkt.steps) or [f"Navigate {pkt.route} at {pkt.viewport}"],
            "expected": pkt.expected or "Normal functional & accessible behavior without defect",
            "observed": pkt.observed or pkt.observation,
            "impact": pkt.impact,
            "evidence_refs": list(pkt.evidence_refs),
            "affected_locations": list(pkt.affected_locations),
            "is_hardening_gap": pkt.is_hardening_gap,
        }

    def verify_candidate(
        self,
        isolated_candidate: dict[str, Any],
        *,
        repro_fn: Callable[[str], tuple[bool, str]],
        g1_confirm_fn: Callable[[dict[str, Any]], tuple[bool, str]],
    ) -> dict[str, Any]:
        """Run profile reproduction attempts (strict=3/3) and independent G1 confirmation."""
        required = self.profile.required_repro_count
        passes = 0
        repro_refs: list[str] = []
        steps = isolated_candidate.get("steps") or ["Run check"]
        step_desc = "; ".join(str(s) for s in steps)

        for _ in range(required):
            ok, ref_id = repro_fn(step_desc)
            if ok:
                passes += 1
                if ref_id:
                    repro_refs.append(ref_id)

        g1_ok, g1_detail = g1_confirm_fn(isolated_candidate)
        is_intermittent = self.profile == PrecisionProfile.STRICT and passes == 2 and g1_ok
        if passes == required and g1_ok:
            return {
                "status": "CONFIRMED",
                "reproductions": f"{passes}/{required}",
                "g1_confirmed": True,
                "g1_detail": g1_detail,
                "extra_refs": repro_refs,
            }
        if is_intermittent:
            return {
                "status": "INTERMITTENT",
                "severity": "Low",
                "reproductions": f"{passes}/{required}",
                "g1_confirmed": g1_ok,
                "g1_detail": g1_detail,
                "extra_refs": repro_refs,
            }
        reason = f"Reproduced {passes}/{required}; G1={g1_ok} ({g1_detail or 'refuted'})"
        return {
            "status": "RETRACTED",
            "reason": reason,
            "reproductions": f"{passes}/{required}",
            "g1_confirmed": g1_ok,
            "g1_detail": g1_detail,
            "extra_refs": repro_refs,
        }


class PrecisionQualityGate:
    """Computes precision = confirmed / (confirmed + retracted) and enforces >= 80% uniqueness & impact."""

    def __init__(self, *, min_precision_pct: float = 80.0):
        self.min_precision_pct = float(min_precision_pct)

    def evaluate(
        self,
        *,
        confirmed: Sequence[Any],
        retracted_count: int,
    ) -> dict[str, Any]:
        c_cnt = len(confirmed)
        r_cnt = max(0, int(retracted_count))
        denom = c_cnt + r_cnt
        pct = 100.0 if denom == 0 else round((c_cnt / denom) * 100.0, 2)
        arithmetic = f"{c_cnt} / ({c_cnt} + {r_cnt}) = {pct:.2f}%"

        errors: list[str] = []
        seen_keys: set[str] = set()
        for item in confirmed:
            key = getattr(item, "root_cause_key", "") or ""
            imp = getattr(item, "impact", "") or getattr(item, "how_it_occurs", "") or ""
            refs = getattr(item, "evidence_refs", ()) or ()
            if not str(imp).strip():
                errors.append(f"Confirmed item {getattr(item, 'id', key)} missing IMPACT.")
            if not refs:
                errors.append(f"Confirmed item {getattr(item, 'id', key)} missing evidence_refs.")
            if key:
                if key in seen_keys:
                    errors.append(f"Duplicate root_cause_key in confirmed items: {key!r}")
                seen_keys.add(key)

        reverify_needed = denom > 0 and pct < self.min_precision_pct
        if reverify_needed:
            errors.append(
                f"Precision {pct:.2f}% below {self.min_precision_pct:.1f}% gate; stop discovery and re-verify confirmed items."
            )
        return {
            "passed": not errors,
            "precision_pct": pct,
            "confirmed_count": c_cnt,
            "retracted_count": r_cnt,
            "arithmetic": arithmetic,
            "reverify_required": reverify_needed,
            "errors": errors,
        }


CALIBRATION_CHECKS: tuple[dict[str, str], ...] = (
    {"id": "C1", "description": "Search overlay: Tab order escapes to background links, missing role='dialog'", "expected": "reproduces"},
    {"id": "C2", "description": "Media asset am-new-noise.avif failure status and content-type check", "expected": "fails"},
    {"id": "C3", "description": "GET /cdn-cgi/trace returns expected status (404)", "expected": "404"},
    {"id": "C4", "description": "Document headers CSP, X-Frame-Options, Referrer-Policy absent", "expected": "absent"},
    {"id": "C5", "description": "Pricing consistency (/unlimited lifetime price vs FAQ) — record both + region/time", "expected": "UNKNOWN"},
)
