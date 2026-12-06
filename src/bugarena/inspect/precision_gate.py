"""Precision QA learned rules store, isolated verifier, and quality gate."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from bugarena.core.atomic_io import atomic_write_json
from bugarena.inspect.precision_models import PrecisionProfile, SubagentPacket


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
        atomic_write_json(self.path, self._rules, indent=2, prefix=".rules_")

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
            "route": pkt.route,
            "viewport": pkt.viewport,
            "steps": list(pkt.steps) or [f"Navigate {pkt.route} at {pkt.viewport}"],
            "expected": pkt.expected or "Normal functional & accessible behavior without defect",
        }

    def verify_candidate(
        self,
        isolated_candidate: dict[str, Any],
        *,
        repro_fn: Callable[[str], tuple[bool, str]],
        g1_confirm_fn: Callable[[dict[str, Any]], tuple[bool, str]],
    ) -> dict[str, Any]:
        """Run profile reproduction attempts (strict=3/3) and independent G1 confirmation."""
        if self.profile == PrecisionProfile.MINIMAL:
            return {"status": "LOGGED", "reproductions": "0/0", "g1_confirmed": False}
        required = self.profile.required_repro_count
        passes = 0
        repro_refs: list[str] = []
        steps = isolated_candidate.get("steps") or ["Run check"]
        step_desc = "; ".join(str(s) for s in steps)

        for _ in range(required):
            ok, ref_id = repro_fn(step_desc)
            if ok and ref_id:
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
        pct = round((c_cnt / denom) * 100.0, 2) if denom else None
        arithmetic = f"{c_cnt} / ({c_cnt} + {r_cnt}) = {pct:.2f}%" if denom else "0 / (0 + 0) = undefined"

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
            if not key.strip():
                errors.append("Missing root_cause_key in confirmed item.")
            else:
                if key in seen_keys:
                    errors.append(f"Duplicate root_cause_key in confirmed items: {key!r}")
                seen_keys.add(key)

        reverify_needed = bool(denom and 100 * c_cnt < self.min_precision_pct * denom)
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
