"""Code-enforced claim validation, citation checking, and deterministic severity rubric."""

from __future__ import annotations

import json
import re
import threading
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from bugarena.core.atomic_io import atomic_write_json
from bugarena.core.redaction import scrub_evidence_text
from bugarena.truth.scoreboard import AgentScoreboard
from bugarena.truth.vault import EvidenceVault

_VALID_CLAIM_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,80}$")


class ClaimStatus(StrEnum):
    PROPOSED = "PROPOSED"
    CONFIRMED = "CONFIRMED"
    NOT_REPRODUCED = "NOT_REPRODUCED"
    UNVERIFIED = "UNVERIFIED"
    RETRACTED = "RETRACTED"
    REJECTED = "REJECTED"


def apply_site_severity_rubric(
    *,
    proposed: str,
    evidence_type: str,
    security_exploitable: bool = False,
    core_flow_lost: bool = False,
    common_path_broken: bool = False,
    a11y_or_perf_barrier: bool = False,
) -> tuple[str, str]:
    """
    Deterministic Section 12 severity rubric:
      - Critical: exploitable security flaw or complete loss of a core user flow, WITH DYNAMIC proof
      - High: broken major feature or data-loss risk on common paths
      - Medium: broken edge flows, accessibility failures with real barriers, notable perf regressions
      - Low: cosmetic, hygiene, best-practice
    STATIC-only evidence can NEVER be Critical.
    """
    ev_upper = evidence_type.upper()
    if ev_upper == "DYNAMIC" and (security_exploitable or core_flow_lost):
        return (
            "Critical",
            "Verified DYNAMIC proof of exploitable security flaw or complete core user-flow loss.",
        )
    if common_path_broken or (ev_upper != "DYNAMIC" and (security_exploitable or core_flow_lost)):
        reason = (
            "STATIC-only evidence capped from Critical to High per rubric."
            if (ev_upper != "DYNAMIC" and (security_exploitable or core_flow_lost))
            else "Broken major feature or data-loss risk on a common user path."
        )
        return ("High", reason)
    if a11y_or_perf_barrier or proposed in ("High", "Medium"):
        return (
            "Medium",
            "Edge-flow failure, accessibility barrier, or notable performance regression.",
        )
    return ("Low", "Cosmetic, hygiene, or best-practice recommendation.")


class Claim(BaseModel):
    """Schema-validated finding/claim requiring >=1 EvidenceVault reference."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    statement: str
    evidence_refs: tuple[str, ...]
    quoted_spans: tuple[str, ...] = ()
    cited_numbers: tuple[str, ...] = ()
    confidence: float = Field(ge=0.0, le=1.0)
    status: ClaimStatus = ClaimStatus.PROPOSED
    found_by: str
    verified_by: str | None = None
    evidence_type: str = "DYNAMIC"
    proposed_severity: str = "Medium"
    severity: str = ""
    severity_justification: str = ""
    limitations: str = "Direct observation limited to executed probes."
    where_found: dict[str, Any] = Field(default_factory=dict)
    how_it_occurs: str = ""
    repro_steps: tuple[str, ...] = ()
    fix_guidance: str = ""
    browsers_affected: tuple[str, ...] = ()
    origin: str = "bugarena"
    user_assisted: bool = False
    clean_replay_verified: bool = False
    root_cause_key: str = ""
    impact: str = ""
    intermittent: bool = False
    affected_locations: tuple[str, ...] = ()
    subagent_packet: dict[str, Any] | None = None

    @field_validator("id")
    @classmethod
    def _validate_id(cls, val: str) -> str:
        if not val or ".." in val or not _VALID_CLAIM_ID_RE.match(val):
            raise ValueError(f"Invalid Claim id {val!r}: must be a safe pathless identifier.")
        return val

    @field_validator("evidence_refs")
    @classmethod
    def _require_evidence_refs(cls, val: tuple[str, ...]) -> tuple[str, ...]:
        if not val:
            raise ValueError("Claim rejected: evidence_refs must contain at least one EvidenceVault ID.")
        return val


class CitationChecker:
    """Verify quoted spans and numbers cited by an agent appear verbatim in cited vault artifacts."""

    @staticmethod
    def verify_claim_citations(claim: Claim, vault: EvidenceVault) -> dict[str, Any]:
        artifact_texts: list[str] = []
        missing_refs: list[str] = []

        for ref in claim.evidence_refs:
            entry = vault.get(ref)
            if entry is None:
                missing_refs.append(ref)
                continue
            if entry.rel_path.lower().endswith((".png", ".jpg", ".jpeg", ".webp", ".pdf")):
                artifact_texts.append(f"{entry.evidence_id} {entry.sha256} {entry.args_summary}")
            else:
                txt = vault.read_artifact_text(ref)
                if txt is None:
                    missing_refs.append(ref)
                else:
                    artifact_texts.append(txt)

        if missing_refs:
            return {
                "valid": False,
                "reason": f"Missing or unreadable evidence_refs: {missing_refs}",
            }

        combined = "\n".join(artifact_texts)
        missing_quotes = [q for q in claim.quoted_spans if q and q not in combined]
        if missing_quotes:
            return {
                "valid": False,
                "reason": f"Citation mismatch: quoted text not found in cited artifacts: {missing_quotes}",
            }

        missing_nums = [
            n for n in claim.cited_numbers if n and not re.search(rf"(?<!\w){re.escape(n)}(?!\w)", combined)
        ]
        if missing_nums:
            return {
                "valid": False,
                "reason": f"Citation mismatch: cited numbers not found in artifacts: {missing_nums}",
            }

        return {"valid": True, "reason": "All cited evidence references, quotes, and numbers verified."}


class ClaimLedger:
    """Enforces vault integrity, citation matching, rubric severity, and retractions."""

    def __init__(
        self,
        run_dir: Path | str,
        *,
        vault: EvidenceVault,
        scoreboard: AgentScoreboard,
    ):
        self.run_dir = Path(run_dir).resolve()
        self.vault = vault
        self.scoreboard = scoreboard
        self.claims_path = self.run_dir / "verify" / "claims.json"
        self.claims_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._claims: dict[str, Claim] = {}
        self._load()

    def _load(self) -> None:
        with self._lock:
            if self.claims_path.is_file():
                raw = json.loads(self.claims_path.read_text(encoding="utf-8"))
                for item in raw.get("claims", []):
                    c = Claim.model_validate(item)
                    self._claims[c.id] = c

    def _save(self) -> None:
        with self._lock:
            payload = {"claims": [c.model_dump() for c in self._claims.values()]}
            atomic_write_json(self.claims_path, payload, indent=2, prefix=".claims_")

    @property
    def claims(self) -> tuple[Claim, ...]:
        with self._lock:
            return tuple(self._claims.values())

    def get(self, claim_id: str) -> Claim | None:
        with self._lock:
            return self._claims.get(claim_id)

    def submit_claim(
        self,
        claim: Claim,
        *,
        security_exploitable: bool = False,
        core_flow_lost: bool = False,
        common_path_broken: bool = False,
        a11y_or_perf_barrier: bool = False,
    ) -> dict[str, Any]:
        """Validate evidence chain + citations before accepting a claim into the ledger."""
        chain_check = self.vault.verify_chain()
        if not chain_check["valid"]:
            return {
                "accepted": False,
                "status": ClaimStatus.REJECTED,
                "reason": f"Evidence vault integrity failure: {chain_check['errors']}",
            }

        cite = CitationChecker.verify_claim_citations(claim, self.vault)
        if not cite["valid"]:
            with self._lock:
                self.scoreboard.record_fabrication(claim.found_by, claim_id=claim.id, reason=cite["reason"])
                rejected = claim.model_copy(update={"status": ClaimStatus.REJECTED})
                self._claims[claim.id] = rejected
                self._save()
            return {"accepted": False, "status": ClaimStatus.REJECTED, "reason": cite["reason"]}

        sev, just = apply_site_severity_rubric(
            proposed=claim.proposed_severity,
            evidence_type=claim.evidence_type,
            security_exploitable=security_exploitable,
            core_flow_lost=core_flow_lost,
            common_path_broken=common_path_broken,
            a11y_or_perf_barrier=a11y_or_perf_barrier,
        )
        clean_where = {
            k: (scrub_evidence_text(v)[0] if isinstance(v, str) else v)
            for k, v in claim.where_found.items()
        }
        stored = claim.model_copy(
            update={
                "statement": scrub_evidence_text(claim.statement)[0],
                "how_it_occurs": scrub_evidence_text(claim.how_it_occurs)[0],
                "fix_guidance": scrub_evidence_text(claim.fix_guidance)[0],
                "where_found": clean_where,
                "severity": sev,
                "severity_justification": just,
                "status": ClaimStatus.PROPOSED,
                "verified_by": None,
                "clean_replay_verified": False,
            }
        )
        with self._lock:
            self.scoreboard.record_submission(stored.found_by)
            self._claims[stored.id] = stored
            self._save()
        return {"accepted": True, "status": stored.status, "claim": stored}

    def retract_claim(self, claim_id: str, *, reason: str, by_agent: str) -> Claim:
        with self._lock:
            claim = self._claims.get(claim_id)
            if claim is None:
                raise KeyError(f"Claim '{claim_id}' not found.")
            if claim.status in (ClaimStatus.RETRACTED, ClaimStatus.REJECTED):
                raise ValueError(
                    f"Claim '{claim_id}' is already {claim.status.value} and cannot be retracted again."
                )
            detail_note = reason if by_agent in (claim.found_by, "self", "") else f"[{by_agent}] {reason}"
            self.scoreboard.record_outcome(
                claim.found_by,
                claim_id=claim_id,
                confirmed=False,
                confidence=claim.confidence,
                retracted=True,
                detail=detail_note,
            )
            updated = claim.model_copy(update={"status": ClaimStatus.RETRACTED})
            self._claims[claim_id] = updated
            self._save()
            return updated

    def record_verification(
        self,
        claim_id: str,
        *,
        verifier: str,
        verdict: str,
        detail: str = "",
        clean_replay_verified: bool = False,
    ) -> Claim:
        with self._lock:
            claim = self._claims.get(claim_id)
            if claim is None:
                raise KeyError(f"Claim '{claim_id}' not found.")
            if verifier == claim.found_by:
                raise ValueError(f"Verifier '{verifier}' must differ from finder '{claim.found_by}'.")
            if verdict not in ("CONFIRMED", "NOT_REPRODUCED", "UNVERIFIED"):
                raise ValueError(f"Invalid verdict: {verdict!r}")

            if claim.user_assisted and verdict == "CONFIRMED" and not (
                clean_replay_verified or claim.clean_replay_verified
            ):
                updated = claim.model_copy(
                    update={"status": ClaimStatus.REJECTED, "verified_by": verifier}
                )
                self._claims[claim_id] = updated
                self.scoreboard.record_outcome(
                    claim.found_by,
                    claim_id=claim_id,
                    confirmed=False,
                    confidence=claim.confidence,
                    retracted=False,
                    detail=detail or "Rejected: user_assisted claim lacks clean view_only replay verification.",
                )
                self._save()
                return updated

            if verdict == "CONFIRMED" and claim.root_cause_key:
                dup = next(
                    (
                        other.id
                        for other in self._claims.values()
                        if other.id != claim_id
                        and other.status == ClaimStatus.CONFIRMED
                        and other.root_cause_key == claim.root_cause_key
                    ),
                    None,
                )
                if dup is not None:
                    raise ValueError(
                        f"Duplicate root_cause_key {claim.root_cause_key!r}: already CONFIRMED under claim '{dup}'."
                    )

            new_status = ClaimStatus(verdict)
            updated = claim.model_copy(
                update={
                    "status": new_status,
                    "verified_by": verifier,
                    "clean_replay_verified": bool(clean_replay_verified or claim.clean_replay_verified),
                }
            )
            self._claims[claim_id] = updated

            if verdict in ("CONFIRMED", "NOT_REPRODUCED"):
                self.scoreboard.record_outcome(
                    claim.found_by,
                    claim_id=claim_id,
                    confirmed=(verdict == "CONFIRMED"),
                    confidence=claim.confidence,
                    retracted=False,
                    detail=detail,
                )
            self._save()
            return updated
