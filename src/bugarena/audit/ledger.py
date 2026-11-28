"""Immutable finding schema and atomic JSON ledger persistence under .bugarena/."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import tempfile
import zlib
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, model_validator


class AuditApiSync:
    """Mirror a locally recorded precision audit to the operator's optional control plane."""

    _run_id = re.compile(r"[A-Za-z0-9_-]{1,128}")
    _sensitive = re.compile(r"token|secret|passw|api[-_]?key|authorization|cookie", re.IGNORECASE)

    def __init__(self, target_url: str, local_run_id: str, remote_run_id: str = ""):
        self.local_run_id = local_run_id
        self.remote_run_id = remote_run_id
        self.target_url = target_url
        self.limit = ""
        self._base = os.environ.get("USER_API_BASE_URL", "").rstrip("/")
        key_env = os.environ.get("USER_API_KEY_ENV", "")
        self._token = os.environ.get(key_env, "") if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key_env) else ""
        if not self._base and not key_env:
            self.limit = "User API unconfigured; audit ledger is local."
            return
        try:
            api, target = httpx.URL(self._base), httpx.URL(target_url)
            valid = (
                api.scheme == "https" and api.host and target.host
                and api.host.rstrip(".") != target.host.rstrip(".")
                and not any((api.userinfo, api.query, api.fragment))
                and bool(re.fullmatch(r"[!-~]+", self._token))
                and (not remote_run_id or self._run_id.fullmatch(remote_run_id))
            )
        except (ValueError, httpx.InvalidURL):
            valid = False
        if not valid:
            self.limit = "API sync failed (invalid control plane configuration)."

    @staticmethod
    def _public_url(match: re.Match[str]) -> str:
        # Query strings, fragments and URL credentials can contain user or session data.
        try:
            url = urlsplit(match.group())
            host = url.netloc.rsplit("@", 1)[-1]
            return urlunsplit((url.scheme, host, url.path, "", ""))
        except ValueError:
            return "[REDACTED_URL]"

    def _clean(self, value: Any) -> Any:
        from bugarena.truth.vault import scrub_evidence_text

        if isinstance(value, dict):
            return {
                self._clean(str(k)): "[REDACTED]" if self._sensitive.search(str(k)) else self._clean(v)
                for k, v in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [self._clean(v) for v in value]
        if isinstance(value, str):
            text = value.replace(self._token, "[REDACTED]") if self._token else value
            text = re.sub(r"""https?://[^\s<>"']+""", self._public_url, text, flags=re.IGNORECASE)
            return scrub_evidence_text(text)[0]
        return value

    def _request(self, method: str, path: str, data: Any = None, *, screenshot: bytes = b"") -> Any:
        if self.limit:
            return None
        body = self._clean(data)
        if screenshot:
            body["screenshot_base64"] = base64.b64encode(screenshot).decode("ascii")
        headers = {"Authorization": f"Bearer {self._token}"}
        if method != "GET":
            fingerprint = json.dumps([self.local_run_id, method, path, body], sort_keys=True)
            headers["Idempotency-Key"] = hashlib.sha256(fingerprint.encode()).hexdigest()
        for _ in range(2):
            try:
                with httpx.Client(follow_redirects=False, trust_env=False, timeout=3.0) as client:
                    response = client.request(method, self._base + path, headers=headers, json=body)
                response.raise_for_status()
                if method == "GET" or path == "/runs":
                    return self._clean(response.json())
                return None
            except (httpx.HTTPError, ValueError):
                continue
        self.limit = f"API sync failed ({method} {path.split('/')[-1]}); audit ledger is local."
        return None

    def start(self) -> list[dict[str, str]]:
        raw = self._request("GET", "/learned-rules")
        if not self.remote_run_id and not self.limit:
            result = self._request("POST", "/runs", {"client_run_id": self.local_run_id, "target": self.target_url})
            ident = result.get("run_id") if isinstance(result, dict) else None
            if isinstance(ident, str) and self._run_id.fullmatch(ident):
                self.remote_run_id = ident
            elif not self.limit:
                self.limit = "API sync failed (invalid run ID); audit ledger is local."
        rules = raw.get("rules", []) if isinstance(raw, dict) else raw
        fields = ("pattern", "not_a_bug", "how_to_recognize")
        return [
            {k: rule[k] for k in fields}
            for rule in rules if isinstance(rule, dict)
            and all(isinstance(rule.get(k), str) and rule[k].strip() for k in fields)
        ] if isinstance(rules, list) else []

    def candidate(self, packet: dict) -> None:
        if self.remote_run_id:
            self._request("POST", f"/runs/{self.remote_run_id}/candidates", packet)

    @staticmethod
    def _screenshot_png(data: bytes) -> bytes:
        """Keep image chunks only. Drop ancillary metadata and bytes after IEND."""
        signature = b"\x89PNG\r\n\x1a\n"
        if not isinstance(data, bytes) or not data.startswith(signature):
            raise ValueError("Expected PNG screenshot")
        output = bytearray(signature)
        offset = len(signature)
        image_data = False
        while offset + 12 <= len(data):
            size = int.from_bytes(data[offset:offset + 4], "big")
            kind = data[offset + 4:offset + 8]
            end = offset + 12 + size
            if end > len(data) or zlib.crc32(data[offset + 4:end - 4]) != int.from_bytes(data[end - 4:end], "big"):
                break
            if offset == len(signature) and (kind != b"IHDR" or size != 13):
                break
            if kind in (b"IHDR", b"PLTE", b"tRNS", b"IDAT", b"IEND"):
                output.extend(data[offset:end])
            if kind == b"IDAT":
                image_data = True
            if kind == b"IEND":
                if image_data and not size:
                    return bytes(output)
                break
            offset = end
        raise ValueError("Incomplete PNG screenshot")

    def evidence(self, payload: dict) -> None:
        """Upload JSON audit evidence and optional PNG screenshot bytes from the run vault."""
        if self.remote_run_id and not self.limit:
            body = dict(payload)
            screenshot = body.pop("screenshot", b"")
            if screenshot:
                try:
                    screenshot = self._screenshot_png(screenshot)
                except ValueError:
                    self.limit = "API sync failed (invalid screenshot); audit ledger is local."
                    return
            self._request("POST", f"/runs/{self.remote_run_id}/evidence", body, screenshot=screenshot)

    def status(self, payload: dict) -> None:
        if self.remote_run_id:
            self._request("PATCH", f"/runs/{self.remote_run_id}/status", payload)

    def save_rules(self, rules: list[dict]) -> None:
        if self.remote_run_id:
            self._request("PUT", "/learned-rules", {"rules": rules})

    def ledger(self) -> dict:
        result = self._request("GET", f"/runs/{self.remote_run_id}/ledger") if self.remote_run_id else None
        return result if isinstance(result, dict) else {}


class FindingState(StrEnum):
    """Lifecycle states for an audited defect finding."""

    SUSPECTED = "SUSPECTED"
    REPRODUCED = "REPRODUCED"
    CONFIRMED = "CONFIRMED"
    DISMISSED = "DISMISSED"
    UNVERIFIED = "UNVERIFIED"
    FIXED = "FIXED"
    WONTFIX = "WONTFIX"
    WONTFIX_NEEDS_HUMAN = "WONTFIX-NEEDS-HUMAN"


class EvidenceType(StrEnum):
    """Strength of supporting evidence for a finding."""

    DYNAMIC = "DYNAMIC"
    STATIC = "STATIC"
    DOC_COMPARE = "DOC_COMPARE"


class SeverityLevel(StrEnum):
    """Normalized severity tiers (Section 8 rubric)."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class FindingLocation(BaseModel):
    """Precise code or configuration location for a finding."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    file: str
    line_start: int = Field(default=1, ge=1)
    line_end: int = Field(default=1, ge=1)
    symbol: str = ""

    @model_validator(mode="after")
    def _validate_lines(self) -> FindingLocation:
        if self.line_end < self.line_start:
            object.__setattr__(self, "line_end", self.line_start)
        return self


class FindingRepro(BaseModel):
    """Minimal reproduction recipe required for every finding."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    inputs: str
    expected: str
    actual: str
    probe_script: str = ""


class FindingDraft(BaseModel):
    """Schema emitted by specialist reviewer subagents before ledger confirmation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    title: str
    location: FindingLocation
    category: str
    what_it_is: str
    what_it_does: str
    root_cause: str
    repro: FindingRepro
    suggested_fix: str
    risks: str
    regression_test_idea: str
    proposed_severity: SeverityLevel
    severity_justification: str = ""
    evidence_hint: EvidenceType = EvidenceType.STATIC
    found_by: str


class Finding(FindingDraft):
    """Verified or tracked ledger finding entry."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    parent_id: str | None = None
    state: FindingState = FindingState.SUSPECTED
    evidence_type: EvidenceType = EvidenceType.STATIC
    verified_by: str | None = None
    verification_output: str = ""
    cross_refs: tuple[str, ...] = ()
    rounds_seen: tuple[int, ...] = ()
    commit_hash: str | None = None
    regression_test_path: str | None = None
    notes: str = ""

    @model_validator(mode="after")
    def _enforce_state_and_severity_invariants(self) -> Finding:
        # Rule (Section 5): CONFIRMED requires DYNAMIC evidence and independent verified_by
        if self.state == FindingState.CONFIRMED:
            if self.evidence_type != EvidenceType.DYNAMIC:
                raise ValueError(
                    f"Finding {self.id}: CONFIRMED state requires evidence_type=DYNAMIC, "
                    f"got {self.evidence_type.value}"
                )
            if not self.verified_by or self.verified_by == self.found_by:
                raise ValueError(
                    f"Finding {self.id}: CONFIRMED state requires verified_by different from "
                    f"found_by ({self.found_by!r})"
                )

        # Rule (Section 5): DISMISSED requires stored disproving evidence
        if self.state == FindingState.DISMISSED and not self.verification_output.strip():
            raise ValueError(
                f"Finding {self.id}: DISMISSED state requires non-empty verification_output"
            )

        # Rule (Section 8): STATIC findings cannot be Critical
        if (
            self.evidence_type != EvidenceType.DYNAMIC
            and self.proposed_severity == SeverityLevel.CRITICAL
        ):
            raise ValueError(
                f"Finding {self.id}: non-DYNAMIC finding cannot carry Critical severity"
            )
        return self


class LedgerFileModel(BaseModel):
    """Top-level persisted structure in .bugarena/ledger.json."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str = "1.0"
    project: str = "bugarena-mcp"
    baseline_head: str = ""
    branch: str = ""
    updated_at: str = ""
    findings: tuple[Finding, ...] = ()


class FindingLedger:
    """Thread-safe / atomic JSON finding ledger stored under .bugarena/ledger.json."""

    def __init__(self, ledger_path: Path | str = ".bugarena/ledger.json"):
        self.ledger_path = Path(ledger_path)
        self._findings: list[Finding] = []
        self.baseline_head: str = ""
        self.branch: str = ""
        if self.ledger_path.is_file():
            self.load()

    @property
    def findings(self) -> tuple[Finding, ...]:
        """Return immutable tuple view of ledger findings."""
        return tuple(self._findings)

    def load(self) -> tuple[Finding, ...]:
        """Load findings from disk."""
        if not self.ledger_path.is_file():
            self._findings = []
            return ()
        raw = self.ledger_path.read_text(encoding="utf-8")
        data = LedgerFileModel.model_validate_json(raw)
        self.baseline_head = data.baseline_head
        self.branch = data.branch
        self._findings = list(data.findings)
        return tuple(self._findings)

    def save(self, baseline_head: str | None = None, branch: str | None = None) -> Path:
        """Atomically persist ledger to disk."""
        if baseline_head is not None:
            self.baseline_head = baseline_head
        if branch is not None:
            self.branch = branch

        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        model = LedgerFileModel(
            baseline_head=self.baseline_head,
            branch=self.branch,
            updated_at=datetime.now(UTC).isoformat(),
            findings=tuple(self._findings),
        )
        payload = model.model_dump_json(indent=2)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.ledger_path.parent), prefix=".ledger_", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp_name, self.ledger_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise
        return self.ledger_path

    def next_id(self, parent_id: str | None = None) -> str:
        """Generate the next sequential F-NNN or F-NNN.x identifier."""
        if parent_id:
            suffixes = [
                f.id.split(".", 1)[1]
                for f in self._findings
                if f.parent_id == parent_id and "." in f.id
            ]
            idx = len(suffixes)
            letter = chr(ord("a") + (idx % 26))
            return f"{parent_id}.{letter}"
        top_nums = [
            int(f.id[2:])
            for f in self._findings
            if f.id.startswith("F-") and "." not in f.id and f.id[2:].isdigit()
        ]
        nxt = max(top_nums, default=0) + 1
        return f"F-{nxt:03d}"

    def get(self, finding_id: str) -> Finding | None:
        """Retrieve a finding by id."""
        for f in self._findings:
            if f.id == finding_id:
                return f
        return None

    def upsert(self, finding: Finding) -> None:
        """Insert or replace a finding by id."""
        for idx, existing in enumerate(self._findings):
            if existing.id == finding.id:
                self._findings[idx] = finding
                return
        self._findings.append(finding)

    def add_draft(
        self,
        draft: FindingDraft,
        *,
        finding_id: str | None = None,
        parent_id: str | None = None,
        state: FindingState = FindingState.SUSPECTED,
        evidence_type: EvidenceType | None = None,
        cross_refs: tuple[str, ...] = (),
        round_num: int = 0,
    ) -> Finding:
        """Promote a draft into the ledger (avoiding exact duplicate titles/locations)."""
        ev = evidence_type or draft.evidence_hint
        sev = draft.proposed_severity
        # Section 8 rubric: non-DYNAMIC cannot be Critical
        if ev != EvidenceType.DYNAMIC and sev == SeverityLevel.CRITICAL:
            sev = SeverityLevel.HIGH

        fid = finding_id or self.next_id(parent_id=parent_id)
        finding = Finding(
            id=fid,
            parent_id=parent_id,
            state=state,
            evidence_type=ev,
            cross_refs=cross_refs,
            rounds_seen=(round_num,) if round_num >= 0 else (),
            title=draft.title,
            location=draft.location,
            category=draft.category,
            what_it_is=draft.what_it_is,
            what_it_does=draft.what_it_does,
            root_cause=draft.root_cause,
            repro=draft.repro,
            suggested_fix=draft.suggested_fix,
            risks=draft.risks,
            regression_test_idea=draft.regression_test_idea,
            proposed_severity=sev,
            severity_justification=draft.severity_justification
            or f"Graded {sev.value} under Section 8 rubric.",
            evidence_hint=draft.evidence_hint,
            found_by=draft.found_by,
        )
        self.upsert(finding)
        return finding

    def counts(self) -> dict[str, int]:
        """Return counts grouped by FindingState."""
        counts: dict[str, int] = {s.value: 0 for s in FindingState}
        for f in self._findings:
            counts[f.state.value] = counts.get(f.state.value, 0) + 1
        counts["TOTAL"] = len(self._findings)
        return counts
