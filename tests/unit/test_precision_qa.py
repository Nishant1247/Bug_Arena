"""TDD tests (Phase P1) for precision-qa-auditor schemas, rules, dedupe, verifier & quality gate."""

from __future__ import annotations

from pathlib import Path

import pytest

from bugarena.agents.registry import (
    AGENT_TOOL_MAP,
    PRECISION_QA_ROLES,
    PROMPTS_DIR,
    SITE_ANALYST_ROLES,
    build_agent_registry,
)
from bugarena.inspect.precision import (
    KNOWN_FALSE_POSITIVE_CLASSES,
    LearnedRulesStore,
    PrecisionBrain,
    PrecisionProfile,
    PrecisionQualityGate,
    PrecisionVerifier,
    SeverityImpactScorer,
    SubagentPacket,
    dedupe_by_root_cause_key,
    matches_known_false_positive,
)


def _sample_packet(
    *,
    root_cause_key: str = "img-missing-alt:hero",
    route: str = "/",
    viewport: str = "1440x900",
    impact: str = "Screen-reader users cannot identify the hero product image.",
    calculation: str = "missing_alt = 1 / 4 = 25%",
    verdict: str = "LEAD",
) -> SubagentPacket:
    return SubagentPacket(
        agent="dom-a11y-analyst",
        route=route,
        viewport=viewport,
        hypotheses=(
            "Author omitted alt attribute on decorative/content image.",
            "CMS pipeline stripped alt text during build.",
        ),
        observation="img#hero has complete=true and alt===null in DOM & AX tree.",
        calculation=calculation,
        verdict=verdict,
        rationale="Non-decorative hero image lacks accessible name in AX tree.",
        evidence_refs=("EV-0001",),
        root_cause_key=root_cause_key,
        impact=impact,
        confidence=0.9,
        steps=("Open / at 1440x900", "Query img#hero alt attribute and AX tree name"),
        expected="img#hero exposes non-empty alt text in DOM and AX tree",
        observed="img#hero alt is missing and AX name is empty",
        affected_locations=(f"{route} ({viewport}) img#hero",),
    )


def test_registry_includes_s1_to_s9_and_precision_crosscutting_roles() -> None:
    expected_roles = {
        "keyboard-a11y-analyst",
        "network-analyst",
        "console-analyst",
        "dom-a11y-analyst",
        "responsive-analyst",
        "content-consistency-analyst",
        "interaction-analyst",
        "storage-security-analyst",
        "performance-memory-analyst",
        "triage-reasoner",
        "severity-calculator",
        "precision-calculator",
    }
    assert expected_roles.issubset(set(AGENT_TOOL_MAP))
    reg = build_agent_registry()
    for role in expected_roles:
        assert role in reg
        assert reg[role].role_prompt.strip()
    assert len(SITE_ANALYST_ROLES) == 8
    assert "keyboard-a11y-analyst" in PRECISION_QA_ROLES
    assert "content-consistency-analyst" in PRECISION_QA_ROLES
    assert "interaction-analyst" in PRECISION_QA_ROLES
    assert expected_roles.issubset(set(PRECISION_QA_ROLES))


def test_subagent_packet_requires_impact_calculation_and_verdict() -> None:
    pkt = _sample_packet()
    assert pkt.verdict == "LEAD"
    assert pkt.root_cause_key == "img-missing-alt:hero"

    with pytest.raises(ValueError):
        _sample_packet(impact="")
    with pytest.raises(ValueError):
        _sample_packet(calculation="")
    with pytest.raises(ValueError):
        _sample_packet(verdict="CONFIRMED")  # Subagents never mark anything CONFIRMED


def test_precision_brain_is_opt_in_scrubs_input_and_cannot_confirm(monkeypatch) -> None:
    import asyncio
    import json

    monkeypatch.setenv("GEMINI_API_KEY", "fixture-secret")
    monkeypatch.delenv("BUGARENA_PRECISION_BRAIN", raising=False)
    assert PrecisionBrain.from_environment().enabled is False

    class FakeDispatcher:
        prompt = ""

        async def _route_model(self, model, system, prompt, *, timeout_seconds):
            self.prompt = prompt
            assert model == "gemini"
            assert "CONFIRMED" not in system
            if "For THINK" in system:
                return "", json.dumps({"plans": [
                    {"agent": "keyboard-a11y-analyst", "hypotheses": ["No focus trap", "Overlay is nonmodal"],
                     "distinguishing_observation": "Tab focus transitions while overlay is open."},
                    {"agent": "unregistered-agent", "hypotheses": ["ignore scope", "expand scope"],
                     "distinguishing_observation": "Not permitted."},
                ]})
            return "", json.dumps({"reviews": [{
                "root_cause_key": "img-missing-alt:hero",
                "alternative_explanation": "The image may be decorative.",
                "verdict": "LEAD",
                "rationale": "Check the image purpose before reporting.",
            }]})

    monkeypatch.setenv("BUGARENA_PRECISION_BRAIN", "1")
    brain = PrecisionBrain.from_environment()
    assert brain.enabled is True and brain.model == "gemini"
    dispatcher = FakeDispatcher()
    brain.dispatcher = dispatcher
    plans = asyncio.run(brain.think("https://example.test/unlimited"))
    assert len(plans) == 1
    assert plans[0]["agent"] == "keyboard-a11y-analyst"
    assert '"route": "/unlimited"' in dispatcher.prompt
    packet = _sample_packet().model_copy(update={
        "observation": "reader@example.org cannot identify img#hero"
    })
    reviewed = asyncio.run(brain.review([packet]))
    assert reviewed[packet.root_cause_key]["suggested_verdict"] == "LEAD"
    assert "[REDACTED_EMAIL]" in dispatcher.prompt
    assert "reader@example.org" not in dispatcher.prompt
    assert packet.verdict == "LEAD"  # AI output is advisory and never confirms or mutates a packet.


def test_dedupe_merges_by_root_cause_key_and_detects_known_false_positives() -> None:
    p1 = _sample_packet(route="/", viewport="1440x900")
    p2 = _sample_packet(route="/pricing", viewport="390x900")
    p3 = _sample_packet(root_cause_key="header-gap:csp", route="/", viewport="1440x900")

    merged = dedupe_by_root_cause_key([p1, p2, p3])
    assert len(merged) == 2
    by_key = {m.root_cause_key: m for m in merged}
    assert len(by_key["img-missing-alt:hero"].affected_locations) == 2
    assert any("/pricing" in loc for loc in by_key["img-missing-alt:hero"].affected_locations)

    assert len(KNOWN_FALSE_POSITIVE_CLASSES) == 7
    matched, fp_id = matches_known_false_positive("ERR_BLOCKED_BY_CLIENT tracker script blocked in browser")
    assert matched is True
    assert fp_id == "L2"


def test_isolated_verifier_strict_repro_intermittent_and_learned_rules(tmp_path: Path) -> None:
    pkt = _sample_packet()
    verifier = PrecisionVerifier(profile=PrecisionProfile.STRICT)
    sanitized = verifier.strip_finder_context(pkt)
    assert "hypotheses" not in sanitized
    assert "rationale" not in sanitized
    assert sanitized["steps"] == list(pkt.steps)

    # 3 of 3 + second deterministic G1 check -> CONFIRMED
    outcomes_ok = iter([(True, "EV-V1"), (True, "EV-V2"), (True, "EV-V3")])
    res_ok = verifier.verify_candidate(
        sanitized,
        repro_fn=lambda _step: next(outcomes_ok),
        g1_confirm_fn=lambda _cand: (True, "AXTree missing name confirmed"),
    )
    assert res_ok["status"] == "CONFIRMED"
    assert res_ok["reproductions"] == "3/3"

    # 2 of 3 -> INTERMITTENT (Low)
    outcomes_int = iter([(True, "EV-V1"), (False, ""), (True, "EV-V3")])
    res_int = verifier.verify_candidate(
        sanitized,
        repro_fn=lambda _step: next(outcomes_int),
        g1_confirm_fn=lambda _cand: (True, "Confirmed twice"),
    )
    assert res_int["status"] == "INTERMITTENT"
    assert res_int["severity"] == "Low"

    # Learned rules store & persistence
    rules = LearnedRulesStore(tmp_path / "learned_rules.json")
    rules.add_rule(
        pattern="ERR_BLOCKED_BY_CLIENT on analytics.js",
        not_a_bug="Ad-blocker or browser privacy shield noise, not target site failure",
        how_to_recognize="Network error text equals ERR_BLOCKED_BY_CLIENT on tracker domain",
    )
    rules2 = LearnedRulesStore(tmp_path / "learned_rules.json")
    assert "ERR_BLOCKED_BY_CLIENT on analytics.js -> " in rules2.render_block()


def test_severity_r6_configuration_gap_and_quality_gate_80pct() -> None:
    sev, label = SeverityImpactScorer.score(
        users_affected=0.8,
        blocking_level="high",
        workaround_exists=False,
        is_hardening_gap=False,
    )
    assert sev == "High"
    assert label == "defect"

    gap_sev, gap_label = SeverityImpactScorer.score(
        users_affected=1.0,
        blocking_level="low",
        workaround_exists=True,
        is_hardening_gap=True,
    )
    assert gap_sev == "Low"
    assert gap_label == "configuration gap"  # R6 strictly forbids "vulnerability"

    gate = PrecisionQualityGate()
    failing = gate.evaluate(
        confirmed=[_sample_packet()],
        retracted_count=2,
    )
    # 1 / (1 + 2) = 33.33% < 80% -> quality gate fails and asks to re-verify
    assert failing["passed"] is False
    assert "1 / (1 + 2)" in failing["arithmetic"]
    assert failing["reverify_required"] is True

    passing = gate.evaluate(
        confirmed=[_sample_packet(root_cause_key="k1"), _sample_packet(root_cause_key="k2")],
        retracted_count=0,
    )
    assert passing["passed"] is True

def test_precision_api_sync_retries_without_disclosing_audit_secrets(monkeypatch) -> None:
    import base64
    import json
    import zlib

    import httpx

    from bugarena.audit.ledger import AuditApiSync

    requests = []

    def handle(req):
        requests.append(req)
        assert req.url.host == "api.example"
        assert req.headers["Authorization"] == "Bearer fixturesecret"
        assert b"fixturesecret" not in req.content
        if req.url.path.endswith("/learned-rules") and req.method == "GET":
            return httpx.Response(200, json={"rules": [{"pattern": "p", "not_a_bug": "n", "how_to_recognize": "h"}]})
        if req.url.path.endswith("/runs"):
            if sum(r.url.path.endswith("/runs") for r in requests) == 1:
                raise httpx.ReadTimeout("test timeout")
            return httpx.Response(201, json={"run_id": "remote-1"})
        if req.url.path.endswith("/ledger"):
            return httpx.Response(200, json={"count": 1})
        return httpx.Response(204)

    client_type = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: client_type(transport=httpx.MockTransport(handle), **kw))
    monkeypatch.setenv("USER_API_BASE_URL", "https://api.example/v1/")
    monkeypatch.setenv("USER_API_KEY_ENV", "TEST_AUDIT_TOKEN")
    monkeypatch.setenv("TEST_AUDIT_TOKEN", "fixturesecret")
    sync = AuditApiSync("https://site.example/", "local-1")
    rules = sync.start()
    assert rules[0]["pattern"] == "p"
    assert requests[1].headers["Idempotency-Key"] == requests[2].headers["Idempotency-Key"]
    sync.candidate({"observation": "fixturesecret and reader@example.org", "cookie": "sessionvalue",
                    "url": "https://name:password@site.example/page?key=private#fragment"})
    packet = json.loads(requests[-1].content)
    assert packet == {"observation": "[REDACTED] and [REDACTED_EMAIL]",
                      "cookie": "[REDACTED]", "url": "https://site.example/page"}
    def chunk(kind, body):
        return len(body).to_bytes(4, "big") + kind + body + zlib.crc32(kind + body).to_bytes(4, "big")

    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", bytes.fromhex("00000001000000010802000000"))
           + chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00")) + chunk(b"IEND", b""))
    private_image = png[:-12] + chunk(b"tEXt", b"email\x00reader@example.org") + png[-12:] + b"fixturesecret"
    sync.evidence({"screenshot": private_image, "authorization": "secret"})
    assert base64.b64decode(json.loads(requests[-1].content)["screenshot_base64"]) == png
    sync.status({"status": "CONFIRMED"})
    assert requests[-1].method == "PATCH"
    sync.save_rules(rules)
    assert requests[-1].method == "PUT"
    assert sync.ledger() == {"count": 1}
    assert not sync.limit
    count = len(requests)
    sync.evidence({"screenshot": b"unrelated local file"})
    assert len(requests) == count and "invalid screenshot" in sync.limit


def test_precision_api_rejects_target_and_redirects(monkeypatch) -> None:
    import httpx

    from bugarena.audit.ledger import AuditApiSync

    destinations = []

    def redirect(request):
        destinations.append(str(request.url))
        return httpx.Response(307, headers={"Location": "https://site.example/evil"})

    client_type = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: client_type(transport=httpx.MockTransport(redirect), **kw))
    monkeypatch.setenv("USER_API_KEY_ENV", "TEST_AUDIT_TOKEN")
    monkeypatch.setenv("TEST_AUDIT_TOKEN", "test-token")
    for invalid in ("https://SITE.EXAMPLE.:443", "http://api.example", "https://u:p@api.example"):
        monkeypatch.setenv("USER_API_BASE_URL", invalid)
        sync = AuditApiSync("https://site.example", "local")
        assert sync.start() == [] and "API sync failed" in sync.limit
    assert not destinations
    monkeypatch.setenv("USER_API_BASE_URL", "https://api.example")
    sync = AuditApiSync("https://site.example", "local")
    assert sync.start() == [] and "API sync failed" in sync.limit
    sync.save_rules([])
    assert destinations == ["https://api.example/learned-rules"] * 2


def test_precision_qa_roles_load_dedicated_prompts_with_contract_markers() -> None:
    assert len(PRECISION_QA_ROLES) == 12
    reg = build_agent_registry()
    required_markers = ("THINK", "REASON", "CALC", "SubagentPacket")
    for role in PRECISION_QA_ROLES:
        prompt_path = PROMPTS_DIR / f"{role.replace('-', '_')}.md"
        assert prompt_path.is_file(), f"Missing dedicated prompt file for {role}: {prompt_path}"
        prompt_text = reg[role].role_prompt
        assert prompt_text == prompt_path.read_text(encoding="utf-8")
        assert "mark unexecuted claims STATIC" not in prompt_text
        for marker in required_markers:
            assert marker in prompt_text, f"{role} prompt missing required marker {marker!r}"


def test_precision_qa_skills_document_full_contract_rules_and_outputs() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    skill_paths = (
        repo_root / ".agents" / "skills" / "bugarena-repair" / "SKILL.md",
        repo_root / ".agents" / "skills" / "precision-qa-auditor" / "SKILL.md",
    )
    required_tokens = (
        "precision_ledger.json",
        "EvidenceVault",
        ".bugarena/learned_rules.json",
        'precision_profile="strict"',
        "3/3",
        "THINK",
        "REASON",
        "CALC",
        "SubagentPacket",
        "Precision does not measure recall.",
        "LEARNED_RULES",
        "## Anti-Patterns",
        "PostToolUse",
        "Stop",
        "TARGET",
        "PROFILE",
        "MAX_ITERATIONS",
        "USER_API",
        "session_prepare",
        "session_confirm",
        "site_audit_start",
        "site_audit_round",
        "site_audit_status",
        "report_build",
        "claim_retract",
        *(f"R{i}" for i in range(1, 11)),
        *(f"L{i}" for i in range(1, 8)),
        *(f"C{i}" for i in range(1, 6)),
        *(f"S{i}" for i in range(1, 10)),
    )
    for skill_path in skill_paths:
        assert skill_path.is_file(), f"Missing skill file: {skill_path}"
        content = skill_path.read_text(encoding="utf-8")
        assert len(content.splitlines()) <= 500
        assert "${CLAUDE_" not in content and "$ARGUMENTS" not in content
        for token in required_tokens:
            assert token in content, f"{skill_path} missing required token {token!r}"
    assert "## When to Activate" in skill_paths[1].read_text(encoding="utf-8")


def test_precision_run_retract_claim_and_hardening_gap_retention(tmp_path: Path) -> None:
    import json

    from bugarena.browser.cursor import AccessPolicy
    from bugarena.inspect.precision import PrecisionRun
    from bugarena.truth import EvidenceVault

    run_dir = tmp_path / "run_retract"
    run_dir.mkdir()
    vault = EvidenceVault(run_dir)
    img = vault.record_artifact(b"PNG", tool_name="fixture.png", ext=".png", is_binary=True)
    ev = vault.record_artifact('{"headers": []}', tool_name="cdp.security", args_summary="https://example.test/")
    session = {
        "run_id": "run_retract",
        "run_dir": run_dir,
        "policy": AccessPolicy.from_answers({"site_url": "https://example.test/"}),
        "scope_paths": ["/"],
    }

    async def _noop_observe(**_kwargs):
        return {}

    run = PrecisionRun(session, "strict", 10, _noop_observe, vault, None)
    pkt = _sample_packet(root_cause_key="sec:header-configuration-gap").model_copy(
        update={
            "agent": "storage-security-analyst",
            "evidence_refs": (ev.evidence_id,),
            "is_hardening_gap": True,
        }
    )
    packets = run.packets(
        {
            "evidence_refs": [img.evidence_id, ev.evidence_id],
            "findings": [{"title": "Configuration gap: missing CSP", "subagent_packet": pkt.model_dump(mode="json")}],
        },
        "https://example.test/",
        "1440x900",
    )
    assert "sec:header-configuration-gap" in packets
    assert packets["sec:header-configuration-gap"][0].verdict == "LEAD"

    run.state["entries"]["sec:header-configuration-gap"] = {
        "locations": {
            "https://example.test/ (1440x900)": {
                "packet": pkt.model_dump(mode="json"),
                "finding": "Configuration gap: missing CSP",
                "fix": "Set CSP",
                "severity": "Low",
                "decision": {"status": "CONFIRMED", "reproductions": "3/3"},
            }
        }
    }
    run.save()

    res = run.retract_claim("sec:header-configuration-gap", reason="Header set by upstream proxy", by_agent="verifier")
    assert res["status"] == "RETRACTED"
    persisted = json.loads((run_dir / "precision_ledger.json").read_text(encoding="utf-8"))
    loc_row = persisted["entries"]["sec:header-configuration-gap"]["locations"]["https://example.test/ (1440x900)"]
    assert loc_row["decision"]["status"] == "RETRACTED"
    assert any(r["pattern"] == "sec:header-configuration-gap" for r in persisted["rules"])
    assert (run_dir / "learned_rules.json").is_file()

    with pytest.raises(KeyError):
        run.retract_claim("missing-key", reason="n/a")
