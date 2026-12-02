"""TDD tests (Phase P2) for S1-S9 precision collectors, contrast/viewport math, R6 & PreToolUse blocking."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from bugarena.browser.cursor import AccessPolicy
from bugarena.inspect.collectors import (
    collect_content_consistency,
    collect_elements,
    collect_interaction_and_memory,
    collect_keyboard_a11y,
    collect_network_and_security,
    collect_performance_rendering_sensors,
)
from bugarena.truth import EvidenceVault, TranscriptLogger


class _S1ToS9FakeCDP:
    def __init__(self) -> None:
        self.sent: list[tuple[str, dict[str, Any] | None]] = []
        self.events: dict[str, list[dict[str, Any]]] = {
            "Network.requestWillBeSent": [
                {"requestId": "1", "request": {"url": "https://shop.test/", "method": "GET"}, "timestamp": 1.0},
                {"requestId": "2", "request": {"url": "https://www.googletagmanager.com/gtm.js", "method": "GET"}, "timestamp": 1.1},
                {"requestId": "3", "request": {"url": "https://shop.test/broken.css", "method": "GET"}, "timestamp": 1.2},
            ],
            "Network.responseReceived": [
                {"requestId": "1", "type": "Document", "response": {"status": 200, "headers": {}}},
                {"requestId": "3", "type": "Stylesheet", "response": {"status": 404, "headers": {}}},
            ],
            "Network.loadingFailed": [
                {"requestId": "2", "errorText": "net::ERR_BLOCKED_BY_CLIENT"},
            ],
            "Network.loadingFinished": [
                {"requestId": "1", "timestamp": 1.05},
                {"requestId": "3", "timestamp": 1.25},
            ],
            "Runtime.exceptionThrown": [],
        }

    async def send(self, method: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        self.sent.append((method, params))
        if method == "Performance.getMetrics":
            return {"metrics": [{"name": "JSHeapUsedSize", "value": 1000000}]}
        if method == "Accessibility.getFullAXTree":
            return {"nodes": [{"role": {"value": "RootWebArea"}, "name": {"value": "Shop"}}]}
        if method == "Runtime.evaluate":
            expr = str((params or {}).get("expression") or "")
            if "missingAlt" in expr:
                return {
                    "result": {
                        "value": {
                            "missingAlt": [],
                            "unlabeledInputs": [],
                            "dupIds": [],
                            "badLang": False,
                            "noCharset": False,
                            "links": [],
                            "title": "Shop",
                            "lowContrast": [{"selector": ".muted", "l1": 0.65, "l2": 0.45, "ratio": 1.4}],
                        }
                    }
                }
            if "tabStops" in expr or "overlays" in expr:
                return {
                    "result": {
                        "value": {
                            "hasSkipLink": False,
                            "tabStops": 5,
                            "noVisibleFocus": 3,
                            "overlays": [{"selector": "#search-overlay", "role": "", "hasInertBg": False, "escapeCloses": False, "escapingStops": 2}],
                        }
                    }
                }
            if "brokenImages" in expr:
                return {"result": {"value": {"brokenImages": [], "hasPrintRule": True, "cls": 0.18, "longTasksOver50ms": 2}}}
            if "scrollWidth" in expr:
                return {"result": {"value": {"scrollWidth": 460, "clientWidth": 390, "smallTapTargets": 4}}}
            if "pricingMentions" in expr:
                return {
                    "result": {
                        "value": {
                            "pricingMentions": [
                                {"label": "Pro Plan Monthly", "amount": 10.0, "period": "monthly"},
                                {"label": "Pro Plan Annual", "amount": 150.0, "period": "annual"},
                            ],
                            "region": "US",
                        }
                    }
                }
            if "controlsFound" in expr:
                return {"result": {"value": {"controlsFound": 4, "controlsTried": 2, "notTested": ["POST /checkout blocked (read-only)"]}}}
        return {}


class _FakeCursor:
    def __init__(self, cdp: _S1ToS9FakeCDP) -> None:
        self.browser_name = "chrome"
        self.cursor_name = "[mcp_chrome]"
        self.cdp = cdp


def test_s1_keyboard_s4_contrast_s5_multi_viewport_s6_pricing_s8_r6(tmp_path: Path) -> None:
    vault = EvidenceVault(tmp_path)
    cdp = _S1ToS9FakeCDP()
    url = "https://shop.test/"

    # S1: keyboard a11y + overlay role="dialog" + focus escape calculation
    s1 = asyncio.run(collect_keyboard_a11y(cdp, vault, url, "chrome"))  # type: ignore[arg-type]
    assert s1["findings"]
    assert any("overlay" in f["root_cause_key"] or "focus" in f["root_cause_key"] for f in s1["findings"])
    pkt1 = s1["findings"][0]["subagent_packet"]
    assert pkt1["agent"] == "keyboard-a11y-analyst"
    assert pkt1["calculation"]
    assert pkt1["verdict"] == "LEAD"

    # S2 & S8: L2 tracker noise excluded from failures; missing headers marked 'configuration gap' (Low)
    s28 = collect_network_and_security(cdp, vault, url, "chrome")  # type: ignore[arg-type]
    net_titles = [f["title"] for f in s28["findings"] if f["panel"] == "Network"]
    assert not any("googletagmanager" in t for t in net_titles)
    assert s28["network_failure_rate"]["calculation"].startswith("failure_rate =")
    sec_gaps = [f for f in s28["findings"] if f["panel"] == "Security"]
    assert sec_gaps
    assert all(f["severity"] == "Low" for f in sec_gaps)
    assert all("configuration gap" in f["title"].lower() for f in sec_gaps)
    assert all("vulnerability" not in f["title"].lower() and "vulnerability" not in f["detail"].lower() for f in sec_gaps)

    # S4: low contrast formula (L1+0.05)/(L2+0.05) recorded
    s4 = asyncio.run(collect_elements(cdp, vault, url, "chrome"))  # type: ignore[arg-type]
    contrast_findings = [f for f in s4["findings"] if "contrast" in f["title"].lower()]
    assert contrast_findings
    assert "contrast =" in contrast_findings[0]["subagent_packet"]["calculation"]

    # S5 + S9: checks desktop 1440x900, tablet 768x1024, mobile 390x900 + CLS + long tasks
    s59 = asyncio.run(collect_performance_rendering_sensors(cdp, vault, url, "chrome"))  # type: ignore[arg-type]
    widths_set = [p.get("width") for m, p in cdp.sent if m == "Emulation.setDeviceMetricsOverride" and p]
    assert set(widths_set) >= {1440, 768, 390}
    assert any("cls" in f["title"].lower() or "overflow" in f["title"].lower() for f in s59["findings"])

    # S6: pricing arithmetic normalization (10 * 12 = 120 != 150) + region/time recorded
    s6 = asyncio.run(collect_content_consistency(cdp, vault, url, "chrome"))  # type: ignore[arg-type]
    assert s6["findings"]
    pkt6 = s6["findings"][0]["subagent_packet"]
    assert pkt6["agent"] == "content-consistency-analyst"
    assert "120" in pkt6["calculation"]


def test_s7_readonly_pretooluse_blocks_mutations_and_records_not_tested(tmp_path: Path) -> None:
    vault = EvidenceVault(tmp_path)
    transcript = TranscriptLogger(tmp_path)
    cdp = _S1ToS9FakeCDP()
    cur = _FakeCursor(cdp)
    policy = AccessPolicy(site_url="https://shop.test/", allowed_origin="https://shop.test", authorization="own", access_level="full_access")

    res = asyncio.run(
        collect_interaction_and_memory(
            cur,  # type: ignore[arg-type]
            vault,
            policy,
            "https://shop.test/",
            [],
            transcript,
            read_only_strict=True,
        )
    )
    assert res["not_tested"]
    assert "interaction_coverage_pct" in res
    # Ensure runtime eval never submits forms when read_only_strict=True
    evals = [str((p or {}).get("expression") or "") for m, p in cdp.sent if m == "Runtime.evaluate"]
    assert not any("dispatchEvent(new Event('submit'" in e for e in evals)


def test_strict_precision_end_to_end_intermittent_retracted_and_report_build(
    tmp_path: Path, monkeypatch
) -> None:
    """E2E strict PrecisionRun -> 3/3 confirm, 2/3 intermittent, 1/3 retracted -> build_precision_report."""
    from bugarena.inspect import runner
    from bugarena.inspect.site_audit import SiteAuditCoordinator
    from bugarena.reporting.v2_report import build_precision_report

    monkeypatch.delenv("USER_API_BASE_URL", raising=False)
    monkeypatch.delenv("USER_API_KEY_ENV", raising=False)
    coord = SiteAuditCoordinator(output_root=tmp_path / "reports")
    run_dir = tmp_path / "reports" / "e2e_precision"
    run_dir.mkdir(parents=True, exist_ok=True)
    policy = AccessPolicy.from_answers({"site_url": "https://example.test/"})
    session = {
        "run_dir": run_dir,
        "run_id": "e2e_precision",
        "policy": policy,
        "browsers": ["chrome"],
        "detected_browsers": {"chrome": {"found": True, "executable": "C:/mock/chrome.exe"}},
        "scope_paths": ["/"],
    }
    monkeypatch.setattr(coord.sessions, "get_session", lambda _: session)

    repro_calls: dict[tuple[str, str], int] = {}
    catalog = {
        "k1": ("Search lacks label", "AXTree", "Screen reader users cannot identify search."),
        "k2": ("Checkout lacks label", "AXTree", "Screen reader users cannot identify checkout."),
        "k3": ("Email lacks label", "AXTree", "Screen reader users cannot identify email."),
        "k4": ("Phone lacks label", "AXTree", "Screen reader users cannot identify phone."),
        "int1": ("Menu flickers at tablet", "Page.getLayoutMetrics", "Tablet users lose menu intermittently."),
        "ret1": ("Transient timeout noise", "Console", "Transient error caused page load failure."),
    }

    def _build_obs(keys: list[str], url: str, viewport: str, ev_id: str, ax_id: str, suffix: str = ""):
        findings, checks = [], []
        for key in keys:
            title, method, impact = catalog[key]
            pkt = {
                "route": url,
                "viewport": viewport,
                "agent": "dom-a11y-analyst",
                "observation": f"{title}{suffix}",
                "calculation": "count = 1",
                "rationale": f"Verified via {method}",
                "verdict": "LEAD",
                "impact": impact,
                "hypotheses": [f"Missing attribute for {key}", "Transient load artifact"],
                "steps": [f"Visit {url}", f"Inspect {key}"],
                "expected": "Valid state",
                "observed": f"{title}{suffix}",
                "root_cause_key": key,
                "confidence": 0.9,
                "evidence_refs": [ev_id],
            }
            findings.append({"title": title, "subagent_packet": pkt, "severity": "Medium"})
            checks.append({"root_cause_key": key, "method": method, "observed": f"{title}{suffix}", "evidence_ref": ax_id})
        return findings, checks

    async def fake_observe(*, executable, policy, vault, scope_paths, url, viewport, calibrate):
        img = vault.record_artifact(b"PNG", tool_name="fixture.png", ext=".png", is_binary=True)
        ev = vault.record_artifact(f"obs:{viewport}:{calibrate}", tool_name="fixture.DOM")
        ax = vault.record_artifact("ax/layout proof", tool_name="fixture.AX")
        if calibrate:
            findings, checks = _build_obs(list(catalog), url, viewport, ev.evidence_id, ax.evidence_id)
            return {
                "findings": findings,
                "evidence_refs": [img.evidence_id, ev.evidence_id, ax.evidence_id],
                "independent_checks": checks,
                "links": [],
                "calibration": {
                    "C1": {"status": "pass", "observed": {"ok": True}, "evidence_refs": [img.evidence_id]},
                    "C2": {"status": "not tested", "observed": "blocked", "evidence_refs": [ev.evidence_id]},
                    "C3": {"status": "pass", "observed": {"status": 404}, "evidence_refs": [ev.evidence_id]},
                    "C4": {"status": "pass", "observed": {"csp": False}, "evidence_refs": [ev.evidence_id]},
                },
                "controls_found": 4,
                "controls_tried": 2,
            }

        repro_calls[(url, viewport)] = repro_calls.get((url, viewport), 0) + 1
        attempt = repro_calls[(url, viewport)]
        # Discovery also hits 768x1024 and 390x900 once each with calibrate=False; only emit keys for 1440x900 verify trials cleanly
        if viewport == "1440x900":
            keys = ["k1", "k2", "k3", "k4"]
            if attempt <= 2:
                keys.append("int1")
            if attempt == 1:
                keys.append("ret1")
        else:
            keys = []
        findings, checks = _build_obs(keys, url, viewport, ev.evidence_id, ax.evidence_id, suffix=f" (try {attempt})")
        return {
            "findings": findings,
            "evidence_refs": [img.evidence_id, ev.evidence_id, ax.evidence_id],
            "independent_checks": checks,
            "links": [],
            "controls_found": 0,
            "controls_tried": 0,
        }

    monkeypatch.setattr(runner, "observe_precision_route", fake_observe, raising=False)
    result = asyncio.run(coord.precision_round("e2e_precision", "strict", 1))
    assert result["completed"] is True
    assert result["quality_gate"]["passed"] is True, (
        result["quality_gate"],
        (result.get("report") or {}).get("metrics"),
    )
    assert result["report"]["metrics"]["unique_confirmed"] == 4
    assert result["report"]["metrics"]["retracted"] == 1
    assert len(result["report"]["intermittent"]) == 1
    assert result["report"]["intermittent"][0]["root_cause_key"] == "int1"
    assert len(result["report"]["retracted"]) == 1
    assert result["report"]["retracted"][0]["root_cause_key"] == "ret1"
    assert len(result["report"]["learned_rules"]) >= 1

    built = build_precision_report(run_dir, result, ["md", "pdf"])
    md_text = Path(built["report_md"]).read_text(encoding="utf-8")
    assert "**Competing hypotheses:**" in md_text
    assert "**Subagent rationale:**" in md_text
    assert "**Impact:**" in md_text
    assert "**Suggested fix:**" not in md_text  # empty optional field omitted
    assert '{"C1":' not in md_text  # calibration formatted as Markdown, not raw JSON
    for heading in (
        "## Confirmed findings",
        "## Intermittent",
        "## Retracted and not reproduced",
        "## Metrics",
        "## Calibration",
        "## Coverage and limits",
        "Precision does not measure recall.",
        "## LEARNED_RULES",
    ):
        assert heading in md_text
    assert Path(built["report_json"]).is_file()

