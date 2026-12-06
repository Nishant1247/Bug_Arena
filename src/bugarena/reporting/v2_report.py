"""BugArena MCP v2 Section 1 & 12 Report Bundle Builder (REPORT.md, Chromium REPORT.pdf, per-finding folders)."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import html
import json
import shutil
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from bugarena.browser import BrowserCursor, discover_browsers
from bugarena.core.atomic_io import (
    atomic_write_bytes,
    atomic_write_json,
    atomic_write_text,
)
from bugarena.core.markdown import escape_md_cell
from bugarena.core.redaction import scrub_evidence_text
from bugarena.sandbox.security import validate_safe_path
from bugarena.truth import AgentScoreboard, Claim, ClaimLedger, ClaimStatus, EvidenceVault


def _minimal_pdf_bytes(title: str, lines: list[str]) -> bytes:
    """Minimal valid %PDF-1.4 fallback when Chromium binary is unavailable in CI."""
    escaped = [
        f"BT /F1 11 Tf 40 {760 - idx * 14} Td ({line[:90].replace('(', '[').replace(')', ']')}) Tj ET"
        for idx, line in enumerate([title, *lines[:45]])
    ]
    stream = "\n".join(escaped).encode("latin1", errors="replace")
    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        f"4 0 obj << /Length {len(stream)} >> stream\n".encode("ascii") + stream + b"\nendstream\nendobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


async def _chromium_render_pdf(html_path: Path, pdf_path: Path, executable: str, browser_name: str) -> None:
    cursor = await BrowserCursor.launch(browser_name=browser_name, executable=executable, headless=True)
    try:
        assert cursor.cdp is not None
        file_url = html_path.resolve().as_uri()
        load_before = len(cursor.cdp.events.get("Page.loadEventFired", []))
        res = await cursor.cdp.send("Page.navigate", {"url": file_url})
        if isinstance(res, dict) and res.get("errorText"):
            raise RuntimeError(f"Page.navigate failed rendering PDF: {res['errorText']}")
        loaded = False
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if len(cursor.cdp.events.get("Page.loadEventFired", [])) > load_before:
                loaded = True
                break
            with contextlib.suppress(Exception):
                st = await cursor.cdp.send("Runtime.evaluate", {"expression": "document.readyState", "returnByValue": True})
                if st.get("result", {}).get("value") == "complete":
                    loaded = True
                    break
            await asyncio.sleep(0.1)
        if not loaded:
            raise TimeoutError(f"Timed out waiting for PDF HTML render readiness on {html_path}")
        await asyncio.sleep(0.2)
        pdf_res = await cursor.cdp.send(
            "Page.printToPDF",
            {
                "printBackground": True,
                "displayHeaderFooter": True,
                "headerTemplate": "<div style='font-size:8px;color:#666;width:100%;text-align:center;'>BugArena MCP v2 Audit Report</div>",
                "footerTemplate": "<div style='font-size:8px;color:#666;width:100%;text-align:center;'>Page <span class='pageNumber'></span> of <span class='totalPages'></span></div>",
                "marginTop": 0.6,
                "marginBottom": 0.6,
            },
            timeout=25.0,
        )
        atomic_write_bytes(pdf_path, base64.b64decode(pdf_res["data"]), prefix=".pdf_")
    finally:
        await cursor.close()


def _render_html_from_report(run_dir: Path, md_text: str, confirmed: list[Claim], vault: EvidenceVault,
                             screenshot_refs: set[str] | None = None) -> str:
    img_tags: list[str] = []
    seen_ev: set[str] = set()
    ref_to_claims: dict[str, list[str]] = {}
    for c in confirmed:
        for ref in c.evidence_refs:
            ref_to_claims.setdefault(ref, []).append(c.id)

    for ent in vault.entries():
        if screenshot_refs is not None and ent.evidence_id not in screenshot_refs:
            continue
        if ent.evidence_id in seen_ev:
            continue
        if "replay/" in ent.rel_path or ent.tool_name.startswith("watch.replay"):
            continue
        if ent.rel_path.lower().endswith((".png", ".jpg", ".jpeg")):
            seen_ev.add(ent.evidence_id)
            img_path = validate_safe_path(run_dir, ent.rel_path)
            if img_path.is_file():
                raw_img = img_path.read_bytes()
                if ent.rel_path.lower().endswith(".png") and len(raw_img) >= 256:
                    from bugarena.watch.screencast import is_blank_frame

                    if is_blank_frame(raw_img):
                        continue
                b64 = base64.b64encode(raw_img).decode("ascii")
                mime = "image/jpeg" if ent.rel_path.lower().endswith((".jpg", ".jpeg")) else "image/png"
                cids = ", ".join(ref_to_claims.get(ent.evidence_id, [])) or ent.tool_name
                img_tags.append(
                    f"<figure><figcaption>{html.escape(cids)} — {html.escape(ent.evidence_id)} "
                    f"(sha256:{ent.sha256[:12]})</figcaption>"
                    f"<img src='data:{mime};base64,{b64}' style='max-width:100%;border:1px solid #ccc;'/></figure>"
                )
    body_pre = html.escape(md_text)
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'><title>BugArena Report</title>"
        "<style>@page{size:A4;margin:16mm;}body{font-family:system-ui,sans-serif;font-size:11px;line-height:1.45;color:#111;}"
        "pre{white-space:pre-wrap;word-break:break-word;background:#f8fafc;padding:12px;border:1px solid #e2e8f0;}"
        "figure{margin:14px 0;page-break-inside:avoid;}figcaption{font-weight:600;margin-bottom:4px;}</style>"
        f"</head><body><h1>BugArena MCP v2 Report</h1><pre>{body_pre}</pre>"
        f"<h2>Embedded Visual Evidence</h2>{''.join(img_tags) or '<p>No PNG screenshots recorded.</p>'}"
        "</body></html>"
    )


def _write_finding_folder(run_dir: Path, claim: Claim, vault: EvidenceVault) -> None:
    fdir = validate_safe_path(run_dir, f"findings/{claim.id}")
    ev_sub = fdir / "evidence"
    ev_sub.mkdir(parents=True, exist_ok=True)
    atomic_write_text(fdir / "finding.json", claim.model_dump_json(indent=2), prefix=".finding_")

    steps_md = "\n".join(f"{i}. {st}" for i, st in enumerate(claim.repro_steps, 1)) or "1. Open target URL\n2. Inspect panel evidence"
    atomic_write_text(
        fdir / "repro.md",
        f"# Reproduction: {claim.id} — {claim.statement}\n\n"
        f"- **Where Found:** `{json.dumps(claim.where_found)}`\n"
        f"- **Severity:** `{claim.severity}` ({claim.severity_justification})\n\n"
        f"## Steps\n{steps_md}\n",
        prefix=".repro_",
    )

    target_url = str(claim.where_found.get("url") or "http://127.0.0.1")
    selector = str(claim.where_found.get("selector") or "body")
    repro_py = (
        '"""Replayable CDP verification script for ' + claim.id + '."""\n\n'
        "import asyncio\nimport json\nfrom bugarena.browser import AccessPolicy, BrowserCursor, discover_browsers\n\n"
        f"TARGET_URL = {target_url!r}\n"
        f"SELECTOR = {selector!r}\n\n"
        "async def replay() -> dict:\n"
        "    browsers = [b for b in discover_browsers() if b.found]\n"
        "    if not browsers:\n"
        "        return {'status': 'CANNOT_RUN', 'reason': 'No browser installed'}\n"
        "    policy = AccessPolicy.from_answers({'site_url': TARGET_URL, 'authorization': 'neither'})\n"
        "    cur = await BrowserCursor.launch(browser_name=browsers[0].name, executable=browsers[0].executable, headless=True)\n"
        "    try:\n"
        "        try:\n"
        "            await cur.navigate(TARGET_URL, policy=policy)\n"
        "        except Exception as exc:\n"
        "            return {'status': 'CANNOT_RUN', 'reason': str(exc)}\n"
        "        expr = f'Boolean(document.querySelector({json.dumps(SELECTOR)}))'\n"
        "        res = await cur.cdp.send('Runtime.evaluate', {'expression': expr, 'returnByValue': True})\n"
        "        present = bool(res.get('result', {}).get('value'))\n"
        "        return {'status': 'MATCH' if present else 'MISMATCH', 'selector_present': present}\n"
        "    finally:\n"
        "        await cur.close()\n\n"
        "if __name__ == '__main__':\n"
        "    print(asyncio.run(replay()))\n"
    )
    atomic_write_text(fdir / "repro_script.py", repro_py, prefix=".repro_")

    atomic_write_text(
        fdir / "fix.md",
        f"# Remediation Guidance: {claim.id}\n\n"
        f"## Recommended Fix\n{claim.fix_guidance or 'Apply input/null guards, secure headers, and accessibility fixes.'}\n\n"
        "## References\n- OWASP Web Security Testing Guide\n- WCAG 2.2 AA\n- MDN Web Docs\n",
        prefix=".fix_",
    )

    for ref in claim.evidence_refs:
        ent = vault.get(ref)
        if ent:
            src = validate_safe_path(run_dir, ent.rel_path)
            if src.is_file():
                shutil.copy2(src, ev_sub / src.name)


def _parse_coverage_matrix_md(cov_txt: str) -> dict[str, dict[str, Any]]:
    import re as _re

    out: dict[str, dict[str, Any]] = {}
    pat = _re.compile(r"^\|\s*`([^`]+)`\s*\|\s*([^|]+?)\s*\|\s*([^|]*?)\s*\|\s*([^|]*?)\s*\|\s*(\d+)\s*\|$")
    for ln in cov_txt.splitlines():
        m = pat.match(ln.strip())
        if not m:
            continue
        panel, status, reason, _ev, cnt = m.groups()
        out[panel] = {
            "status": status.strip(),
            "covered": status.strip() == "COVERED",
            "skipped_by_user": status.strip() == "SKIPPED_BY_USER",
            "reason": reason.strip(),
            "findings_count": int(cnt),
        }
    return out


def _collect_watch_summary(
    rdir: Path,
    *,
    event_bus: Any | None,
    ledger: ClaimLedger,
    extra_watch_summary: dict[str, Any] | None,
) -> dict[str, Any]:
    raw_events: list[dict[str, Any]] = []
    errors: list[str] = []
    if event_bus is not None and hasattr(event_bus, "poll"):
        raw_events = [ev.model_dump() for ev in event_bus.poll(since_seq=0)]
    else:
        ev_file = rdir / "events" / "run_events.jsonl"
        if ev_file.is_file():
            for idx, ln in enumerate(ev_file.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if ln.strip():
                    try:
                        raw_events.append(json.loads(ln))
                    except ValueError as exc:
                        errors.append(f"run_events.jsonl line {idx}: {exc}")

    intervention_kinds = {
        "paused",
        "resumed",
        "stepped",
        "stopped",
        "speed_changed",
        "mode_changed",
        "plan_edited",
        "user_intervention",
        "user_note",
        "layout_changed",
        "user_action_observed",
        "window_minimized",
        "control",
        "user_action",
        "note",
        "origin_lock_reverted",
        "screencast_dropped",
    }
    interventions = [
        {
            "seq": e.get("seq"),
            "timestamp": e.get("timestamp", ""),
            "kind": e.get("kind", ""),
            "cursor": e.get("cursor", ""),
            "step_id": e.get("step_id", ""),
            "message": e.get("message", ""),
        }
        for e in raw_events
        if e.get("kind") in intervention_kinds
    ]
    replay_manifest = rdir / "replay" / "frames_manifest.json"
    replay_meta: dict[str, Any] = {}
    if replay_manifest.is_file():
        try:
            loaded = json.loads(replay_manifest.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                replay_meta = loaded
            else:
                errors.append("replay/frames_manifest.json is not a JSON object")
        except (ValueError, OSError) as exc:
            errors.append(f"replay/frames_manifest.json: {exc}")

    summary: dict[str, Any] = {
        "watch_mode": (extra_watch_summary or {}).get("watch_mode", "visible"),
        "interaction_mode": (extra_watch_summary or {}).get("interaction_mode", "view_only"),
        "events_total": len(raw_events),
        "interventions": interventions,
        "user_assisted_claims": sum(1 for c in ledger.claims if c.user_assisted),
        "replay_html": "replay/replay.html" if (rdir / "replay" / "replay.html").is_file() else "",
        "replay_frames": int(replay_meta.get("total_frames", 0)),
        "replay_frames_dropped": int(replay_meta.get("frames_dropped", 0)),
        "errors": errors,
    }
    if extra_watch_summary:
        summary.update(extra_watch_summary)
    return summary


def build_v2_report_bundle(
    run_dir: Path | str,
    *,
    formats: tuple[str, ...] | list[str] = ("md", "pdf"),
    analysis_summary: dict[str, Any] | None = None,
    allow_fallback_pdf: bool = True,
    event_bus: Any | None = None,
    extra_watch_summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build REPORT.md, REPORT.pdf, report.json, findings/F-XXXX/, and unverified_leads.md."""
    rdir = Path(run_dir).resolve()
    vault = EvidenceVault(rdir)
    chain = vault.verify_chain()
    sb = AgentScoreboard(rdir)
    ledger = ClaimLedger(rdir, vault=vault, scoreboard=sb)

    confirmed = [
        c
        for c in ledger.claims
        if c.status == ClaimStatus.CONFIRMED
        and chain["valid"]
        and not (c.user_assisted and not c.clean_replay_verified)
    ]
    unverified = [c for c in ledger.claims if c not in confirmed]

    for c in confirmed:
        _write_finding_folder(rdir, c, vault)

    unv_lines = ["# Unverified, Retracted, & Rejected Leads", ""]
    if not unverified:
        unv_lines.append("None.")
    else:
        for u in unverified:
            unv_lines.append(f"- `{u.id}` [**{u.status.value}** / `{u.found_by}`] {u.statement} (refs={list(u.evidence_refs)})")
    atomic_write_text(
        rdir / "unverified_leads.md",
        "\n".join(unv_lines) + "\n",
        prefix=".unv_",
    )

    sev_counts: dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for c in confirmed:
        sev = c.severity or c.proposed_severity or "Medium"
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    scope_txt = (rdir / "scope_and_authorization.md").read_text(encoding="utf-8") if (rdir / "scope_and_authorization.md").is_file() else "Scope not recorded."
    cov_txt = (rdir / "coverage_matrix.md").read_text(encoding="utf-8") if (rdir / "coverage_matrix.md").is_file() else "Coverage matrix not generated."
    corr_txt = sb.corrections_path.read_text(encoding="utf-8") if sb.corrections_path.is_file() else "None."

    lines = [
        "# BugArena MCP v2 — Site & Project Audit Report",
        "",
        f"- **Generated (UTC):** `{datetime.now(UTC).isoformat(timespec='seconds')}`",
        f"- **Run Directory:** `{rdir.name}`",
        f"- **Confirmed Findings:** `{len(confirmed)}` | **Unverified Leads:** `{len(unverified)}` | **Vault Integrity:** `{'VALID' if chain['valid'] else 'BROKEN'}`",
        "",
        "## Table of Contents",
        "1. Executive Summary",
        "2. Scope, Authorization & Responsible Disclosure",
        "3. Method & Tooling",
        "4. DevTools Coverage Matrix & Limitations",
        "5. Confirmed Findings",
        "6. Cross-Browser Differences & Systemic Clusters",
        "7. Appendices (A: Unverified Leads, B: Corrections Log, C: Agent Scoreboard, D: Evidence Index)",
        "",
        "## 1. Executive Summary",
        f"- **Severity Breakdown:** Critical={sev_counts['Critical']}, High={sev_counts['High']}, Medium={sev_counts['Medium']}, Low={sev_counts['Low']}",
    ]
    if not chain["valid"]:
        lines.append(f"- **Vault Verification Errors:** `{'; '.join(chain['errors'])}`")
    if analysis_summary and analysis_summary.get("writer_output"):
        w_out = analysis_summary["writer_output"]
        lines.append(f"- **Analysis Summary ({w_out.get('mode', 'unknown')}):** {w_out.get('executive_summary', '')}")
        if w_out.get("fallback_reason"):
            lines.append(f"- **Analysis Fallback Reason:** `{w_out['fallback_reason']}`")
    if analysis_summary and analysis_summary.get("critic_output"):
        c_out = analysis_summary["critic_output"]
        lines.append(f"- **Critic Verdict:** `{c_out.get('verdict', '')}` — {c_out.get('notes', '')}")
    lines.extend([
        "",
        "## 2. Scope, Authorization & Responsible Disclosure",
        scope_txt.strip(),
        "",
        (
            "> **Responsible Disclosure Notice:** This report is intended exclusively for the authorized site/project owner. "
            "All credentials, cookies, tokens, and PII were scrubbed prior to storage; no exploit chains are included."
        ),
        "",
        "## 3. Method & Tooling",
        "- **Verification Gate:** Only `CONFIRMED` findings backed by intact `EvidenceVault` SHA-256 chains appear in Section 5.",
        "- **Ecosystems Used:** ECC agents, Superpowers TDD/verification, Ponytail minimal-diff rules, Context-Mode context hygiene.",
        "",
        "## 4. DevTools Coverage Matrix & Limitations",
        cov_txt.strip(),
        "",
        "## 5. Confirmed Findings",
    ])
    if not confirmed:
        lines.append("No confirmed findings recorded.")
    else:
        for c in confirmed:
            lines.extend([
                f"### {c.id} — {c.statement}",
                f"- **Severity:** `{c.severity}` ({c.severity_justification}) | **Confidence:** `{c.confidence:.2f}` | **Origin:** `{c.origin}`",
                f"- **Browsers Affected:** `{', '.join(c.browsers_affected) or 'n/a'}`",
                f"- **Where Found:** `{json.dumps(c.where_found)}`",
                f"- **How It Occurs:** {c.how_it_occurs or c.statement}",
                f"- **How to Reproduce:** See `findings/{c.id}/repro.md` and `findings/{c.id}/repro_script.py`",
                f"- **Proof & Vault Hashes:** Refs `{list(c.evidence_refs)}`",
                f"- **How to Fix:** {c.fix_guidance or f'See findings/{c.id}/fix.md'}",
                f"- **Verified By:** `{c.verified_by}` | **Direct Observation Limits:** {c.limitations}",
                "",
            ])

    lines.extend([
        "## 6. Cross-Browser Differences & Systemic Clusters",
        f"Cross-browser findings confirmed: `{sum(1 for c in confirmed if c.where_found.get('panel') == 'Cross-browser diff')}`",
        "",
        "## Run Controls & User Interventions",
    ])
    watch_summary = _collect_watch_summary(
        rdir,
        event_bus=event_bus,
        ledger=ledger,
        extra_watch_summary=extra_watch_summary,
    )
    lines.extend([
        f"- **Watch Mode:** `{watch_summary['watch_mode']}` | **Interaction Mode:** `{watch_summary['interaction_mode']}`",
        f"- **Events Recorded:** `{watch_summary['events_total']}` | **User-Assisted Claims:** `{watch_summary['user_assisted_claims']}`",
        (
            f"- **Offline Replay:** `{watch_summary['replay_html'] or 'None recorded'}` "
            f"(frames: `{watch_summary['replay_frames']}`, dropped: `{watch_summary['replay_frames_dropped']}`)"
        ),
    ])
    for iv in watch_summary["interventions"][:40]:
        step_tag = f" ({iv['step_id']})" if iv.get("step_id") else ""
        lines.append(f"  - `#{iv['seq']}` [{iv['kind']}] {iv['cursor']}{step_tag} {iv['message']}")
    if watch_summary.get("errors"):
        lines.append(f"  - Watch telemetry errors: `{'; '.join(watch_summary['errors'])}`")
    if not watch_summary["interventions"]:
        lines.append("  - No user interventions recorded.")
    lines.extend([
        "",
        "## 7. Appendices",
        "### Appendix A — Unverified Leads",
        "\n".join(unv_lines),
        "",
        "### Appendix B — Corrections Log",
        corr_txt.strip(),
        "",
        "### Appendix C — Agent Scoreboard",
    ])
    for name, sc in sorted(sb.all_scores().items()):
        lines.append(
            f"- `{name}`: honesty={sc.honesty:.2f}, precision={sc.precision:.2f}, brier={sc.calibration_brier:.3f}, quarantined={sc.quarantined}"
        )
    if not sb.all_scores():
        lines.append("- No agent scores recorded.")

    lines.extend(["", "### Appendix D — Evidence Index (SHA-256)"])
    for ent in vault.entries():
        lines.append(f"- `{ent.evidence_id}` | `{ent.tool_name}` | `{ent.rel_path}` | `sha256:{ent.sha256}`")

    md_text, _ = scrub_evidence_text("\n".join(lines) + "\n", base_dir=rdir)
    if "md" in formats:
        atomic_write_text(rdir / "REPORT.md", md_text, prefix=".report_")

    cov_parsed = _parse_coverage_matrix_md(cov_txt)
    report_json = {
        "run_id": rdir.name,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "vault_valid": chain["valid"],
        "vault_errors": list(chain["errors"]),
        "confirmed_count": len(confirmed),
        "unverified_count": len(unverified),
        "severity_counts": sev_counts,
        "coverage_matrix": cov_parsed,
        "analysis": analysis_summary,
        "watch_summary": watch_summary,
        "findings": [c.model_dump() for c in confirmed],
    }
    atomic_write_json(rdir / "report.json", report_json, indent=2, prefix=".report_")

    pdf_engine, pdf_error = _export_pdf(rdir, formats, md_text, confirmed, vault, allow_fallback_pdf)
    return {
        "run_dir": str(rdir),
        "report_md": str(rdir / "REPORT.md") if "md" in formats else "",
        "report_pdf": str(rdir / "REPORT.pdf") if "pdf" in formats else "",
        "report_json": str(rdir / "report.json"),
        "confirmed_count": len(confirmed),
        "unverified_count": len(unverified),
        "vault_errors": list(chain["errors"]),
        "analysis": analysis_summary,
        "pdf_engine": pdf_engine,
        "pdf_error": pdf_error,
    }


def _export_pdf(rdir: Path, formats: tuple[str, ...] | list[str], md_text: str, confirmed: list[Claim],
                vault: EvidenceVault, allow_fallback_pdf: bool, screenshot_refs: set[str] | None = None) -> tuple[str, str]:
    pdf_engine = "none"
    pdf_error = ""
    if "pdf" in formats:
        pdf_path = rdir / "REPORT.pdf"
        installed = [b for b in discover_browsers() if b.found]
        if installed:
            html_tmp = rdir / "_render_report.html"
            atomic_write_text(
                html_tmp,
                _render_html_from_report(rdir, md_text, confirmed, vault, screenshot_refs),
                prefix=".html_",
            )
            try:
                def _run_pdf() -> None:
                    asyncio.run(_chromium_render_pdf(html_tmp, pdf_path, installed[0].executable, installed[0].name))

                try:
                    asyncio.get_running_loop()
                    in_loop = True
                except RuntimeError:
                    in_loop = False

                if in_loop:
                    import concurrent.futures

                    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                        pool.submit(_run_pdf).result()
                else:
                    _run_pdf()
                pdf_engine = "chromium"
            except Exception as exc:
                if not allow_fallback_pdf:
                    raise
                pdf_error = str(exc)
                atomic_write_bytes(
                    pdf_path,
                    _minimal_pdf_bytes("BugArena MCP v2 Report", md_text.splitlines()),
                    prefix=".pdf_",
                )
                pdf_engine = "stdlib_fallback"
            finally:
                if html_tmp.exists():
                    html_tmp.unlink()
        elif allow_fallback_pdf:
            atomic_write_bytes(
                pdf_path,
                _minimal_pdf_bytes("BugArena MCP v2 Report", md_text.splitlines()),
                prefix=".pdf_",
            )
            pdf_engine = "stdlib_fallback"
        else:
            raise RuntimeError("No Chromium browser available for Page.printToPDF.")

    return pdf_engine, pdf_error


def build_precision_report(run_dir: Path, state: dict[str, Any], formats: list[str]) -> dict[str, Any]:
    """Export the completed, gated report using the same evidence vault as discovery."""
    report = state.get("report")
    if not state.get("completed") or not state.get("quality_gate", {}).get("passed") or report is None:
        raise ValueError("Precision report withheld until the run ends and the quality gate passes.")
    vault = EvidenceVault(run_dir)
    if not vault.verify_chain()["valid"]:
        raise ValueError("Precision report withheld because evidence integrity verification failed.")
    findings = report["findings"]
    refs = {ref for finding in findings for ref in finding["evidence_refs"]}
    paths = {entry.evidence_id: entry.rel_path for entry in vault.entries()}
    if refs.difference(paths):
        raise ValueError("Confirmed finding references missing vault evidence.")

    def cell(value: Any) -> str:
        if isinstance(value, (list, tuple)):
            value = ", ".join(map(str, value))
        return escape_md_cell(value)

    lines = ["# Precision QA audit", "", "## Confirmed findings", "",
             "| Priority | Finding | Impact | Evidence | Affected locations |",
             "| --- | --- | --- | --- | --- |"]
    for item in findings:
        evidence = ", ".join(f"[{ref}]({paths[ref]})" for ref in item["evidence_refs"])
        columns = [cell(item["priority"]), cell(item["finding"]), cell(item["impact"]),
                   evidence, cell(item["affected_locations"])]
        lines.append("| " + " | ".join(columns) + " |")
    if not findings:
        lines.append("\nNo confirmed findings.")
    for item in findings:
        lines.extend(["", "### " + cell(item["finding"]), ""])
        for index, step in enumerate(item["steps"], 1):
            lines.append(f"{index}. {cell(step)}")
        if item.get("hypotheses"):
            lines.append("\n**Competing hypotheses:**")
            for hyp in item["hypotheses"]:
                lines.append(f"- {cell(hyp)}")
        if item.get("rationale"):
            lines.append(f"\n**Subagent rationale:** {cell(item['rationale'])}")
        if item.get("model_review"):
            lines.append(f"\n**Advisory model review:** {cell(item['model_review'])} "
                         f"(suggested {cell(item.get('model_suggested_verdict', 'UNKNOWN'))}; not authoritative)")
        for key in ("expected", "observed", "impact", "calculation", "suggested_fix"):
            val = str(item.get(key, "") or "").strip()
            if val:
                lines.append(f"\n**{key.replace('_', ' ').capitalize()}:** {cell(val)}")
    for key, heading in (("intermittent", "Intermittent"), ("retracted", "Retracted and not reproduced")):
        lines.extend(["", "## " + heading, ""])
        for item in report[key]:
            lines.append(f"- {cell(item.get('finding') or item['root_cause_key'])} — {cell(item.get('reason', ''))}")
        if not report[key]:
            lines.append("None.")
    for key, heading in (("metrics", "Metrics"), ("calibration", "Calibration"),
                         ("coverage_and_limits", "Coverage and limits"), ("ai_reasoning", "AI reasoning")):
        lines.extend(["", "## " + heading, ""])
        for name, value in report[key].items():
            label = cell(name.replace("_", " "))
            if name == "scans":
                lines.extend(f"- {cell(scan['route'])} at {cell(scan['viewport'])} — "
                             f"{scan['controls_tried']} of {scan['controls_found']} controls exercised."
                             for scan in value)
                continue
            if isinstance(value, list) and value and isinstance(value[0], dict):
                lines.append(f"- **{label}:**")
                for row in value:
                    lines.append(f"  - {cell(row.get('finding', ''))} — {cell(row.get('reason', ''))}")
                continue
            if isinstance(value, dict):
                if not value:
                    lines.append(f"- **{label}:** none")
                elif "status" in value and "title" in value:
                    ev = ", ".join(value.get("evidence_refs") or []) or "none"
                    lines.append(f"- **{label} ({cell(value['title'])}):** {cell(value['status'])} (evidence: {cell(ev)})")
                else:
                    lines.append(f"- **{label}:**")
                    for sub_k, sub_v in value.items():
                        lines.append(f"  - **{cell(str(sub_k).replace('_', ' '))}:** {cell(sub_v)}")
                continue
            lines.append(f"- **{label}:** {cell(value)}")
    lines.extend(["", "Precision does not measure recall.", "", "## LEARNED_RULES", ""])
    lines.extend("- " + cell(rule) for rule in report["learned_rules"])
    md_text, _ = scrub_evidence_text("\n".join(lines) + "\n", base_dir=run_dir)
    if "md" in formats:
        atomic_write_text(run_dir / "REPORT.md", md_text, prefix=".report_")
    atomic_write_json(run_dir / "report.json", report, ensure_ascii=False, indent=2, prefix=".report_")
    engine, error = _export_pdf(run_dir, formats, md_text, [], vault, True, refs)
    return {"run_dir": str(run_dir), "report_md": str(run_dir / "REPORT.md") if "md" in formats else "",
            "report_json": str(run_dir / "report.json"), "report_pdf": str(run_dir / "REPORT.pdf") if "pdf" in formats else "",
            "pdf_engine": engine, "pdf_error": error, "confirmed_count": len(findings)}
