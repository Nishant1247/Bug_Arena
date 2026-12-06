"""PrecisionRun persisted ledger & multi-viewport verification state machine."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from urllib.parse import urldefrag, urljoin, urlsplit

import httpx

from bugarena.core.atomic_io import atomic_write_json
from bugarena.inspect.precision_brain import PrecisionBrain
from bugarena.inspect.precision_gate import (
    LearnedRulesStore,
    PrecisionQualityGate,
    PrecisionVerifier,
)
from bugarena.inspect.precision_models import (
    CALIBRATION_CHECKS,
    SEED_ROUTES,
    VIEWPORTS,
    PrecisionProfile,
    SubagentPacket,
    matches_known_false_positive,
)


class PrecisionRun:
    """Local audit ledger. One committed iteration inspects one route at all three viewports."""

    def __init__(self, session, profile, cap, observe: Callable[..., Awaitable[dict]], vault, sync):
        self.session = session
        self.profile = PrecisionProfile(profile)
        self.observe = observe
        self.vault = vault
        self.sync = sync
        self.path = Path(session["run_dir"]) / "precision_ledger.json"
        if self.path.is_file():
            self.state = json.loads(self.path.read_text(encoding="utf-8"))
            if (self.state["profile"], self.state["max_iterations"]) != (self.profile.value, cap):
                raise ValueError("Precision profile and iteration cap must match the active run.")
            self.brain = PrecisionBrain(
                enabled=bool(self.state.get("brain_enabled", False)),
                model=str(self.state.get("brain_model", "")),
            )
            return
        self.brain = PrecisionBrain.from_environment()
        self.state = {
            "run_id": session["run_id"], "profile": self.profile.value, "max_iterations": cap,
            "brain_enabled": self.brain.enabled, "brain_model": self.brain.model, "brain_plans": {},
            "iteration": 0, "remote_run_id": "", "queue": [], "visited": [], "attempted": [],
            "repeat": False, "interactive": {}, "repeat_new": False, "scans": [], "entries": {},
            "packets": [], "rules": list(LearnedRulesStore.SEEDED_RULES), "limits": [],
            "calibration": {x["id"]: {**x, "status": "not tested", "evidence_refs": []} for x in CALIBRATION_CHECKS},
            "completed": False, "stop_reason": "", "gate_history": [],
        }
        target = session["policy"].site_url
        for link in (target, *(urljoin(target, route) for route in SEED_ROUTES)):
            self.enqueue(link)

    def enqueue(self, url):
        policy = self.session["policy"]
        url = urldefrag(urljoin(policy.site_url, url)).url
        try:
            policy.assert_action_allowed("navigate", target_url=url)
            parts = urlsplit(url)
            if parts.netloc.lower() != urlsplit(policy.site_url).netloc.lower():
                return
            path = parts.path or "/"
            url = parts._replace(path=path).geturl()
            if not any(path == base.rstrip("/") or path.startswith(base.rstrip("/") + "/")
                       for base in self.session.get("scope_paths", ["/"])):
                return
        except (ValueError, PermissionError):
            return
        if url not in self.state["queue"] and url not in self.state["attempted"]:
            self.state["queue"].append(url)

    def save(self):
        atomic_write_json(
            self.path,
            self.state,
            indent=None,
            ensure_ascii=False,
            allow_nan=False,
            prefix=".precision_",
        )

    def retract_claim(self, claim_id: str, *, reason: str, by_agent: str = "self") -> dict[str, Any]:
        """Retract a precision-ledger entry by root_cause_key, record a /learn rule, and persist atomically."""
        entries = self.state.get("entries", {})
        if claim_id not in entries:
            raise KeyError(f"Precision claim '{claim_id}' not found.")
        locations = entries[claim_id].get("locations", {})
        if not locations:
            raise KeyError(f"Precision claim '{claim_id}' has no recorded locations.")
        if all(row.get("decision", {}).get("status") == "RETRACTED" for row in locations.values()):
            raise ValueError(f"Precision claim '{claim_id}' is already RETRACTED.")
        for row in locations.values():
            row["decision"] = {"status": "RETRACTED", "reason": reason, "retracted_by": by_agent}
        rule = {
            "pattern": claim_id,
            "not_a_bug": reason,
            "how_to_recognize": f"Retracted by {by_agent}: {reason}",
        }
        if rule not in self.state["rules"]:
            self.state["rules"].append(rule)
        LearnedRulesStore(Path(self.session["run_dir"]) / "learned_rules.json").add_rule(
            pattern=rule["pattern"],
            not_a_bug=rule["not_a_bug"],
            how_to_recognize=rule["how_to_recognize"],
        )
        if self.sync is not None:
            self.sync.save_rules(self.state["rules"])
            self.sync.status({"root_cause_key": claim_id, "status": "RETRACTED", "reason": reason, "retracted_by": by_agent})
        self.save()
        return {
            "claim_id": claim_id,
            "status": "RETRACTED",
            "reason": reason,
            "retracted_by": by_agent,
            "affected_locations": list(locations.keys()),
        }

    def limit(self, msg):
        if msg and msg not in self.state["limits"]:
            self.state["limits"].append(msg)

    async def capture(self, url, viewport, *, calibrate=False):
        data = await self.observe(url=url, viewport=viewport, calibrate=calibrate)
        if self.sync.remote_run_id and not self.sync.limit:
            for ref in data.get("evidence_refs", []):
                entry = self.vault.get(ref)
                if not entry:
                    continue
                payload = {"evidence_id": ref, "route": url, "viewport": viewport, "sha256": entry.sha256}
                if entry.rel_path.lower().endswith(".png"):
                    payload["screenshot"] = (self.vault.run_dir / entry.rel_path).read_bytes()
                else:
                    payload["log"] = self.vault.read_artifact_text(ref)
                await asyncio.to_thread(self.sync.evidence, payload)
        return data

    def packets(self, data, url, viewport):
        """A packet must point to a screenshot and a finding-specific telemetry record."""
        refs = data.get("evidence_refs") or []
        if not refs:
            return {}
        image = self.vault.get(refs[0])
        if not image or not image.rel_path.lower().endswith(".png"):
            self.limit(f"{url} at {viewport}: screenshot unavailable")
            return {}
        packets = {}
        for finding in data.get("findings", []):
            raw = finding.get("subagent_packet")
            if not raw:
                continue
            pkt = SubagentPacket.model_validate(raw)
            telemetry = [ref for ref in pkt.evidence_refs if (entry := self.vault.get(ref))
                         and not entry.rel_path.lower().endswith((".png", ".jpg", ".jpeg"))]
            if not telemetry or not pkt.steps or not pkt.expected.strip() or not pkt.observed.strip():
                continue
            fp, _ = matches_known_false_positive(pkt.observation)
            verdict = "DISCARD" if fp else pkt.verdict
            pkt = pkt.model_copy(update={"route": url, "viewport": viewport, "verdict": verdict,
                                         "evidence_refs": tuple(dict.fromkeys([refs[0], *pkt.evidence_refs]))})
            packets[pkt.root_cause_key] = (pkt, finding)
        return packets

    async def verify(self, url, viewport, candidates):
        """The clean browser worker sees only the route and viewport, never the finder's packets."""
        if self.profile == PrecisionProfile.MINIMAL:
            return {key: {"status": "LOGGED", "reason": "Log-only profile"} for key in candidates}
        trials = {key: [] for key in candidates}
        confirmations = {}
        refutations = {}
        for _ in range(self.profile.required_repro_count):
            try:
                clean = await self.capture(url, viewport)
            except (OSError, ValueError, RuntimeError, httpx.HTTPError) as exc:
                self.limit(f"{url} at {viewport}: verifier could not complete ({type(exc).__name__})")
                return {key: {"status": "NOT_TESTED", "reason": "Verification interrupted"} for key in candidates}
            if not clean.get("evidence_refs"):
                return {key: {"status": "NOT_TESTED", "reason": "Clean replay has no capture"} for key in candidates}
            observed = self.packets(clean, url, viewport)
            for key in candidates:
                match = observed.get(key)
                ok = bool(match and match[0].verdict == "LEAD")
                trials[key].append((ok, match[0].evidence_refs[0] if ok else ""))
                if not ok:
                    continue
                for check in clean.get("independent_checks", []):
                    ref = check.get("evidence_ref")
                    if (check.get("root_cause_key") == key and check.get("method") and check.get("observed")
                            and ref and ref not in match[0].evidence_refs and self.vault.get(ref)):
                        if check.get("confirmed", True):
                            confirmations[key] = check
                        else:
                            refutations[key] = check
        decisions = {}
        verifier = PrecisionVerifier(self.profile)
        for key, pkt in candidates.items():
            secondary = confirmations.get(key, {})
            if any(ok for ok, _ in trials[key]) and not secondary and key not in refutations:
                decisions[key] = {"status": "NOT_TESTED", "reason": "Independent measurement unavailable"}
                continue
            if key in refutations:
                secondary = {}
            attempts = iter(trials[key])
            contrary_info = refutations.get(key, {})
            outcome = verifier.verify_candidate(
                verifier.strip_finder_context(pkt),
                repro_fn=lambda _, it=attempts: next(it),
                g1_confirm_fn=lambda _, check=secondary, contrary=contrary_info: (
                    bool(check), (check or contrary).get("observed", "")
                ),
            )
            if secondary:
                outcome["independent_check"] = secondary
            decisions[key] = outcome
        return decisions

    async def record_verdict(self, key, location, pkt, decision):
        row = self.state["entries"][key]["locations"][location]
        old = row.get("decision", {})
        row["decision"] = decision
        if decision["status"] == "RETRACTED" and old.get("status") != "RETRACTED":
            rule = {"pattern": key, "not_a_bug": decision["reason"],
                    "how_to_recognize": f"Apply the clean replay and independent check at {location}."}
            if rule not in self.state["rules"]:
                self.state["rules"].append(rule)
                await asyncio.to_thread(self.sync.save_rules, self.state["rules"])
        await asyncio.to_thread(self.sync.status, {"root_cause_key": key, "location": location, **decision})

    async def inspect(self, url, viewport, *, calibrate):
        st = self.state
        try:
            data = await self.capture(url, viewport, calibrate=calibrate)
        except (OSError, RuntimeError, ValueError, httpx.HTTPError) as exc:
            self.limit(f"{url} at {viewport}: not tested ({type(exc).__name__})")
            return
        for msg in data.get("not_tested", []):
            self.limit(f"{url} at {viewport}: {msg}")
        for key, result in data.get("calibration", {}).items():
            if (key in st["calibration"] and isinstance(result, dict) and
                    (result.get("evidence_refs") or st["calibration"][key]["status"] == "not tested")):
                st["calibration"][key].update(result)
        for link in data.get("links", []):
            self.enqueue(link)
        found = int(data.get("controls_found") or 0)
        st["interactive"][url] = max(st["interactive"].get(url, 0), found)
        st["scans"].append({"route": url, "viewport": viewport, "controls_found": found,
                            "controls_tried": int(data.get("controls_tried") or 0),
                            "evidence_refs": data.get("evidence_refs", [])})
        if url not in st["visited"]:
            st["visited"].append(url)
        candidates = {}
        loc = f"{url} ({viewport})"
        discovered = self.packets(data, url, viewport)
        reviews = await self.brain.review([pkt for pkt, _ in discovered.values()])
        if self.brain.enabled and discovered:
            if not reviews:
                self.limit(f"{url} at {viewport}: advisory model review unavailable; deterministic checks continued.")
            elif len(reviews) < len(discovered):
                self.limit(f"{url} at {viewport}: advisory review covered {len(reviews)} of {len(discovered)} candidate packets.")
            if len(discovered) > 12:
                self.limit(f"{url} at {viewport}: model review cap is 12 of {len(discovered)} candidate packets.")
        for key, (pkt, finding) in discovered.items():
            review = reviews.get(key)
            if review:
                pkt = pkt.model_copy(update={
                    "model_review": review["review"],
                    "model_suggested_verdict": review["suggested_verdict"],
                })
            packet = pkt.model_dump(mode="json")
            st["packets"].append(packet)
            await asyncio.to_thread(self.sync.candidate, packet)
            if pkt.verdict == "DISCARD":
                continue
            if key not in st["entries"]:
                st["repeat_new"] = True
            item = st["entries"].setdefault(key, {"locations": {}})
            if loc in item["locations"]:
                continue
            item["locations"][loc] = {"packet": packet, "finding": finding.get("title") or pkt.observation,
                                      "fix": finding.get("fix_guidance") or pkt.suggested_fix,
                                      "severity": finding.get("severity", "Low")}
            candidates[key] = pkt
        if candidates:
            for key, decision in (await self.verify(url, viewport, candidates)).items():
                await self.record_verdict(key, loc, candidates[key], decision)

    def summarize(self):
        st = self.state
        groups = {"CONFIRMED": [], "INTERMITTENT": [], "RETRACTED": [], "LOGGED": [], "NOT_TESTED": []}
        confirmed_packets = []
        retracted_causes = 0
        for key, item in st["entries"].items():
            outcomes = {row.get("decision", {}).get("status") for row in item["locations"].values()}
            if "RETRACTED" in outcomes and not outcomes.intersection({"CONFIRMED", "INTERMITTENT"}):
                retracted_causes += 1
            for status, group in groups.items():
                matches = [(loc, row) for loc, row in item["locations"].items()
                           if row.get("decision", {}).get("status") == status]
                if not matches:
                    continue
                row = matches[0][1]
                pkt = SubagentPacket.model_validate(row["packet"])
                refs = []
                for _, match in matches:
                    decision = match["decision"]
                    refs.extend(match["packet"]["evidence_refs"])
                    refs.extend(decision.get("extra_refs", []))
                    if decision.get("independent_check"):
                        refs.append(decision["independent_check"]["evidence_ref"])
                priority = "Low" if pkt.is_hardening_gap else (row["severity"] if row["severity"] in ("Low", "Medium", "High") else "Low")
                group.append({"root_cause_key": key, "priority": priority if status == "CONFIRMED" else "Low",
                              "finding": row["finding"], "impact": pkt.impact, "steps": list(pkt.steps),
                              "expected": pkt.expected, "observed": pkt.observed,
                              "hypotheses": list(pkt.hypotheses), "rationale": pkt.rationale,
                              "model_review": pkt.model_review,
                              "model_suggested_verdict": pkt.model_suggested_verdict,
                              "evidence_refs": list(dict.fromkeys(refs)), "calculation": pkt.calculation,
                              "affected_locations": [loc for loc, _ in matches], "suggested_fix": row["fix"],
                              "reason": row["decision"].get("reason", row["decision"].get("reproductions", ""))})
                if status == "CONFIRMED":
                    confirmed_packets.append(pkt)
        findings = groups["CONFIRMED"]
        findings.sort(key=lambda row: ("High", "Medium", "Low").index(row["priority"]))
        gate = PrecisionQualityGate().evaluate(confirmed=confirmed_packets, retracted_count=retracted_causes)
        if st["completed"]:
            integrity = self.vault.verify_chain()
            if not integrity["valid"]:
                gate["passed"] = False
                gate["errors"].append("Evidence vault integrity check failed.")
        tried = sum(r["controls_tried"] for r in st["scans"])
        found = sum(r["controls_found"] for r in st["scans"])
        not_tested = [*st["limits"], "Authentication, checkout, backend and browsers other than Chrome."]
        if not st.get("brain_enabled"):
            not_tested.append("Advisory model reasoning was not enabled; deterministic evidence and verification still ran.")
        limits = {"not_tested": not_tested,
                  "unvisited_routes": [url for url in dict.fromkeys(st["attempted"] + st["queue"]) if url not in st["visited"]],
                  "scans": st["scans"], "verifier_not_tested": groups["NOT_TESTED"],
                  "logged_only": groups["LOGGED"], "precision_note": "Precision does not measure recall."}
        calibration_status = {k: str(v["status"]).lower() for k, v in st["calibration"].items()}
        if any(calibration_status[k] in ("fail", "failed", "mismatch", "not reproduced") for k in ("C1", "C2", "C3", "C4")):
            limits["calibration_warning"] = "Calibration differed from fixture expectations. Check the harness and environment."
        metrics = {"calibration": calibration_status, "unique_confirmed": len(findings), "affected_locations": sum(len(f["affected_locations"]) for f in findings),
                   "retracted": retracted_causes, "precision": gate["arithmetic"],
                   "controls_tried": tried, "controls_found": found,
                   "interaction_coverage_pct": round(100 * tried / found, 2) if found else None}
        report = {"findings": findings, "intermittent": groups["INTERMITTENT"], "retracted": groups["RETRACTED"],
                  "metrics": metrics, "calibration": st["calibration"], "coverage_and_limits": limits,
                  "ai_reasoning": {"enabled": bool(st.get("brain_enabled")), "model": st.get("brain_model", ""),
                                   "authority": "advisory only; deterministic verifier controls all verdicts",
                                   "route_plans": st.get("brain_plans", {})},
                  "learned_rules": [" -> ".join(rule[k] for k in ("pattern", "not_a_bug", "how_to_recognize"))
                                    for rule in st["rules"]]}
        return {"run_id": st["run_id"], "iteration": st["iteration"], "profile": st["profile"],
                "max_iterations": st["max_iterations"], "route": st.get("route"), "routes_left": len(st["queue"]),
                "candidates": len(st["entries"]), "confirmed": len(findings), "retracted": retracted_causes,
                "completed": st["completed"], "stop_reason": st["stop_reason"], "quality_gate": gate,
                "coverage_and_limits": limits, "report": report if st["completed"] and gate["passed"] else None}

    async def advance(self):
        st = self.state
        if st["completed"]:
            return self.summarize()
        if not st["iteration"]:
            remote_rules = await asyncio.to_thread(self.sync.start)
            st["remote_run_id"] = self.sync.remote_run_id
            seen = {r["pattern"] for r in st["rules"]}
            for rule in remote_rules:
                if (isinstance(rule, dict) and all(isinstance(rule.get(k), str) and rule[k].strip()
                        for k in ("pattern", "not_a_bug", "how_to_recognize")) and rule["pattern"] not in seen):
                    st["rules"].append({k: rule[k][:1000] for k in ("pattern", "not_a_bug", "how_to_recognize")})
                    seen.add(rule["pattern"])
            self.save()
        if st["queue"]:
            route = st["queue"].pop(0)
            st["route"] = route
            st["iteration"] += 1
            if route not in st["attempted"]:
                st["attempted"].append(route)
            if self.brain.enabled:
                plans = await self.brain.think(route)
                if plans:
                    st.setdefault("brain_plans", {})[route] = plans
                else:
                    self.limit(f"{route}: advisory model planning unavailable; fixed safe probes continued.")
            for vp in VIEWPORTS:
                await self.inspect(route, vp, calibrate=st["iteration"] == 1 and vp == VIEWPORTS[0])
        allowed_pages = self.session["policy"].max_pages
        if st["iteration"] >= st["max_iterations"]:
            st["stop_reason"] = "Iteration cap reached"
        elif len(st["attempted"]) >= allowed_pages and any(u not in st["attempted"] for u in st["queue"]):
            st["stop_reason"] = "Session page limit reached"
        elif not st["queue"]:
            if st["visited"] and (not st["repeat"] or st["repeat_new"]):
                st["queue"] = sorted(st["visited"], key=lambda u: -st["interactive"].get(u, 0))[:3]
                st["repeat"] = True
                st["repeat_new"] = False
            else:
                st["stop_reason"] = "Coverage pass complete" if st["visited"] else "No tested routes"
        st["completed"] = bool(st["stop_reason"])
        self.limit(self.sync.limit)
        summary = self.summarize()
        if st["iteration"] % 5 == 0 or st["completed"]:
            gate = summary["quality_gate"]
            if gate["reverify_required"]:
                for key, item in st["entries"].items():
                    for loc, row in item["locations"].items():
                        if row.get("decision", {}).get("status") == "CONFIRMED":
                            pkt = SubagentPacket.model_validate(row["packet"])
                            res = await self.verify(pkt.route, pkt.viewport, {key: pkt})
                            await self.record_verdict(key, loc, pkt, res[key])
            st["gate_history"].append({"iteration": st["iteration"], "before_replay": gate})
        if st["completed"] and self.sync.remote_run_id:
            await asyncio.to_thread(self.sync.ledger)
        self.limit(self.sync.limit)
        self.save()
        return self.summarize()
