"""Site inspection orchestrator, annotated screenshot capture, and cross-browser diff."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import re
from collections.abc import Callable
from itertools import pairwise
from typing import Any
from urllib.parse import unquote, urldefrag, urljoin, urlsplit
from urllib.robotparser import RobotFileParser
from xml.etree import ElementTree

import httpx

from bugarena.browser.cdp import CDPError
from bugarena.browser.cursor import AccessPolicy, AuthorizationError, BrowserCursor
from bugarena.inspect.collectors import (
    _packet_dict,
    collect_application,
    collect_console_and_issues,
    collect_content_consistency,
    collect_elements,
    collect_interaction_and_memory,
    collect_keyboard_a11y,
    collect_network_and_security,
    collect_performance_rendering_sensors,
    collect_robots_and_sitemap,
    collect_sources,
    compute_lighthouse_style_scores,
    enable_base_domains,
    exercise_precision_controls,
)
from bugarena.inspect.matrix import ALL_PANELS, InspectCoverageMatrix
from bugarena.truth.transcript import TranscriptLogger
from bugarena.truth.vault import EvidenceVault
from bugarena.watch.control import ControlState, RunController
from bugarena.watch.events import RunEventBus
from bugarena.watch.plan import PlanStep, RunPlanManager, StepState
from bugarena.watch.screencast import is_blank_frame
from bugarena.watch.windows import is_window_minimized


class _StopRunSignal(Exception):
    """Internal control-flow signal raised when Watch Mode RunController stops mid-run."""


_ACTION_PATH = re.compile(
    r"(?:^|[/_.-])(?:logout|signout|unsubscribe|delete|remove|checkout|purchase|buy|"
    r"download|payment|submit|signup|register|reset|confirm|activate|redeem)(?:$|[/_.-])", re.IGNORECASE,
)
_PRECISION_VIEWPORTS = {"1440x900": (1440, 900), "768x1024": (768, 1024), "390x900": (390, 900)}


def _precision_url_allowed(policy: AccessPolicy, url: str, paths: tuple[str, ...]) -> bool:
    try:
        policy.assert_action_allowed("navigate", target_url=url)
        parts = urlsplit(url)
        path = unquote(parts.path or "/")
        return (
            parts.hostname == urlsplit(policy.allowed_origin).hostname
            and not parts.query and not parts.fragment and not parts.username and not parts.password
            and not any(c in path for c in ("\\", "%", ";", "\x00", "?"))
            and not any(segment in (".", "..") for segment in path.split("/"))
            and not _ACTION_PATH.search(path)
            and any(p == "/" or path == p.rstrip("/") or path.startswith(p.rstrip("/") + "/") for p in paths if p)
        )
    except (ValueError, AuthorizationError):
        return False


class _PrecisionTransport:
    """Serve Chrome only public documents and static assets approved by the audit policy."""

    def __init__(self, client: httpx.AsyncClient, policy: AccessPolicy, url: str, paths: tuple[str, ...]):
        self.client = client
        self.policy = policy
        self.url = url
        self.paths = paths
        self.robots = RobotFileParser()
        self.blocked: set[str] = set()
        self.lock = asyncio.Lock()
        self.next_request = 0.0
        self.document_requests = 0
        self.navigating = True
        self.document_served = False
        self.document_configuration: dict[str, Any] = {}
        self.failed_images: dict[str, dict[str, Any]] = {}
        self.asset_count = 0
        self.interacting = False

    async def get(self, url: str) -> tuple[int, httpx.Headers, bytes]:
        # Never forward browser headers, cookies or credentials, including Set-Cookie
        # values an earlier response may have added to the httpx client's cookie jar.
        async with self.lock:
            loop = asyncio.get_running_loop()
            await asyncio.sleep(max(0.0, self.next_request - loop.time()))
            self.next_request = loop.time() + 1.0 / self.policy.max_rps
        request = httpx.Request("GET", url, headers={"User-Agent": "BugArena-QA", "Accept-Encoding": "identity"})
        res = await self.client.send(request, stream=True, follow_redirects=False)
        try:
            buf = bytearray()
            async for chunk in res.aiter_raw():
                buf.extend(chunk)
                if len(buf) > 8 * 1024 * 1024:
                    raise ValueError("Resource exceeded audit capture limit")
            return res.status_code, res.headers, bytes(buf)
        finally:
            await res.aclose()

    async def load_robots(self) -> None:
        if not self.policy.respect_robots_txt:
            self.robots.allow_all = True
            return
        status, headers, data = await self.get(urljoin(self.policy.allowed_origin, "/robots.txt"))
        if status in (404, 410):
            self.robots.allow_all = True
        elif status == 200 and headers.get("content-encoding", "identity") == "identity":
            self.robots.parse(data.decode("utf-8", errors="replace").splitlines())
        else:
            raise AuthorizationError("Could not establish robots.txt permissions for precision audit")

    def allows(self, url: str) -> bool:
        return _precision_url_allowed(self.policy, url, self.paths) and self.robots.can_fetch("BugArena-QA", url)

    async def fulfill(self, cdp: Any, event: dict[str, Any]) -> None:
        rid = event["requestId"]
        request = event["request"]
        url = request["url"]
        kind = event.get("resourceType")
        # BrowserCursor may retry Page.navigate once after an initial ERR_ABORTED.
        is_doc = kind == "Document" and url == self.url and self.navigating and self.document_requests < 2
        is_asset = kind in {"Image", "Stylesheet", "Script", "Font", "Media"} and bool(
            re.search(r"\.(?:png|jpe?g|svg|gif|webp|avif|ico|css|m?js|woff2?|ttf|mp[34]|webm)$", url, re.IGNORECASE)
        )
        if (self.interacting or request["method"] != "GET" or request.get("hasPostData") or request.get("postData")
                or not (is_doc or is_asset) or not self.allows(url) or self.asset_count >= 125):
            self.blocked.add(f"{request['method']} {kind} blocked by read-only scope")
            await cdp.send("Fetch.failRequest", {"requestId": rid, "errorReason": "BlockedByClient"})
            return
        self.document_requests += int(is_doc)
        self.asset_count += int(is_asset)
        try:
            status, headers, data = await self.get(url)
            if kind == "Image" and status >= 400:
                self.failed_images[url] = {"method": "GET", "url": url, "status": status,
                                           "content_type": headers.get("content-type", "")}
            if 300 <= status < 400 or "attachment" in headers.get("content-disposition", "").lower():
                raise ValueError("Redirect or download blocked")
            clean_headers = [{"name": k, "value": v} for k, v in headers.multi_items()
                             if k.lower() not in {"connection", "transfer-encoding", "alt-svc", "set-cookie",
                                                  "report-to", "nel", "link", "refresh", "speculation-rules"}]
            await cdp.send("Fetch.fulfillRequest", {"requestId": rid, "responseCode": status,
                           "responseHeaders": clean_headers, "body": base64.b64encode(data).decode("ascii")})
            if is_doc:
                names = ("content-security-policy", "x-frame-options", "referrer-policy",
                         "strict-transport-security", "x-content-type-options")
                cookies = []
                for cookie in headers.get_list("set-cookie"):
                    attributes = {part.partition("=")[0].strip().lower() for part in cookie.split(";")[1:]}
                    cookies.append({flag: flag in attributes for flag in ("secure", "httponly", "samesite")})
                self.document_configuration = {
                    "headers_present": {name: bool(headers.get(name)) for name in names},
                    "cookie_attributes": cookies,
                }
                self.document_served = True
        except (ValueError, httpx.HTTPError):
            self.blocked.add(f"{kind} could not be served within the read-only scope")
            await cdp.send("Fetch.failRequest", {"requestId": rid, "errorReason": "BlockedByClient"})


async def observe_precision_route(
    *, executable: str, policy: AccessPolicy, vault: EvidenceVault, url: str, viewport: str,
    check: str = "all", scope_paths: tuple[str, ...] = ("/",), calibrate: bool = False,
) -> dict[str, Any]:
    """Collect one isolated page observation. All remote I/O goes through guarded public GETs."""
    if viewport not in _PRECISION_VIEWPORTS or check not in {"all", *(f"S{i}" for i in range(1, 10))}:
        raise ValueError("Unsupported precision check or viewport")
    if not _precision_url_allowed(policy, url, scope_paths):
        raise AuthorizationError("Route outside the read-only scope")
    # Use the browser's canonical representation, including "/" on a bare origin.
    url = str(httpx.URL(url).copy_with(path=urlsplit(url).path or "/"))
    async with httpx.AsyncClient(trust_env=False, timeout=6.0) as client:
        transport = _PrecisionTransport(client, policy, url, scope_paths)
        await transport.load_robots()
        if not transport.allows(url):
            raise AuthorizationError("Route blocked by robots.txt")
        cursor = await BrowserCursor.launch(browser_name="chrome", executable=executable,
                                            headless=True, mediated_network=True)
        try:
            cdp = cursor.cdp
            assert cdp is not None
            cdp.on_event("Fetch.requestPaused", lambda evt: transport.fulfill(cdp, evt), store=False)
            await cdp.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})
            await cdp.send("Network.setBypassServiceWorker", {"bypass": True})
            await cdp.send("Browser.setDownloadBehavior", {"behavior": "deny"})
            domain_limits = await enable_base_domains(cdp)
            width, height = _PRECISION_VIEWPORTS[viewport]
            await cdp.send("Emulation.setDeviceMetricsOverride", {"width": width, "height": height,
                           "deviceScaleFactor": 1, "mobile": width < 1000})
            await cursor.navigate(url, policy=policy, readiness_timeout=70.0)
            transport.navigating = False
            frame = (await cdp.send("Page.getFrameTree"))["frameTree"]["frame"]
            if not transport.document_served or frame.get("unreachableUrl") or frame.get("url") != url:
                raise RuntimeError("No document response was observed through the guarded transport")
            readiness = await cdp.send("Runtime.evaluate", {
                "expression": """document.readyState==='complete' ? true : new Promise(resolve => {
                    const timer=setTimeout(()=>resolve(false),70000);
                    addEventListener('load',()=>{clearTimeout(timer);resolve(true)}, {once:true});
                })""", "awaitPromise": True, "returnByValue": True,
            }, timeout=72)
            if readiness.get("result", {}).get("value") is not True:
                raise TimeoutError("Document assets did not finish loading.")
            return await _precision_snapshot(cursor, vault, transport, viewport, check, calibrate, domain_limits)
        finally:
            await cursor.close()


async def _precision_snapshot(
    cursor: BrowserCursor, vault: EvidenceVault, transport: _PrecisionTransport, viewport: str,
    check: str, calibrate: bool, domain_limits: list[dict[str, str]],
) -> dict[str, Any]:
    cdp = cursor.cdp
    assert cdp is not None
    url = transport.url
    limits = [item["domain"] + " unavailable" for item in domain_limits]
    refs: list[str] = []
    results: list[dict[str, Any]] = []
    independent: list[dict[str, Any]] = []
    calibration: dict[str, Any] = {}

    async def evaluate(js: str) -> Any:
        result = await cdp.send("Runtime.evaluate", {"expression": js, "returnByValue": True})
        if "exceptionDetails" in result:
            raise CDPError("Precision observation failed in the page")
        return result["result"].get("value")

    def record(data: Any, tool: str) -> str:
        ev = vault.record_artifact(json.dumps(data, ensure_ascii=False), ext=".json",
                                   tool_name=tool, args_summary=url)
        refs.append(ev.evidence_id)
        return ev.evidence_id

    network = collect_network_and_security(cdp, vault, url, "chrome")
    console = collect_console_and_issues(cdp, vault, url, "chrome")
    async def capture() -> str:
        png = await cdp.send("Page.captureScreenshot", {"format": "png"})
        image = vault.record_artifact(base64.b64decode(png["data"], validate=True), ext=".png",
                                      tool_name="cdp.captureScreenshot_raw", args_summary=f"{url} {viewport}",
                                      mime_type="image/png", is_binary=True)
        refs.append(image.evidence_id)
        return image.evidence_id

    page_image = await capture()
    refs.extend([network["evidence_id"], console["evidence_id"]])
    if check in {"all", "S8"}:
        record(transport.document_configuration, "http.document.configuration")
    if check in {"all", "S2"}:
        # Check only failed public image GETs that the user can actually see.
        broken = await evaluate("""
            [...document.images].filter(i => i.complete && !i.naturalWidth &&
                i.getClientRects().length && getComputedStyle(i).visibility === 'visible' &&
                i.getBoundingClientRect().width > 0 && i.getBoundingClientRect().height > 0)
                .map(i => ({url:i.currentSrc, tag:i.tagName, id:i.id, alt:i.alt}))
        """)
        broken_by_url = {node["url"]: node for node in broken}
        for entry in transport.failed_images.values():
            resource = entry["url"]
            if resource not in broken_by_url or not transport.allows(resource):
                continue
            key = "image:http-failure:" + resource
            node = broken_by_url[resource]
            ref = record({"node": node, "response": entry}, "dom.visible_broken_image")
            observed = f"Visible image {resource} returned HTTP {entry['status']} and decoded to zero pixels."
            packet = _packet_dict(agent="network-analyst", url=url, viewport=viewport,
                                  hypotheses=("Asset is missing.", "A transient response interrupted loading."),
                                  observation=observed, calculation="naturalWidth = 0 px",
                                  rationale="The failed GET belongs to a visible image.", evidence_ids=[network["evidence_id"], ref],
                                  root_cause_key=key, impact="Visitors see a broken image in the page.",
                                  steps=(f"Open {url}", f"Inspect image {resource}"), observed=observed,
                                  expected="The visible image loads.", fix="Restore the image or update its URL.")
            network["findings"].append({"title": observed, "subagent_packet": packet, "severity": "Medium"})
            try:
                status, headers, _ = await transport.get(resource)
            except (ValueError, httpx.HTTPError):
                limits.append(f"Independent image request did not complete for {resource}")
                continue
            data = {"url": resource, "status": status, "content_type": headers.get("content-type", "")}
            independent.append({"root_cause_key": key, "method": "Independent same-origin GET",
                                "confirmed": status >= 400, "observed": data,
                                "evidence_ref": record(data, "http.visible_image_recheck")})
    if check in {"all", "S2", "S8"}:
        results.append(network)
    if check in {"all", "S3"}:
        results.append(console)
        warnings = [e.get("entry", {}).get("text", "") for e in cdp.events.get("Log.entryAdded", [])
                    if e.get("entry", {}).get("level") == "warning"]
        record({"warnings": warnings, "exceptions": console["exc_count"]}, "cdp.console_summary")
        if console["findings"]:
            alerts = await evaluate("""
                [...document.querySelectorAll('[role=alert]')].filter(el=>el.getClientRects().length &&
                    getComputedStyle(el).visibility === 'visible')
                    .map(el=>({id:el.id,text:el.innerText.trim().slice(0,300)}))
            """)
            # Only attach user impact when an exact runtime error is displayed
            # to the visitor. Other console messages remain raw telemetry.
            for finding in console["findings"]:
                if finding["panel"] != "Console":
                    continue
                err = json.loads(finding["detail"])
                if err.get("kind") != "exception":
                    continue
                message = err["message"].splitlines()[0].strip()
                alert = next((item for item in alerts if item["id"] and len(message) >= 12 and
                              message in item["text"]), None)
                if not alert:
                    continue
                key = f"console:visible-exception:{urlsplit(url).path}#{alert['id']}:{message}"
                packet = _packet_dict(agent="console-analyst", url=url, viewport=viewport,
                                      hypotheses=("Unhandled page exception.", "Message appears only in DevTools."),
                                      observation=message, calculation="Matching uncaught exception and visible alert = 1 pair",
                                      rationale="The page displays the runtime error text to visitors.",
                                      evidence_ids=[console["evidence_id"]], root_cause_key=key,
                                      impact="Visitors see an internal exception message in the page alert.",
                                      steps=[f"Open {url}", f"Inspect the alert #{alert['id']}"],
                                      expected="The page loads without displaying an internal exception.",
                                      fix="Handle the exception and display an actionable message.")
                finding.update(root_cause_key=key, severity="Medium", subagent_packet=packet)
                independent.append({"root_cause_key": key, "method": "Visible DOM alert",
                                    "observed": alert, "evidence_ref": record(alert, "dom.visible_error")})
            limits.append("Console alerts without an independently observed user impact remain telemetry.")
    if check in {"all", "S4"}:
        dom = await collect_elements(cdp, vault, url, "chrome")
        results.append(dom)
        # Tie AX and DOM to the very same control. A different unnamed node is
        # insufficient evidence for the candidate that DOM flagged.
        missing_ids = {item["id"] for item in dom["data"]["unlabeledInputs"] if item.get("id")}
        generic = next((f for f in dom["findings"] if f["root_cause_key"] == "dom:input-missing-label"), None)
        if generic:
            dom["findings"].remove(generic)
            for field_id in sorted(missing_ids):
                key = f"dom:input-missing-label:{urlsplit(url).path}#{field_id}"
                observation = f"Control #{field_id} has no associated label in the DOM."
                packet = dict(generic["subagent_packet"], root_cause_key=key, observation=observation,
                              observed=observation, calculation="Controls examined for this ID = 1",
                              steps=[f"Open {url}", f"Inspect the accessible name of #{field_id}"],
                              expected=f"Control #{field_id} has an accessible name.")
                dom["findings"].append(dict(generic, root_cause_key=key, title=observation, subagent_packet=packet))
            if any(not item.get("id") for item in dom["data"]["unlabeledInputs"]):
                limits.append("Unnamed controls without stable IDs could not be matched to an accessibility node.")
        ax = await cdp.send("Accessibility.getFullAXTree")
        for node in ax.get("nodes", ()):
            if node.get("ignored") or node.get("role", {}).get("value") not in (
                    "textbox", "combobox", "spinbutton", "checkbox", "radio", "listbox", "searchbox", "slider"):
                continue
            backend = node.get("backendDOMNodeId")
            if not backend:
                continue
            described = (await cdp.send("DOM.describeNode", {"backendNodeId": backend}))["node"]
            attrs = described.get("attributes", [])
            input_id = dict(zip(attrs[::2], attrs[1::2], strict=True)).get("id")
            if input_id not in missing_ids or any(d["id"] == input_id for d in dom["data"]["dupIds"]):
                continue
            name = node.get("name", {}).get("value", "")
            data = {"id": input_id, "role": node["role"]["value"], "accessible_name": name, "backendDOMNodeId": backend}
            ref = record(data, "cdp.accessibility_unnamed_control")
            independent.append({"root_cause_key": f"dom:input-missing-label:{urlsplit(url).path}#{input_id}",
                                "method": "Accessibility.getFullAXTree", "confirmed": not bool(name.strip()),
                                "observed": data, "evidence_ref": ref})
    if check in {"all", "S5", "S9"}:
        perf = await collect_performance_rendering_sensors(cdp, vault, url, "chrome", viewport=viewport)
        results.append(perf)
        metrics = await cdp.send("Page.getLayoutMetrics")
        layout = metrics.get("cssLayoutViewport", {})
        extent = metrics.get("cssContentSize", {})
        if extent.get("width", 0) > layout.get("clientWidth", 0) > 0:
            data = {"content_width": extent["width"], "visible_width": layout["clientWidth"]}
            independent.append({"root_cause_key": f"responsive:overflow:{viewport}",
                                "method": "Page.getLayoutMetrics", "observed": data,
                                "evidence_ref": record(data, "cdp.precision_layout")})
    if check in {"all", "S6"}:
        content = await collect_content_consistency(cdp, vault, url, "chrome", viewport=viewport)
        results.append(content)
        if urlsplit(url).path.rstrip("/") == "/unlimited":
            faq = content["data"].get("lifetime_faq", {})
            calibration["C5"] = {"status": faq.get("status", "not tested"), "observed": content["data"],
                                 "evidence_refs": [page_image, content["evidence_id"]]}
    links = await evaluate("[...document.links].filter(a=>!a.hasAttribute('download')).map(a=>a.href)")
    links = list(dict.fromkeys(urldefrag(link).url for link in links if transport.allows(urldefrag(link).url)))
    if calibrate:
        sitemap_url = urljoin(transport.policy.allowed_origin, "/sitemap.xml")
        if transport.allows(sitemap_url):
            try:
                status, _, xml = await transport.get(sitemap_url)
                if status == 200 and len(xml) <= 1_000_000:
                    # A sitemap is a list of URLs; no DTDs or non-UTF-8 input are needed.
                    source = xml.decode("utf-8-sig")
                    if "<!" not in source and "\x00" not in source:
                        sitemap = ElementTree.fromstring(source)
                        for loc in sitemap.findall("{*}url/{*}loc"):
                            link = (loc.text or "").strip()
                            if transport.allows(link):
                                links.append(link)
                        links = list(dict.fromkeys(links))
                elif status != 404:
                    limits.append(f"Sitemap unavailable (HTTP {status}, {len(xml)} bytes)")
            except (ValueError, httpx.HTTPError, ElementTree.ParseError):
                limits.append("Sitemap could not be read")

        def calibration_result(code: str, status: str, observation: Any, ref: str) -> None:
            calibration[code] = {"status": status, "observed": observation, "evidence_refs": [page_image, ref]}

        calibration_result("C2", "not tested", "External CDN blocked by same-origin policy.", network["evidence_id"])
        trace = urljoin(url, "/cdn-cgi/trace")
        if transport.allows(trace):
            try:
                status, headers, _ = await transport.get(trace)
                data = {"url": trace, "status": status, "content_type": headers.get("content-type", "")}
                calibration_result("C3", "pass" if status == 404 else "fail", data, record(data, "http.calibration"))
            except (ValueError, httpx.HTTPError):
                limits.append("C3 request did not complete")
        header_names = ("content-security-policy", "x-frame-options", "referrer-policy")
        presence = {name: name in network["doc_headers"] for name in header_names}
        calibration_result("C4", "fail" if any(presence.values()) else "pass", presence, network["evidence_id"])
    controls_found = controls_tried = 0
    if check in {"all", "S1", "S7"}:
        transport.interacting = True
        controls_found = int(await evaluate(
            "document.querySelectorAll('a[href],button,input,textarea,select,summary,[role=tab]').length"))
        # Use a visible, already-open dialog or its explicit same-document opener.
        # Never activate submit buttons, arbitrary links or speculative controls.
        scoped = await evaluate("""
            (() => {
              const visible = el => el?.getClientRects().length && getComputedStyle(el).visibility==='visible';
              const dialog = [...document.querySelectorAll('dialog[open],[role=dialog],[aria-modal=true],[id*=overlay]')]
                .find(el=>visible(el) && el.id);
              const opener = [...document.querySelectorAll('button[type=button][aria-controls]')].find(el=>{
                const target=document.getElementById(el.getAttribute('aria-controls'));
                return visible(el) && !el.form && !el.disabled && target && !visible(target) &&
                  (el.getAttribute('aria-haspopup')==='dialog' || /search.*overlay|overlay.*search/i.test(target.id));
              });
              if(dialog) return {id:dialog.id,opened:false};
              if(!opener) return null;
              opener.focus(); opener.click();
              return {id:opener.getAttribute('aria-controls'),openerId:opener.id,opened:true};
            })()""")
        async def capture_action() -> str:
            shot = await capture()
            refs.extend((collect_network_and_security(cdp, vault, url, "chrome")["evidence_id"],
                         collect_console_and_issues(cdp, vault, url, "chrome")["evidence_id"]))
            return shot

        if scoped and scoped.get("opened"):
            controls_tried += 1
            await capture_action()
        if scoped:
            overlay_id = json.dumps(scoped["id"])
            focus_js = (
                "(()=>{const d=document.getElementById("+overlay_id+"),e=document.activeElement;"
                "return {open:!!d?.getClientRects().length,inside:!!d?.contains(e),"
                "role:d?.getAttribute('role')||(d?.tagName==='DIALOG'?'dialog':''),modal:"
                "d?.matches(':modal,[aria-modal=true]'),node:{tag:e?.tagName,id:e?.id}};})()"
            )
            samples = [await evaluate(focus_js)]
            tab_image = page_image
            for _ in range(min(controls_found + 1, 12)):
                if not samples[-1]["open"]:
                    break
                for t in ("keyDown", "keyUp"):
                    await cdp.send("Input.dispatchKeyEvent", {"type": t, "key": "Tab", "code": "Tab",
                                   "windowsVirtualKeyCode": 9, "nativeVirtualKeyCode": 9})
                tab_image = await capture_action()
                samples.append(await evaluate(focus_js))
                if samples[-2]["inside"] and samples[-1]["open"] and not samples[-1]["inside"]:
                    break
            escape_count = sum(a["inside"] and b["open"] and not b["inside"] for a, b in pairwise(samples))
            ref = record(samples, "cdp.keyboard_focus_trace")
            if calibrate:
                reproduced = escape_count and samples[-1]["role"] not in {"dialog", "alertdialog"}
                calibration["C1"] = {"status": "pass" if reproduced else "fail", "observed": {
                    "tested_overlay": scoped["id"], "escaping_stops": escape_count, "role": samples[-1]["role"]},
                    "evidence_refs": [tab_image, ref]}
            if escape_count:
                key = f"keyboard-overlay:{urlsplit(url).path}#{scoped['id']}"
                observed = f"Tab moved focus out of visible overlay {scoped['id']}"
                packet = {
                    "agent": "keyboard-a11y-analyst", "route": urlsplit(url).path or "/", "viewport": viewport,
                    "verdict": "LEAD", "hypotheses": ["Modal focus trap is absent.", "Overlay is nonmodal."],
                    "observation": observed, "calculation": f"escaping transitions = {escape_count}/{len(samples)-1}",
                    "rationale": "Verify modal semantics and inspect the recorded background focus target.",
                    "evidence_refs": [tab_image, ref], "root_cause_key": key, "confidence": 0.75,
                    "impact": "Keyboard users can move focus into controls behind the open overlay.",
                    "steps": [f"Open {scoped['id']}", "Press Tab through the open overlay"],
                    "expected": "Focus stays in a modal until dismissal.", "observed": observed,
                    "affected_locations": [f"{url} ({viewport}) #{scoped['id']}"],
                    "suggested_fix": "Restore focus containment while the modal is open.",
                }
                results.append({"evidence_id": ref, "findings": [{
                    "title": observed, "root_cause_key": key, "subagent_packet": packet,
                    "evidence_refs": [tab_image, ref], "severity": "Medium"}]})
                focus_id = samples[-1]["node"]["id"]
                if focus_id and samples[-1]["modal"]:
                    ax = await cdp.send("Accessibility.getFullAXTree")
                    for node in ax.get("nodes", []):
                        focused = any(prop.get("name") == "focused" and prop.get("value", {}).get("value") is True
                                      for prop in node.get("properties", []))
                        if focused and node.get("backendDOMNodeId"):
                            desc = await cdp.send("DOM.describeNode", {"backendNodeId": node["backendDOMNodeId"]})
                            attrs = desc["node"].get("attributes", [])
                            if dict(zip(attrs[::2], attrs[1::2], strict=True)).get("id") == focus_id:
                                data = {"outside_focused_id": focus_id, "modal": scoped["id"], "ax_role": node["role"]}
                                independent.append({"root_cause_key": key, "method": "AX focused backend node",
                                                    "observed": data, "evidence_ref": record(data, "ax.modal_focus_escape")})
                                break
            if samples[-1]["open"]:
                for event_type in ("keyDown", "keyUp"):
                    await cdp.send("Input.dispatchKeyEvent", {"type": event_type, "key": "Escape", "code": "Escape",
                                                              "windowsVirtualKeyCode": 27})
                await capture_action()
                after_escape = await evaluate(focus_js)
                opener_id = scoped.get("openerId")
                record({"overlay": scoped["id"], "open_after_escape": after_escape["open"],
                        "focus_returned": after_escape["node"]["id"] == opener_id if opener_id else None,
                        "focused_node": after_escape["node"]}, "cdp.keyboard_dismissal")
        if check in {"all", "S7"}:
            exercised = await exercise_precision_controls(cdp, capture_action, record, url, viewport)
            controls_tried += exercised["controls_tried"]
            limits.extend(exercised["not_tested"])
            refs.extend(exercised["evidence_refs"])
            independent.extend(exercised["independent_checks"])
            results.append({"evidence_id": page_image, "findings": exercised["findings"]})
        limits.append("Forms, arbitrary button handlers, linked downloads and unexercised controls")
    findings = []
    for result in results:
        limits.extend(result.get("not_tested", []))
        refs.append(result["evidence_id"])
        for finding in result["findings"]:
            pkt = finding.get("subagent_packet")
            if pkt:
                pkt["evidence_refs"] = list(dict.fromkeys([*pkt["evidence_refs"], page_image]))
                pkt["viewport"] = viewport
                findings.append(finding)
    if cdp.handler_errors:
        raise RuntimeError("Chrome request interception failed")
    if any(kind in message.split() for message in transport.blocked
           for kind in ("Script", "Stylesheet", "Document", "XHR", "Fetch", "Font")):
        # A missing dependency can produce the same artificial defect on every replay.
        independent.clear()
        limits.append("Independent confirmation withheld because a page dependency was blocked.")
    return {"findings": findings, "evidence_refs": list(dict.fromkeys(refs)), "links": links,
            "independent_checks": independent, "calibration": calibration, "not_tested": sorted(set(limits) | transport.blocked),
            "controls_found": controls_found, "controls_tried": controls_tried}


def collect_cross_browser_diff(
    per_browser_results: dict[str, dict[str, Any]],
    vault: EvidenceVault,
    url: str,
) -> dict[str, Any]:
    """Compare findings across granted browsers and flag browser-specific discrepancies."""
    if len(per_browser_results) < 2:
        return {"compared": list(per_browser_results.keys()), "diffs": [], "evidence_id": ""}

    title_sets = {
        b: {f["title"] for f in res.get("findings", [])} for b, res in per_browser_results.items()
    }
    union = set().union(*title_sets.values()) if title_sets else set()
    diffs: list[dict[str, Any]] = []
    for title in sorted(union):
        present_in = [b for b, s in title_sets.items() if title in s]
        absent_in = [b for b, s in title_sets.items() if title not in s]
        if absent_in:
            diffs.append({"finding_title": title, "present_in": present_in, "absent_in": absent_in})

    ev = vault.record_artifact(
        json.dumps({"browsers": list(per_browser_results), "diffs": diffs}, indent=2),
        ext=".json",
        tool_name="inspect.cross_browser_diff",
        args_summary=url,
    )
    findings = [
        {
            "panel": "Cross-browser diff",
            "title": f"Browser discrepancy ({','.join(d['present_in'])} vs {','.join(d['absent_in'])}): {d['finding_title'][:70]}",
            "severity": "Medium",
            "detail": json.dumps(d),
            "evidence_refs": [ev.evidence_id],
            "where_found": {"url": url, "panel": "Cross-browser diff", "selector": "", "script_url": ""},
            "quote_hint": d["finding_title"][:55],
            "fix_guidance": "Normalize browser-specific APIs and CSS layout across Chromium derivatives.",
            "browsers_affected": d["present_in"],
        }
        for d in diffs
    ]
    return {"compared": list(per_browser_results), "diffs": diffs, "findings": findings, "evidence_id": ev.evidence_id}


async def capture_screenshots(
    cursor: BrowserCursor,
    vault: EvidenceVault,
    url: str,
    *,
    annotate_selector: str = "img:not([alt]), #dup-widget, .wide-mobile-break",
    label: str = "BUGARENA",
    shield: Any | None = None,
    require_non_blank: bool = False,
) -> dict[str, Any]:
    """Capture raw PNG screenshot and annotated PNG overlay natively via Chromium CDP."""
    assert cursor.cdp is not None
    vis_state = "unknown" if require_non_blank else "visible"
    try:
        vr = await cursor.cdp.send(
            "Runtime.evaluate",
            {"expression": "document.visibilityState", "returnByValue": True},
        )
        raw_v = (vr or {}).get("result", {}).get("value")
        if raw_v:
            vis_state = str(raw_v)
    except CDPError:
        if require_non_blank:
            vis_state = "unavailable"

    if shield is not None:
        with contextlib.suppress(Exception):
            await shield.remove_for_capture()

    try:
        raw_res = await cursor.cdp.send("Page.captureScreenshot", {"format": "png"})
        raw_bytes = base64.b64decode(raw_res["data"])
        blank_flag = is_blank_frame(raw_bytes)
        if require_non_blank and (vis_state != "visible" or blank_flag):
            raise RuntimeError(
                f"Blocked screenshot capture on non-visible/blank page (visibility={vis_state}, blank={blank_flag})"
            )
        raw_ev = vault.record_artifact(
            raw_bytes,
            ext=".png",
            tool_name="cdp.captureScreenshot_raw",
            args_summary=url,
            mime_type="image/png",
            is_binary=True,
        )

        # Render non-destructive highlight box in Chromium and capture annotated PNG (always cleanup in finally)
        highlight_js = (
            "(() => { const el = document.querySelector(" + json.dumps(annotate_selector) + "); "
            "const box = document.createElement('div'); box.id='__ba_ann_box'; "
            "const r = el ? el.getBoundingClientRect() : {left:12,top:12,width:240,height:36}; "
            "box.style.cssText = `position:fixed;left:${Math.max(4,r.left)}px;top:${Math.max(4,r.top)}px;"
            "width:${Math.max(60,r.width)}px;height:${Math.max(24,r.height)}px;border:3px solid #dc2626;"
            "background:rgba(220,38,38,0.12);z-index:2147483646;pointer-events:none;font:bold 12px monospace;color:#dc2626;`;"
            f"box.textContent = {json.dumps(label)}; document.documentElement.appendChild(box); return true; }})()"
        )
        try:
            with contextlib.suppress(CDPError):
                await cursor.cdp.send("Runtime.evaluate", {"expression": highlight_js})
            ann_res = await cursor.cdp.send("Page.captureScreenshot", {"format": "png"})
        finally:
            with contextlib.suppress(CDPError):
                await cursor.cdp.send("Runtime.evaluate", {"expression": "document.getElementById('__ba_ann_box')?.remove();"})
        ann_bytes = base64.b64decode(ann_res["data"])
        if require_non_blank and is_blank_frame(ann_bytes):
            raise RuntimeError("Blocked annotated screenshot capture on blank frame")
        ann_ev = vault.record_artifact(
            ann_bytes,
            ext=".png",
            tool_name="cdp.captureScreenshot_annotated",
            args_summary=f"{url} ({label})",
            mime_type="image/png",
            is_binary=True,
        )
        return {
            "raw_id": raw_ev.evidence_id,
            "annotated_id": ann_ev.evidence_id,
            "visibility_state": vis_state,
            "is_blank": blank_flag,
        }
    finally:
        if shield is not None:
            with contextlib.suppress(Exception):
                await shield.restore_after_capture()


def _find_plan_step(
    plan: RunPlanManager | None,
    *,
    cursor_name: str,
    panel: str = "",
    action_kind: str = "panel",
) -> PlanStep | None:
    if plan is None:
        return None
    steps = plan.list_steps()
    for s in steps:
        if s.cursor == cursor_name and s.action_kind == action_kind and (not panel or s.panel == panel):
            return s
    if panel:
        for s in steps:
            if s.panel == panel:
                return s
    return None


async def run_full_site_inspection(
    *,
    cursor: BrowserCursor,
    url: str,
    policy: AccessPolicy,
    vault: EvidenceVault,
    transcript: TranscriptLogger,
    panels: str | list[str] = "all",
    write_matrix: bool = True,
    controller: RunController | None = None,
    plan: RunPlanManager | None = None,
    event_bus: RunEventBus | None = None,
    shield: Any | None = None,
    is_minimized_fn: Callable[[], bool] | None = None,
    require_non_blank: bool = False,
    narration_fn: Callable[[str], Any] | None = None,
    current_steps: dict[str, str] | None = None,
    read_only_strict: bool = False,
) -> dict[str, Any]:
    """Run all requested DevTools panels across the target URL, storing evidence only via EvidenceVault."""
    assert cursor.cdp is not None
    if panels == "all":
        selected = set(ALL_PANELS)
    else:
        selected = set(panels)
        unknown = selected - set(ALL_PANELS)
        if unknown:
            raise ValueError(f"Unknown panel(s): {sorted(unknown)}")
    matrix = InspectCoverageMatrix(vault.run_dir)
    all_findings: list[dict[str, Any]] = []
    steps_done = 0
    total_planned = max(1, len(selected))

    async def _minimized_now() -> bool:
        if is_minimized_fn is not None:
            return bool(is_minimized_fn())
        if controller is not None and not getattr(cursor, "headless", True) and cursor.cdp is not None:
            is_min, _reason = await is_window_minimized(cursor.cdp, pid=getattr(cursor, "pid", 0))
            return bool(is_min)
        return False

    async def _gate_step(
        label: str,
        *,
        panel: str = "",
        action_kind: str = "panel",
        paint_dependent: bool = False,
    ) -> tuple[bool, PlanStep | None, str]:
        nonlocal steps_done
        step = _find_plan_step(plan, cursor_name=cursor.cursor_name, panel=panel, action_kind=action_kind)
        if step is not None and step.state == StepState.SKIPPED_BY_USER:
            return False, step, step.skip_reason or "Skipped by user"
        if panel and panel not in selected:
            return False, step, "Excluded by user panel selection"

        if paint_dependent and await _minimized_now():
            if plan is not None and step is not None:
                plan.update_step_state(step.id, StepState.DEFERRED, reason="Window minimized; deferred paint step")
            if event_bus is not None:
                event_bus.emit(
                    "window_minimized",
                    cursor=cursor.cursor_name,
                    panel=panel,
                    step_id=step.id if step else "",
                    message=f"{cursor.cursor_name} minimized during paint-dependent step '{panel or label}'; waiting for restore.",
                )
            for _ in range(120):
                if controller is not None and controller.state == ControlState.STOPPED:
                    raise _StopRunSignal()
                await asyncio.sleep(0.05 if is_minimized_fn is not None else 0.25)
                if not await _minimized_now():
                    break
            else:
                return False, step, "Deferred: window remained minimized/occluded"

        if controller is not None:
            step_id = step.id if step is not None else label
            if not await controller.wait_for_step_permission(cursor.cursor_name, step_id, base_delay_s=0.12):
                raise _StopRunSignal()

        steps_done += 1
        if current_steps is not None:
            current_steps[cursor.cursor_name] = panel or label
        if plan is not None and step is not None:
            plan.update_step_state(step.id, StepState.RUNNING)
        if event_bus is not None and event_bus.should_emit_progress(cursor.cursor_name):
            step_num = min(steps_done, total_planned)
            msg = RunEventBus.format_progress_line(
                cursor.cursor_name, step_num, total_planned, panel or label, url
            )
            event_bus.emit("progress", cursor=cursor.cursor_name, panel=panel, step_id=step.id if step else "", message=msg)
            if narration_fn is not None:
                try:
                    res_n = narration_fn(step_num, total_planned, panel or label, url)
                    if asyncio.iscoroutine(res_n):
                        await res_n
                except Exception as exc:  # noqa: BLE001
                    event_bus.emit(
                        "narration_error",
                        cursor=cursor.cursor_name,
                        panel=panel,
                        message=f"MCP narration callback failed: {exc}",
                    )
        return True, step, ""

    def _finish_step(step: PlanStep | None, state: StepState = StepState.DONE, reason: str = "") -> None:
        if plan is not None and step is not None:
            with contextlib.suppress(KeyError):
                plan.update_step_state(step.id, state, reason=reason)

    screenshots: dict[str, Any] = {}
    src_res: dict[str, Any] = {"source_maps": {}, "source_map_contents": {}}
    lh_scores: dict[str, Any] = {}
    not_tested: list[str] = []
    interaction_coverage_pct = 0.0
    network_failure_rate: dict[str, Any] = {}
    stopped = False

    try:
        ok_nav, nav_step, nav_reason = await _gate_step("navigate", action_kind="navigate", paint_dependent=False)
        if not ok_nav:
            if controller is not None and controller.state == ControlState.STOPPED:
                raise _StopRunSignal()
            for p_name in selected:
                if p_name != "Cross-browser diff":
                    matrix.mark_panel(p_name, covered=False, reason=nav_reason or "Navigation skipped by user", skipped_by_user=True)
            matrix.mark_panel("Cross-browser diff", covered=False, reason="Single browser run; compare in multi-browser orchestrator")
            if write_matrix:
                matrix.write_markdown()
            return {
                "browser": cursor.browser_name,
                "cursor": cursor.cursor_name,
                "url": url,
                "stopped": False,
                "findings": all_findings,
                "source_maps": {},
                "source_map_contents": {},
                "screenshots": {},
                "lighthouse_scores": {},
                "coverage": matrix.summary(),
            }

        meta_res = await collect_robots_and_sitemap(url, vault)
        robots_disallow: tuple[str, ...] = tuple(meta_res.get("robots_disallow", ()))
        domain_failures = await enable_base_domains(cursor.cdp)
        await cursor.navigate(url, policy=policy, robots_disallow=robots_disallow)
        await asyncio.sleep(0.25)

        if await _minimized_now():
            if event_bus is not None:
                event_bus.emit(
                    "window_minimized",
                    cursor=cursor.cursor_name,
                    message=f"{cursor.cursor_name} minimized; deferred initial screenshot capture.",
                )
        else:
            screenshots = await capture_screenshots(
                cursor,
                vault,
                url,
                label=cursor.cursor_name,
                shield=shield,
                require_non_blank=require_non_blank,
            )
        _finish_step(nav_step)
        transcript.log(
            agent="inspect",
            cursor=cursor.cursor_name,
            tool="cdp.navigate_and_snapshot",
            args={"url": url},
            result_bytes=json.dumps({"meta": meta_res["evidence_id"], "domain_failures": domain_failures, **screenshots}),
        )

        # Elements + S1 keyboard a11y + S6 content consistency (paint-dependent)
        run_el, el_step, el_reason = await _gate_step("Elements", panel="Elements", paint_dependent=True)
        elem_data: dict[str, Any] = {}
        if run_el:
            elem_res = await collect_elements(cursor.cdp, vault, url, cursor.browser_name)
            kbd_res = await collect_keyboard_a11y(cursor.cdp, vault, url, cursor.browser_name)
            cnt_res = await collect_content_consistency(cursor.cdp, vault, url, cursor.browser_name)
            elem_data = elem_res["data"]
            el_combined = [*elem_res["findings"], *kbd_res["findings"], *cnt_res["findings"]]
            all_findings.extend(el_combined)
            matrix.mark_panel("Elements", covered=True, evidence_ids=(elem_res["evidence_id"],), findings_count=len(el_combined))
            _finish_step(el_step)
        else:
            matrix.mark_panel(
                "Elements",
                covered=False,
                reason=el_reason,
                skipped_by_user=(el_step is not None and el_step.state == StepState.SKIPPED_BY_USER),
            )

        # Console & Issues panel
        run_con, con_step, con_reason = await _gate_step("Console", panel="Console")
        run_iss, iss_step, iss_reason = await _gate_step("Issues panel", panel="Issues panel")
        if run_con or run_iss:
            con_res = collect_console_and_issues(cursor.cdp, vault, url, cursor.browser_name)
            con_findings = [f for f in con_res["findings"] if f["panel"] == "Console"]
            iss_findings = [f for f in con_res["findings"] if f["panel"] == "Issues panel"]
            if run_con:
                all_findings.extend(con_findings)
                matrix.mark_panel("Console", covered=True, evidence_ids=(con_res["evidence_id"],), findings_count=len(con_findings))
                _finish_step(con_step)
            if run_iss:
                all_findings.extend(iss_findings)
                matrix.mark_panel("Issues panel", covered=True, evidence_ids=(con_res["evidence_id"],), findings_count=len(iss_findings))
                _finish_step(iss_step)
        if not run_con:
            matrix.mark_panel("Console", covered=False, reason=con_reason, skipped_by_user=(con_step is not None and con_step.state == StepState.SKIPPED_BY_USER))
        if not run_iss:
            matrix.mark_panel("Issues panel", covered=False, reason=iss_reason, skipped_by_user=(iss_step is not None and iss_step.state == StepState.SKIPPED_BY_USER))

        # Sources
        run_src, src_step, src_reason = await _gate_step("Sources", panel="Sources")
        if run_src:
            src_res = await collect_sources(cursor.cdp, vault, url, cursor.browser_name)
            all_findings.extend(src_res["findings"])
            matrix.mark_panel("Sources", covered=True, evidence_ids=(src_res["evidence_id"],), findings_count=len(src_res["findings"]))
            _finish_step(src_step)
        else:
            matrix.mark_panel("Sources", covered=False, reason=src_reason, skipped_by_user=(src_step is not None and src_step.state == StepState.SKIPPED_BY_USER))

        # Network & Security
        run_net, net_step, net_reason = await _gate_step("Network", panel="Network")
        run_sec, sec_step, sec_reason = await _gate_step("Security", panel="Security")
        if run_net or run_sec:
            net_res = collect_network_and_security(cursor.cdp, vault, url, cursor.browser_name)
            network_failure_rate = dict(net_res.get("network_failure_rate") or {})
            net_findings = [f for f in net_res["findings"] if f["panel"] == "Network"]
            sec_findings = [f for f in net_res["findings"] if f["panel"] == "Security"]
            if run_net:
                all_findings.extend(net_findings)
                matrix.mark_panel("Network", covered=True, evidence_ids=(net_res["evidence_id"],), findings_count=len(net_findings))
                _finish_step(net_step)
            if run_sec:
                all_findings.extend(sec_findings)
                matrix.mark_panel("Security", covered=True, evidence_ids=(net_res["evidence_id"],), findings_count=len(sec_findings))
                _finish_step(sec_step)
        if not run_net:
            matrix.mark_panel("Network", covered=False, reason=net_reason, skipped_by_user=(net_step is not None and net_step.state == StepState.SKIPPED_BY_USER))
        if not run_sec:
            matrix.mark_panel("Security", covered=False, reason=sec_reason, skipped_by_user=(sec_step is not None and sec_step.state == StepState.SKIPPED_BY_USER))

        # Application
        run_app, app_step, app_reason = await _gate_step("Application", panel="Application")
        if run_app:
            app_res = await collect_application(cursor.cdp, vault, url, cursor.browser_name)
            all_findings.extend(app_res["findings"])
            matrix.mark_panel("Application", covered=True, evidence_ids=(app_res["evidence_id"],), findings_count=len(app_res["findings"]))
            _finish_step(app_step)
        else:
            matrix.mark_panel("Application", covered=False, reason=app_reason, skipped_by_user=(app_step is not None and app_step.state == StepState.SKIPPED_BY_USER))

        # Performance / Rendering / Sensors (paint-dependent)
        run_perf, perf_step, perf_reason = await _gate_step("Performance", panel="Performance", paint_dependent=True)
        run_rend, rend_step, rend_reason = await _gate_step("Rendering and layers", panel="Rendering and layers", paint_dependent=True)
        run_sens, sens_step, sens_reason = await _gate_step("Sensors and emulation", panel="Sensors and emulation", paint_dependent=True)
        if run_perf or run_rend or run_sens:
            prs_res = await collect_performance_rendering_sensors(cursor.cdp, vault, url, cursor.browser_name)
            rend_findings = [f for f in prs_res["findings"] if f["panel"] == "Rendering and layers"]
            sens_findings = [f for f in prs_res["findings"] if f["panel"] == "Sensors and emulation"]
            if run_perf:
                matrix.mark_panel("Performance", covered=True, evidence_ids=(prs_res["evidence_id"],))
                _finish_step(perf_step)
            if run_rend:
                all_findings.extend(rend_findings)
                matrix.mark_panel("Rendering and layers", covered=True, evidence_ids=(prs_res["evidence_id"],), findings_count=len(rend_findings))
                _finish_step(rend_step)
            if run_sens:
                all_findings.extend(sens_findings)
                matrix.mark_panel("Sensors and emulation", covered=True, evidence_ids=(prs_res["evidence_id"],), findings_count=len(sens_findings))
                _finish_step(sens_step)
        if not run_perf:
            matrix.mark_panel("Performance", covered=False, reason=perf_reason, skipped_by_user=(perf_step is not None and perf_step.state == StepState.SKIPPED_BY_USER))
        if not run_rend:
            matrix.mark_panel("Rendering and layers", covered=False, reason=rend_reason, skipped_by_user=(rend_step is not None and rend_step.state == StepState.SKIPPED_BY_USER))
        if not run_sens:
            matrix.mark_panel("Sensors and emulation", covered=False, reason=sens_reason, skipped_by_user=(sens_step is not None and sens_step.state == StepState.SKIPPED_BY_USER))

        # Interaction flows & Memory
        run_int, int_step, int_reason = await _gate_step("Interaction flows", panel="Interaction flows")
        run_mem, mem_step, mem_reason = await _gate_step("Memory", panel="Memory")
        if run_int or run_mem:
            try:
                inter_res = await collect_interaction_and_memory(
                    cursor,
                    vault,
                    policy,
                    url,
                    elem_data.get("links", []),
                    transcript,
                    robots_disallow=robots_disallow,
                    read_only_strict=read_only_strict,
                )
                not_tested.extend(inter_res.get("not_tested") or [])
                interaction_coverage_pct = float(inter_res.get("interaction_coverage_pct", 0.0))
                int_findings = [f for f in inter_res["findings"] if f["panel"] == "Interaction flows"]
                mem_findings = [f for f in inter_res["findings"] if f["panel"] == "Memory"]
                if run_int:
                    all_findings.extend(int_findings)
                    matrix.mark_panel("Interaction flows", covered=True, evidence_ids=(inter_res["evidence_id"],), findings_count=len(int_findings))
                    _finish_step(int_step)
                if run_mem:
                    all_findings.extend(mem_findings)
                    matrix.mark_panel("Memory", covered=True, evidence_ids=(inter_res["evidence_id"],), findings_count=len(mem_findings))
                    _finish_step(mem_step)
            except AuthorizationError as err:
                not_tested.append(f"interaction/memory blocked: {err}")
                if run_int:
                    matrix.mark_panel("Interaction flows", covered=False, reason=str(err))
                if run_mem:
                    matrix.mark_panel("Memory", covered=False, reason="Interaction allocation blocked in passive mode")
        if not run_int:
            matrix.mark_panel("Interaction flows", covered=False, reason=int_reason, skipped_by_user=(int_step is not None and int_step.state == StepState.SKIPPED_BY_USER))
        if not run_mem:
            matrix.mark_panel("Memory", covered=False, reason=mem_reason, skipped_by_user=(mem_step is not None and mem_step.state == StepState.SKIPPED_BY_USER))

        # Lighthouse-style
        run_lh, lh_step, lh_reason = await _gate_step("Lighthouse-style", panel="Lighthouse-style")
        if run_lh:
            lh_res = compute_lighthouse_style_scores(all_findings, vault, url)
            lh_scores = lh_res["scores"]
            matrix.mark_panel("Lighthouse-style", covered=True, evidence_ids=(lh_res["evidence_id"],))
            _finish_step(lh_step)
        else:
            matrix.mark_panel("Lighthouse-style", covered=False, reason=lh_reason, skipped_by_user=(lh_step is not None and lh_step.state == StepState.SKIPPED_BY_USER))
        matrix.mark_panel("Cross-browser diff", covered=False, reason="Single browser run; compare in multi-browser orchestrator")

    except _StopRunSignal:
        stopped = True
        if event_bus is not None:
            event_bus.emit("stopped", cursor=cursor.cursor_name, message=f"{cursor.cursor_name} inspection stopped cleanly.")

    if write_matrix:
        matrix.write_markdown()

    return {
        "browser": cursor.browser_name,
        "cursor": cursor.cursor_name,
        "url": url,
        "stopped": stopped,
        "findings": all_findings,
        "source_maps": src_res["source_maps"],
        "source_map_contents": src_res.get("source_map_contents", {}),
        "screenshots": screenshots,
        "lighthouse_scores": lh_scores,
        "not_tested": not_tested,
        "interaction_coverage_pct": interaction_coverage_pct,
        "network_failure_rate": network_failure_rate,
        "coverage": matrix.summary(),
    }
