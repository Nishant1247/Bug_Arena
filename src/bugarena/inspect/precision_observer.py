"""Precision QA isolated route observer and guarded public-GET transport."""

from __future__ import annotations

import asyncio
import base64
import json
import re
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
    collect_console_and_issues,
    collect_content_consistency,
    collect_elements,
    collect_network_and_security,
    collect_performance_rendering_sensors,
    enable_base_domains,
    exercise_precision_controls,
)
from bugarena.truth.vault import EvidenceVault

_ACTION_PATH = re.compile(
    r"(?:^|[/_.-])(?:logout|signout|unsubscribe|delete|remove|checkout|purchase|buy|"
    r"download|payment|submit|signup|register|reset|confirm|activate|redeem)(?:$|[/_.-])",
    re.IGNORECASE,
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
                "(()=>{const d=document.getElementById(" + overlay_id + "),e=document.activeElement;"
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
