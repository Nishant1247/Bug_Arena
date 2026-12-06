"""Optional control-plane sync for precision audits without cross-layer vault imports."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import zlib
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from bugarena.core.redaction import redact_sensitive_value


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

    def _strip_token_and_urls(self, value: Any) -> Any:
        if isinstance(value, Mapping):
            return {
                self._strip_token_and_urls(str(k)): self._strip_token_and_urls(v)
                for k, v in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [self._strip_token_and_urls(item) for item in value]
        if isinstance(value, str):
            text = value.replace(self._token, "[REDACTED]") if self._token else value
            return re.sub(r"""https?://[^\s<>"']+""", self._public_url, text, flags=re.IGNORECASE)
        return value

    def _clean(self, value: Any) -> Any:
        stripped = self._strip_token_and_urls(value)
        return redact_sensitive_value(
            stripped,
            key_pattern=self._sensitive,
            pattern_replacement="[REDACTED]",
            scrub_keys=True,
            redact_empty=True,
        )

    def _request(self, method: str, path: str, data: Any = None, *, screenshot: bytes = b"") -> Any:
        if self.limit:
            return None
        body = self._clean(data)
        if screenshot:
            if body is None:
                body = {}
            elif not isinstance(body, dict):
                raise TypeError("screenshot requires dict or None request data")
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
