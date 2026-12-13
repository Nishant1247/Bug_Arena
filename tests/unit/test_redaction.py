"""Regression coverage for the shared log and tool payload scrubbers."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

import pytest

from bugarena.core.redaction import (
    contains_secret_pattern,
    redact_sensitive_value,
    scrub_evidence_text,
    scrub_sensitive_data,
)
from bugarena.services.payload_redaction import scrub_tool_payload


@pytest.mark.parametrize(
    ("sample", "label"),
    [
        ("ghp_" + "x" * 20, "GITHUB_TOKEN"),
        ("github_pat_" + "x" * 24, "GITHUB_TOKEN"),
        ("glpat-" + "x" * 15, "GITLAB_TOKEN"),
        ("xoxb-" + "x" * 14, "SLACK_TOKEN"),
        ("hf_" + "x" * 16, "HF_TOKEN"),
        ("rk_test_" + "x" * 20, "API_KEY"),
        ("sk-" + "x" * 17, "API_KEY"),
        ("AIza" + "x" * 20, "GEMINI_KEY"),
        ("xai-" + "x" * 20, "XAI_KEY"),
        ("gsk_" + "x" * 48, "GROQ_KEY"),
        ("ASIA" + "0" * 16, "AWS_KEY"),
        ("eyJ" + "a" * 10 + ".eyJ" + "b" * 10 + ".signature", "JWT"),
    ],
)
def test_provider_markers_are_specific_and_idempotent(sample: str, label: str) -> None:
    raw = f"value={sample} end"
    assert contains_secret_pattern(raw)
    clean = scrub_sensitive_data(raw)
    assert clean == f"value=[REDACTED_{label}] end"
    assert not contains_secret_pattern(clean)
    assert scrub_sensitive_data(clean) == clean


@pytest.mark.parametrize(
    "sample",
    [
        "Basic configuration steps",
        "Basic URL handling",
        "Basic Authorization header missing",
        "Bearer Authentication required",
        "task-integration-test",
        "https://example.invalid/?q=hello%20world&limit=5",
        base64.b64encode(b"ordinary release notes").decode(),
        "a" * 256 + " %xx",
    ],
)
def test_preserves_benign_text(sample: str) -> None:
    assert not contains_secret_pattern(sample)
    assert scrub_sensitive_data(sample) == sample


@pytest.mark.parametrize(
    "auth", ["Bearer lowercaseonly", "bearer xyz", "Basic dTpw", "Bearer %61bc"]
)
def test_handles_short_and_lowercase_credentials(auth: str) -> None:
    assert contains_secret_pattern(auth)
    assert scrub_sensitive_data(auth) == f"{auth.split()[0]} [REDACTED_TOKEN]"


def test_private_keys_do_not_leave_body_in_truncated_logs() -> None:
    key = "-----BEGIN PRIVATE KEY-----\nsynthetic-body\n"
    assert scrub_sensitive_data("start " + key) == "start [REDACTED_PRIVATE_KEY]"
    complete = key + "-----END PRIVATE KEY-----"
    assert scrub_sensitive_data(complete + "\nnext") == "[REDACTED_PRIVATE_KEY]\nnext"


@pytest.mark.parametrize(
    "encoded",
    [
        quote("ghp_" + "a" * 24).replace("_", "%5F"),
        "ghp_" + "a" * 20 + "%5Ftail",
        quote('{"password":"sample"}', safe=""),
        base64.b64encode(b"token=x").decode(),
        base64.b64encode(b'{"password":"sample"}').decode(),
        base64.urlsafe_b64encode(b'{"client_secret":"sample"}').decode().rstrip("="),
        quote(base64.b64encode(b"api_key=demo-value!").decode(), safe=""),
    ],
)
def test_encoded_secrets_in_query_values_do_not_remove_sibling_fields(encoded: str) -> None:
    raw = f"https://example.invalid/?q={encoded}&limit=2"
    clean = "https://example.invalid/?q=[REDACTED_ENCODED_SECRET]&limit=2"
    assert contains_secret_pattern(raw)
    assert scrub_sensitive_data(raw) == clean
    assert not contains_secret_pattern(clean)


def test_evidence_redacts_multiple_fields_and_keeps_json_valid() -> None:
    sample = {
        "url": "https://usr:fixture@example.invalid/path?access_token=abc&limit=2#info",
        "file": r"C:\Users\example\logs\file",
        "header": "Authorization: Bearer short",
        "email": "person@example.invalid",
        "note": "Please contact support",
    }
    clean, records = scrub_evidence_text(json.dumps(sample))
    decoded = json.loads(clean)
    assert decoded["url"] == (
        "https://[REDACTED_CREDENTIALS]@example.invalid/path?access_token=[REDACTED]&limit=2#info"
    )
    assert decoded["file"] == r"[REDACTED_PATH]\logs\file"
    assert "short" not in clean
    assert decoded["email"] == "[REDACTED_EMAIL]"
    assert decoded["note"] == sample["note"]
    assert {r["kind"] for r in records} >= {"token_or_path", "email"}


@pytest.mark.parametrize("scrub", [redact_sensitive_value, scrub_tool_payload])
def test_workspace_resolution_is_shared_by_all_leaves(scrub, tmp_path: Path) -> None:
    rows = [{"file": str(tmp_path / f"log{i}"), "status": "ok"} for i in range(12)]
    with patch.object(Path, "resolve", autospec=True, side_effect=Path.resolve) as resolve:
        clean = scrub(rows, base_dir=tmp_path)
    assert resolve.call_count <= 1
    assert all(row["file"].startswith("[WORKSPACE]") for row in clean)
    assert rows[0]["file"] == str(tmp_path / "log0")


def test_structured_scrubbing_respects_caller_policy_and_scrubs_keys() -> None:
    raw = {"custom": ("demo-value", {"key-demo-value": "ok"}), "TOKEN": False, "cookie": None}
    result = redact_sensitive_value(
        raw,
        sensitive_patterns=("demo-value",),
        pattern_replacement="***",
        scrub_keys=True,
        redact_empty=True,
    )
    assert result == {"custom": ["***", {"key-***": "ok"}], "TOKEN": False, "cookie": "[REDACTED]"}


def test_tool_payload_preserves_session_and_artifact_paths_only_as_strings(tmp_path: Path) -> None:
    payload = {
        "report_md": str(tmp_path / "report.md"),
        "session_token": "keep-for-caller",
        "run_dir": {"password": "hidden"},
        "headers": {"Set-Cookie": ["first", "second"]},
        "token": False,
        "api_keys_present": {"GEMINI_API_KEY": True},
    }
    result = scrub_tool_payload(payload, base_dir=tmp_path)
    assert result["report_md"] == payload["report_md"]
    assert result["session_token"] == payload["session_token"]
    assert result["run_dir"] == {"password": "[REDACTED]"}
    assert result["headers"] == {"Set-Cookie": "[REDACTED]"}
    assert result["token"] is False
    assert result["api_keys_present"] == payload["api_keys_present"]


def test_tool_payload_masks_opaque_credentials_even_in_artifact_urls() -> None:
    payload = {
        "auth": {"ACCESS_TOKEN": "opaque-a", "refresh_token": "opaque-b", "client_secret": "c"},
        "report_path": "https://example.invalid/report?token=opaque&format=json",
    }
    result = scrub_tool_payload(payload)
    assert result["auth"] == dict.fromkeys(payload["auth"], "[REDACTED]")
    assert result["report_path"] == "https://example.invalid/report?token=[REDACTED]&format=json"


def test_overlapping_secrets_mask_the_longest_known_value() -> None:
    assert scrub_sensitive_data("sent abcdefgh", ("abcd", "abcdefgh")) == "sent [REDACTED]"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("password=opaque== status=ok", "password=[REDACTED] status=ok"),
        ("client_secret='test example' ok", "client_secret='[REDACTED]' ok"),
        ("API_KEY = sample; token=abc", "API_KEY = [REDACTED]; token=[REDACTED]"),
        ('token: "synthetic" user=demo', 'token: "[REDACTED]" user=demo'),
    ],
)
def test_log_assignments_are_masked_without_swallowing_sibling_fields(raw: str, expected: str) -> None:
    assert contains_secret_pattern(raw)
    assert scrub_sensitive_data(raw) == expected
    assert scrub_sensitive_data(expected) == expected
    assert not contains_secret_pattern(expected)


def test_escaped_json_assignments_stay_parseable() -> None:
    raw = json.dumps({"password": 'example "quoted" value', "token": "opaque", "ok": True})
    clean = scrub_sensitive_data(raw)
    assert json.loads(clean) == {"password": "[REDACTED]", "token": "[REDACTED]", "ok": True}
    assert not contains_secret_pattern(clean)


def test_log_assignment_rules_preserve_non_values_and_longer_names() -> None:
    raw = 'token_count=3 has_password=true if token == "expected" secret=""'
    assert scrub_sensitive_data(raw) == raw
    assert not contains_secret_pattern(raw)


def test_cookie_header_is_counted_once_and_safe_to_scrub_again() -> None:
    clean, records = scrub_evidence_text("Cookie: sid=a; preference=b")
    assert clean == "Cookie: [REDACTED_COOKIE]"
    assert records == [{"kind": "cookie_header", "count": "1"}]
    assert scrub_evidence_text(clean) == (clean, [])
