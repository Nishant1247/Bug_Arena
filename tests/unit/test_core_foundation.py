"""Unit tests for the shared src/bugarena/core/ foundation package."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest

from bugarena.core import (
    DEFAULT_EXCLUDED_DIRS,
    OPENAI_COMPATIBLE_PROVIDERS,
    atomic_write_bytes,
    atomic_write_json,
    atomic_write_text,
    canonical_json_hash,
    escape_md_cell,
    extract_modified_files,
    fenced_markdown_block,
    iter_repo_files,
    kill_process_tree,
    parse_diff_header_path,
    post_openai_compatible_chat_async,
    post_openai_compatible_chat_sync,
    probe_openai_compatible_async,
    redact_sensitive_value,
    remove_readonly_tree,
    resolve_openai_compatible_model,
    resolve_provider_for_model,
    scrub_evidence_text,
    scrub_sensitive_data,
)


def test_atomic_writes_lf_and_failure_atomicity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    txt_path = tmp_path / "sub" / "out.txt"
    atomic_write_text(txt_path, "line1\nline2\n")
    raw = txt_path.read_bytes()
    assert b"\r\n" not in raw
    assert raw == b"line1\nline2\n"

    json_path = tmp_path / "data.json"
    atomic_write_json(json_path, {"b": 2, "a": 1}, sort_keys=True, trailing_newline=True)
    assert json_path.read_text(encoding="utf-8").endswith("\n")
    assert json.loads(json_path.read_text(encoding="utf-8")) == {"a": 1, "b": 2}

    # Non-serializable payload must NOT touch existing file or leave temp files
    with pytest.raises(TypeError):
        atomic_write_json(json_path, {"bad": object()})
    assert json.loads(json_path.read_text(encoding="utf-8")) == {"a": 1, "b": 2}
    assert list(tmp_path.glob("*.tmp")) == []

    # os.replace failure cleans up temp file and preserves target
    def _boom(_src: str | Path, _dst: str | Path) -> None:
        raise OSError("disk replace failed")

    monkeypatch.setattr(os, "replace", _boom)
    with pytest.raises(OSError, match="disk replace failed"):
        atomic_write_bytes(json_path, b"corrupted")
    assert json.loads(json_path.read_text(encoding="utf-8")) == {"a": 1, "b": 2}
    assert list(tmp_path.glob("*.tmp")) == []


def test_atomic_write_json_concurrent_readers_never_see_partial_json(tmp_path: Path) -> None:
    target = tmp_path / "shared.json"
    atomic_write_json(target, {"seq": 0})
    errors: list[Exception] = []

    def _writer(wid: int) -> None:
        try:
            for step in range(15):
                atomic_write_json(target, {"writer": wid, "seq": step})
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    def _reader() -> None:
        try:
            for _ in range(30):
                try:
                    data = json.loads(target.read_text(encoding="utf-8"))
                    assert isinstance(data, dict)
                except PermissionError:
                    # Windows brief replace contention is acceptable; partial JSON is NOT
                    pass
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [
        threading.Thread(target=_writer, args=(0,)),
        threading.Thread(target=_writer, args=(1,)),
        threading.Thread(target=_reader),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert list(tmp_path.glob("*.tmp")) == []


def test_remove_readonly_tree_and_missing_noop(tmp_path: Path) -> None:
    remove_readonly_tree(tmp_path / "does_not_exist")

    root = tmp_path / "ro_tree"
    sub = root / "nested"
    sub.mkdir(parents=True)
    ro = sub / "locked.txt"
    ro.write_text("locked", encoding="utf-8")
    os.chmod(ro, stat.S_IREAD)
    os.chmod(sub, stat.S_IREAD | stat.S_IXUSR if os.name != "nt" else stat.S_IREAD)

    remove_readonly_tree(root)
    assert not root.exists()


def test_iter_repo_files_prunes_excluded_dirs_and_filters_suffixes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "src" / "notes.md").write_text("# hi\n", encoding="utf-8")
    (repo / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (repo / ".env.local").write_text("SECRET=2\n", encoding="utf-8")
    (repo / ".venv" / "lib").mkdir(parents=True)
    (repo / ".venv" / "lib" / "site.py").write_text("y = 2\n", encoding="utf-8")
    (repo / "node_modules" / "pkg").mkdir(parents=True)
    (repo / "node_modules" / "pkg" / "index.py").write_text("z = 3\n", encoding="utf-8")

    visited_dirs: list[str] = []
    real_walk = os.walk

    def _spy_walk(top, *args, **kwargs):
        for dirpath, dirs, files in real_walk(top, *args, **kwargs):
            visited_dirs.append(Path(dirpath).name)
            yield dirpath, dirs, files

    monkeypatch.setattr(os, "walk", _spy_walk)

    py_files = iter_repo_files(repo, suffixes={".py"})
    assert [rel for rel, _p in py_files] == ["src/app.py"]
    assert ".venv" not in visited_dirs
    assert "node_modules" not in visited_dirs
    assert "lib" not in visited_dirs
    assert "pkg" not in visited_dirs
    assert ".venv" in DEFAULT_EXCLUDED_DIRS


def test_kill_process_tree_terminates_running_process() -> None:
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        assert proc.poll() is None
        t0 = time.monotonic()
        kill_process_tree(proc, wait_timeout=3.0)
        elapsed = time.monotonic() - t0
        assert proc.poll() is not None
        assert elapsed < 5.0
        # Calling again on exited process is a fast no-op
        kill_process_tree(proc)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2.0)


def test_diff_header_parsing_and_modified_file_extraction() -> None:
    assert parse_diff_header_path('"a/b/mod.py"\t2026-01-01', "a/") == "b/mod.py"
    assert parse_diff_header_path("a\\pkg\\mod.py", "a/") == "pkg/mod.py"
    assert parse_diff_header_path("/dev/null", "b/") == "/dev/null"

    for bad in ("", "a//etc/passwd", "C:\\Windows\\win.ini", "../secret.py", "sub/../../x.py"):
        with pytest.raises(ValueError):
            parse_diff_header_path(bad, "a/", strict=True)

    assert parse_diff_header_path("../secret.py", "a/", strict=False) == "../secret.py"

    diff = (
        "--- a/src/a.py\n+++ b/src/a.py\n@@ -1 +1 @@\n-x\n+y\n"
        "--- a/src/old.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-z\n"
        "--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-a\n+b\n"
    )
    assert extract_modified_files(diff, suffix=".py", include_deleted=False) == ["src/a.py"]
    assert extract_modified_files(diff, suffix=".py", include_deleted=True) == [
        "src/a.py",
        "src/old.py",
    ]


def test_canonical_hash_markdown_and_redaction(tmp_path: Path) -> None:
    h1 = canonical_json_hash({"b": 2, "a": 1, "entry_hash": "abc"}, exclude_keys=("entry_hash",))
    h2 = canonical_json_hash({"a": 1, "b": 2})
    assert h1 == h2

    assert escape_md_cell("a | b\r\nc") == "a \\| b c"
    assert escape_md_cell("<script>&'\"") == "<script>&'\""
    block = fenced_markdown_block("print('```')\n", "python")
    assert block.startswith("````python\n") and block.endswith("\n````")

    ws = tmp_path / "ws"
    ws.mkdir()
    raw = (
        f"Path {ws / 'a.py'} failed with AIzaSyFakeKey1234567890123\n"
        "Authorization: Bearer secret_tok_999\n"
        "email bob@example.com\n"
        "- **Authorization:** `own`"
    )
    scrubbed, recs = scrub_evidence_text(raw, base_dir=ws)
    assert "[WORKSPACE]" in scrubbed
    assert "[REDACTED_GEMINI_KEY]" in scrubbed
    assert "[REDACTED_EMAIL]" in scrubbed
    assert "secret_tok_999" not in scrubbed
    assert "- **Authorization:** `own`" in scrubbed
    assert recs

    assert scrub_sensitive_data("") == ""
    nested = {
        "api_key": "secret-val",
        "empty_secret": "",
        "auth_mode": "own",
        "items": [{"token": "t1", "note": f"user alice@example.com in {ws}"}],
    }
    redacted = redact_sensitive_value(
        nested,
        base_dir=ws,
        preserved_keys=("auth_mode",),
        redact_empty=False,
    )
    assert redacted["api_key"] == "[REDACTED]"
    assert redacted["empty_secret"] == ""
    assert redacted["auth_mode"] == "own"
    assert redacted["items"][0]["token"] == "[REDACTED]"
    assert "[REDACTED_EMAIL]" in redacted["items"][0]["note"]
    assert "[WORKSPACE]" in redacted["items"][0]["note"]


@pytest.mark.parametrize(
    ("model", "expected"),
    [
        ("ollama/llama3.2", "ollama"),
        ("ollama/qwen3.5", "ollama"),
        ("http://localhost:11434/model", "ollama"),
        ("gemini-2.0-flash", "gemini"),
        ("gemma-4-26b-a4b-it", "gemini"),
        ("grok-3-mini", "grok"),
        ("xai/grok-3", "grok"),
        ("deepseek-reasoner", "deepseek"),
        ("llama-3.3-70b-versatile", "groq"),
        ("qwen/qwen3.8-27b", "groq"),
        ("claude-3-5-sonnet", "anthropic"),
        ("gpt-4o-mini", "openai"),
        ("o3-mini", "openai"),
    ],
)
def test_resolve_provider_for_model(model: str, expected: str) -> None:
    assert resolve_provider_for_model(model) == expected


@pytest.mark.asyncio
async def test_openai_compatible_helpers_sync_async_and_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg_openai = OPENAI_COMPATIBLE_PROVIDERS["openai"]
    cfg_groq = OPENAI_COMPATIBLE_PROVIDERS["groq"]
    cfg_grok = OPENAI_COMPATIBLE_PROVIDERS["grok"]
    assert resolve_openai_compatible_model(cfg_groq, "default") == "qwen/qwen3.8-27b"
    assert resolve_openai_compatible_model(cfg_grok, "xai/grok-3") == "grok-3"

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    txt, err = await post_openai_compatible_chat_async(
        cfg_openai, model="gpt-4o-mini", system="s", user_prompt="u", timeout_seconds=2.0
    )
    assert txt == "" and err == "Missing OPENAI_API_KEY environment variable"

    monkeypatch.setenv("OPENAI_API_KEY", "fake-oai")
    seen_payloads: list[dict] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        seen_payloads.append(json.loads(req.content.decode("utf-8")))
        if seen_payloads[-1]["model"] == "o3-mini":
            return httpx.Response(200, json={"choices": [{"message": {"content": "ok-o3"}}]})
        if seen_payloads[-1]["model"] == "null-msg":
            return httpx.Response(200, json={"choices": [{"message": None}]})
        return httpx.Response(500, text="boom")

    real_sync = httpx.Client
    real_async = httpx.AsyncClient

    txt_o3, err_o3 = post_openai_compatible_chat_sync(
        cfg_openai,
        model="o3-mini",
        system="sys",
        user_prompt="usr",
        timeout_seconds=2.0,
        client_cls=lambda **kw: real_sync(transport=httpx.MockTransport(_handler), **kw),
    )
    assert txt_o3 == "ok-o3" and err_o3 is None
    assert "temperature" not in seen_payloads[-1]

    txt_null, err_null = await post_openai_compatible_chat_async(
        cfg_openai,
        model="null-msg",
        system="sys",
        user_prompt="usr",
        timeout_seconds=2.0,
        client_cls=lambda **kw: real_async(transport=httpx.MockTransport(_handler), **kw),
    )
    assert txt_null == "" and err_null and "OpenAI API error" in err_null

    probe_ok = await probe_openai_compatible_async(
        cfg_openai,
        client_cls=lambda **kw: real_async(
            transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={})), **kw
        ),
    )
    assert probe_ok["status"] == "ONLINE"
    assert probe_ok["provider"] == "OpenAI (gpt-4o-mini)"
