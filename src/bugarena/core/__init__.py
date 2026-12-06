"""Shared internal foundation utilities for BugArena."""

from __future__ import annotations

from bugarena.core.atomic_io import (
    atomic_write_bytes,
    atomic_write_json,
    atomic_write_text,
)
from bugarena.core.diff import extract_modified_files, parse_diff_header_path
from bugarena.core.filesystem import (
    DEFAULT_EXCLUDED_DIRS,
    iter_repo_files,
    remove_readonly_tree,
)
from bugarena.core.hashing import canonical_json_hash
from bugarena.core.llm_client import (
    GEMINI_DEFAULT_MODEL,
    GEMINI_MODEL_URL_TEMPLATE,
    OLLAMA_GENERATE_URL,
    OLLAMA_TAGS_URL,
    OPENAI_COMPATIBLE_PROVIDERS,
    OpenAICompatibleProviderConfig,
    post_openai_compatible_chat_async,
    post_openai_compatible_chat_sync,
    probe_openai_compatible_async,
    resolve_openai_compatible_model,
    resolve_provider_for_model,
)
from bugarena.core.markdown import escape_md_cell, fenced_markdown_block
from bugarena.core.process import kill_process_tree
from bugarena.core.redaction import (
    DEFAULT_SENSITIVE_KEY_RE,
    redact_sensitive_value,
    scrub_evidence_text,
    scrub_sensitive_data,
)

__all__ = [
    "DEFAULT_EXCLUDED_DIRS",
    "DEFAULT_SENSITIVE_KEY_RE",
    "GEMINI_DEFAULT_MODEL",
    "GEMINI_MODEL_URL_TEMPLATE",
    "OLLAMA_GENERATE_URL",
    "OLLAMA_TAGS_URL",
    "OPENAI_COMPATIBLE_PROVIDERS",
    "OpenAICompatibleProviderConfig",
    "atomic_write_bytes",
    "atomic_write_json",
    "atomic_write_text",
    "canonical_json_hash",
    "escape_md_cell",
    "extract_modified_files",
    "fenced_markdown_block",
    "iter_repo_files",
    "kill_process_tree",
    "parse_diff_header_path",
    "post_openai_compatible_chat_async",
    "post_openai_compatible_chat_sync",
    "probe_openai_compatible_async",
    "redact_sensitive_value",
    "remove_readonly_tree",
    "resolve_openai_compatible_model",
    "resolve_provider_for_model",
    "scrub_evidence_text",
    "scrub_sensitive_data",
]
