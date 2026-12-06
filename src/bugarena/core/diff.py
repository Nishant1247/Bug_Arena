"""Unified diff header path normalization and modified-file extraction."""

from __future__ import annotations

import posixpath
import re

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


def parse_diff_header_path(raw_rest: str, prefix: str, *, strict: bool = True) -> str:
    """
    Extract, unquote, strip *prefix* once, and normalize a unified diff header path.

    When ``strict=True``, rejects empty, absolute, drive-prefixed, and traversal paths
    with ``ValueError``.
    """
    part = raw_rest.split("\t", 1)[0].strip()
    if len(part) >= 2 and part[0] == '"' and part[-1] == '"':
        part = part[1:-1]
    if part == "/dev/null":
        return "/dev/null"

    part = part.replace("\\", "/").removeprefix(prefix)
    if not strict:
        return part

    if not part or part.startswith("/") or _DRIVE_PREFIX_RE.match(part):
        raise ValueError(f"Invalid or absolute path in diff header: {raw_rest!r}")

    norm = posixpath.normpath(part)
    if norm in (".", "..") or norm.startswith("../") or "/../" in f"/{norm}/":
        raise ValueError(f"Path traversal disallowed in diff header: {raw_rest!r}")
    return norm


def extract_modified_files(
    diff_text: str,
    *,
    suffix: str | None = None,
    include_deleted: bool = False,
) -> list[str]:
    """Extract unique normalized relative paths touched by a unified diff."""
    lines = diff_text.replace("\r\n", "\n").splitlines()
    files: list[str] = []
    norm_suffix = suffix.lower() if suffix else None
    i = 0
    while i < len(lines):
        if (
            lines[i].startswith("--- ")
            and i + 1 < len(lines)
            and lines[i + 1].startswith("+++ ")
        ):
            old_rel = parse_diff_header_path(lines[i][4:], "a/", strict=True)
            new_rel = parse_diff_header_path(lines[i + 1][4:], "b/", strict=True)
            candidate: str | None
            if new_rel != "/dev/null":
                candidate = new_rel
            elif include_deleted and old_rel != "/dev/null":
                candidate = old_rel
            else:
                candidate = None

            if (
                candidate is not None
                and (norm_suffix is None or candidate.lower().endswith(norm_suffix))
                and candidate not in files
            ):
                files.append(candidate)
            i += 2
        else:
            i += 1
    return files
