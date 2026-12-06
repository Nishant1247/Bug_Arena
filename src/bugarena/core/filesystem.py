"""Filesystem tree cleanup, pruned repository walking, and atomic write re-exports."""

from __future__ import annotations

import contextlib
import os
import shutil
import stat
import sys
from collections.abc import Set as AbstractSet
from pathlib import Path
from typing import Any

from bugarena.core.atomic_io import (
    atomic_write_bytes,
    atomic_write_json,
    atomic_write_text,
)

DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset({
    ".git",
    ".venv",
    "venv",
    ".ssh",
    ".aws",
    "__pycache__",
    "node_modules",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".tox",
    ".nox",
    "build",
    "dist",
    ".bugarena",
})


def remove_readonly_tree(path: Path | str) -> None:
    """Recursively remove *path*, clearing read-only attributes on Windows/POSIX."""
    target = Path(path)
    if not target.exists() and not target.is_symlink():
        return

    def _on_err(func: Any, err_path: str, _exc: Any) -> None:
        with contextlib.suppress(OSError):
            os.chmod(err_path, stat.S_IWRITE | stat.S_IREAD)
            func(err_path)

    if sys.version_info >= (3, 12):
        shutil.rmtree(target, onexc=_on_err)
    else:
        shutil.rmtree(target, onerror=_on_err)


def iter_repo_files(
    repo_root: Path | str,
    *,
    excluded_dirs: AbstractSet[str] = DEFAULT_EXCLUDED_DIRS,
    suffixes: AbstractSet[str] | None = None,
    exclude_dotenv: bool = True,
) -> list[tuple[str, Path]]:
    """
    Walk *repo_root* pruning *excluded_dirs* before descending, enforcing symlink containment.

    Returns sorted ``(relative_posix_path, resolved_path)`` pairs.
    """
    root = Path(repo_root).resolve()
    if not root.is_dir():
        return []

    norm_suffixes = {s.lower() for s in suffixes} if suffixes is not None else None
    results: list[tuple[str, Path]] = []

    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in excluded_dirs and not (exclude_dotenv and d.startswith(".env"))
        )
        base = Path(dirpath)
        for fname in sorted(files):
            if exclude_dotenv and fname.startswith(".env"):
                continue
            candidate = base / fname
            if norm_suffixes is not None and candidate.suffix.lower() not in norm_suffixes:
                continue
            try:
                resolved = candidate.resolve(strict=True)
                rel = resolved.relative_to(root)
            except (OSError, ValueError):
                continue
            if not resolved.is_file():
                continue
            if any(
                part in excluded_dirs or (exclude_dotenv and part.startswith(".env"))
                for part in rel.parts[:-1]
            ):
                continue
            results.append((rel.as_posix(), resolved))

    results.sort(key=lambda item: item[0])
    return results


__all__ = [
    "DEFAULT_EXCLUDED_DIRS",
    "atomic_write_bytes",
    "atomic_write_json",
    "atomic_write_text",
    "iter_repo_files",
    "remove_readonly_tree",
]
