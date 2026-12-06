"""Atomic file write primitives with deterministic LF line endings."""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any


def _replace_with_retry(src: str, dst: Path, *, attempts: int = 6) -> None:
    for idx in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if idx == attempts - 1:
                raise
            time.sleep(0.005 * (idx + 1))


def atomic_write_bytes(path: Path | str, data: bytes, *, prefix: str = ".tmp_") -> Path:
    """Atomically write raw bytes to *path* via temp file + os.replace."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=prefix, suffix=".tmp")
    try:
        try:
            handle = os.fdopen(fd, "wb")
        except Exception:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        with handle as fh:
            fh.write(data)
            fh.flush()
        _replace_with_retry(tmp_name, target)
    except Exception:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise
    return target


def atomic_write_text(
    path: Path | str,
    content: str,
    *,
    encoding: str = "utf-8",
    newline: str = "\n",
    prefix: str = ".tmp_",
) -> Path:
    """Atomically write text to *path* via temp file + os.replace with explicit newline control."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=prefix, suffix=".tmp")
    try:
        try:
            handle = os.fdopen(fd, "w", encoding=encoding, newline=newline)
        except Exception:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        with handle as fh:
            fh.write(content)
            fh.flush()
        _replace_with_retry(tmp_name, target)
    except Exception:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise
    return target


def atomic_write_json(
    path: Path | str,
    data: Any,
    *,
    indent: int | None = 2,
    ensure_ascii: bool = False,
    allow_nan: bool = True,
    sort_keys: bool = False,
    default: Any = None,
    trailing_newline: bool = False,
    prefix: str = ".tmp_",
) -> Path:
    """Serialize *data* to JSON before creating any temp file, then write atomically."""
    encoded = json.dumps(
        data,
        indent=indent,
        ensure_ascii=ensure_ascii,
        allow_nan=allow_nan,
        sort_keys=sort_keys,
        default=default,
    )
    if trailing_newline:
        encoded += "\n"
    return atomic_write_text(
        path,
        encoded,
        encoding="utf-8",
        newline="\n",
        prefix=prefix,
    )
