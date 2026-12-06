"""Canonical JSON hashing helpers."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Collection, Mapping
from typing import Any


def canonical_json_hash(
    payload: Mapping[str, Any],
    *,
    exclude_keys: Collection[str] = (),
) -> str:
    """Compute a deterministic SHA-256 hex digest over canonically serialized JSON."""
    if exclude_keys:
        excluded = set(exclude_keys)
        body = {k: v for k, v in payload.items() if k not in excluded}
    else:
        body = dict(payload)
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
