"""Canonical JSON serialization and SHA-256 hashing helpers."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_json(data: Any) -> str:
    """Serialize data deterministically for cryptographic signing and hashing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_bytes(data: Any) -> bytes:
    return canonical_json(data).encode("utf-8")


def sha256_hex(data: Any) -> str:
    """Compute SHA-256 hex digest over canonical JSON or raw bytes/str."""
    if isinstance(data, bytes):
        raw = data
    elif isinstance(data, str):
        raw = data.encode("utf-8")
    else:
        raw = canonical_bytes(data)
    return hashlib.sha256(raw).hexdigest()

