"""Stable JSON encoding for receipts, source history and inline scripts.

Field order, separators and escapes affect persisted digests. Callers supply
fields in their required order.
"""

import hashlib
import json


def encode_json(value: object, *, indent: int | None = None) -> str:
    """Escape HTML delimiters and line separators, keeping other Unicode intact."""
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        indent=indent,
        separators=(",", ":") if indent is None else None,
        allow_nan=False,
    )
    return (
        encoded.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def fingerprint(value: object) -> str:
    """Hash the compact UTF-8 representation of a request."""
    return hashlib.sha256(encode_json(value).encode("utf-8")).hexdigest()
