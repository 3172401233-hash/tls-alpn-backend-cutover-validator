"""Small deterministic integrity and fingerprint primitives.

The validator does not implement a TLS stack.  These primitives give session
tickets and identity fingerprints a real cryptographic binding instead of
comparing mutable strings by accident.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from enum import Enum
from typing import Any, Mapping

DEFAULT_TICKET_SECRET = b"tls-alpn-backend-cutover-validator-deterministic-secret-v1"


def json_default(value: Any) -> Any:
    if hasattr(value, "to_dict"):
        return value.to_dict()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (set, tuple)):
        return list(value)
    if isinstance(value, bytes):
        return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")
    return repr(value)


def canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=json_default,
    )


def canonical_bytes(value: Any) -> bytes:
    return canonical_json(value).encode("utf-8")


def canonical_size(value: Any) -> int:
    return len(canonical_bytes(value))


def sha256_hex(value: Any) -> str:
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, str):
        raw = value.encode("utf-8")
    else:
        raw = canonical_bytes(value)
    return hashlib.sha256(raw).hexdigest()


def fingerprint(label: str, payload: Mapping[str, Any]) -> str:
    material = {"label": label, **dict(sorted(payload.items()))}
    return "sha256:" + sha256_hex(material)


def hmac_hex(secret: bytes, message: str | bytes) -> str:
    raw = message.encode("utf-8") if isinstance(message, str) else message
    return hmac.new(secret, raw, hashlib.sha256).hexdigest()


def constant_time_equal(left: str, right: str) -> bool:
    return hmac.compare_digest(left, right)


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def mint_signed_token(
    purpose: str,
    body: Mapping[str, Any],
    *,
    secret: bytes = DEFAULT_TICKET_SECRET,
) -> str:
    payload = dict(body)
    encoded = _b64encode(canonical_bytes(payload))
    signature = hmac_hex(secret, f"{purpose}.{encoded}")
    return f"{purpose}.v1.{encoded}.{signature}"


def verify_signed_token(
    token: str,
    *,
    purpose: str,
    secret: bytes = DEFAULT_TICKET_SECRET,
    now_ms: int | None = None,
) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 4 or parts[0] != purpose or parts[1] != "v1":
        raise ValueError("malformed signed token")
    _, version, encoded, signature = parts
    expected = hmac_hex(secret, f"{purpose}.{encoded}")
    if not constant_time_equal(signature, expected):
        raise ValueError("token signature mismatch")
    body = json.loads(_b64decode(encoded).decode("utf-8"))
    if now_ms is not None and int(body.get("expires_at_ms", 0)) < now_ms:
        raise ValueError("token expired")
    return body
