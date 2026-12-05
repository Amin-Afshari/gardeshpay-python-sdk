"""Request signing helpers for the GardeshPay Merchant API.

Canonical string: METHOD\\nPATH?QUERY\\nTIMESTAMP\\nNONCE\\nSHA256_HEX(body)
Signature header: Base64(HMAC-SHA256(secret, canonical))
"""

from __future__ import annotations

import hashlib
import hmac
import time
import uuid
from base64 import b64encode


def sha256_hex(body: str | bytes) -> str:
    if isinstance(body, str):
        body = body.encode("utf-8")
    return hashlib.sha256(body or b"").hexdigest()


def merchant_canonical(
    method: str,
    path_with_query: str,
    timestamp: str,
    nonce: str,
    body_sha256_hex: str,
) -> str:
    return "\n".join(
        [
            method.upper(),
            path_with_query,
            timestamp,
            nonce,
            body_sha256_hex,
        ]
    )


def hmac_sha256_base64(secret: str, canonical: str) -> str:
    digest = hmac.new(
        secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return b64encode(digest).decode("ascii")


def hmac_sha256_hex(secret: str, message: str) -> str:
    return hmac.new(
        secret.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def sign_merchant_request(
    *,
    secret: str,
    method: str,
    path_with_query: str,
    timestamp: str,
    nonce: str,
    body: str,
) -> str:
    canonical = merchant_canonical(
        method,
        path_with_query,
        timestamp,
        nonce,
        sha256_hex(body),
    )
    return hmac_sha256_base64(secret, canonical)


def new_nonce() -> str:
    return f"n-{uuid.uuid4()}"


def new_idempotency_key() -> str:
    return str(uuid.uuid4())


def unix_seconds(now: float | None = None) -> str:
    return str(int(time.time() if now is None else now))


def safe_equal_hex(a: str, b: str) -> bool:
    try:
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
    except (TypeError, ValueError):
        return False
