"""Webhook signature verification for GardeshPay delivery notifications."""

from __future__ import annotations

import re
from typing import Any, Mapping

from .hmac import hmac_sha256_hex, safe_equal_hex

Headers = Mapping[str, Any]


def _header(headers: Headers, name: str) -> str | None:
    direct = headers.get(name)
    if direct is None:
        direct = headers.get(name.lower())
    if isinstance(direct, (list, tuple)):
        return str(direct[0]) if direct else None
    if isinstance(direct, str):
        return direct
    for key, value in headers.items():
        if str(key).lower() == name.lower():
            if isinstance(value, (list, tuple)):
                return str(value[0]) if value else None
            return None if value is None else str(value)
    return None


def verify_webhook(
    *,
    secret: str,
    raw_body: str | bytes,
    headers: Headers,
    skew_seconds: int = 300,
    now_seconds: int | None = None,
) -> dict[str, Any]:
    """Verify an inbound GardeshPay webhook signature.

    Accepts ``X-PayGate-Signature`` / ``X-PayGate-Timestamp`` and the compact
    ``X-PG365-Signature: t=…,v1=…`` form.

    Webhooks are notifications only — always call ``verify_payment`` before fulfill.
    """
    import time

    now = int(time.time() if now_seconds is None else now_seconds)
    raw = raw_body.decode("utf-8") if isinstance(raw_body, (bytes, bytearray)) else raw_body

    paygate_sig = _header(headers, "X-PayGate-Signature")
    paygate_ts = _header(headers, "X-PayGate-Timestamp")
    if paygate_sig and paygate_ts:
        try:
            ts = int(paygate_ts)
        except ValueError:
            return {"ok": False, "reason": "timestamp skew"}
        if ts <= 0 or abs(now - ts) > skew_seconds:
            return {"ok": False, "reason": "timestamp skew"}
        expected = hmac_sha256_hex(secret, f"{paygate_ts}.{raw}")
        presented = re.sub(r"^sha256=", "", paygate_sig.strip(), flags=re.IGNORECASE)
        if not safe_equal_hex(expected, presented):
            return {"ok": False, "reason": "invalid signature"}
        out: dict[str, Any] = {"ok": True, "timestamp": paygate_ts}
        event = _header(headers, "X-PayGate-Event")
        if event is not None:
            out["eventType"] = event
        return out

    pg365 = _header(headers, "X-PG365-Signature")
    if pg365:
        parts: dict[str, str] = {}
        for piece in pg365.split(","):
            piece = piece.strip()
            if "=" not in piece:
                continue
            key, value = piece.split("=", 1)
            parts[key] = value
        t = parts.get("t")
        v1 = parts.get("v1")
        if not t or not v1:
            return {"ok": False, "reason": "malformed X-PG365-Signature"}
        try:
            ts = int(t)
        except ValueError:
            return {"ok": False, "reason": "timestamp skew"}
        if ts <= 0 or abs(now - ts) > skew_seconds:
            return {"ok": False, "reason": "timestamp skew"}
        expected = hmac_sha256_hex(secret, f"{t}.{raw}")
        if not safe_equal_hex(expected, v1):
            return {"ok": False, "reason": "invalid signature"}
        return {"ok": True, "timestamp": t}

    return {"ok": False, "reason": "missing webhook signature headers"}
