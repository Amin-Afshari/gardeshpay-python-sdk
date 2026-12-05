from __future__ import annotations

import json
from pathlib import Path

from gardeshpay.hmac import (
    hmac_sha256_base64,
    hmac_sha256_hex,
    merchant_canonical,
    sha256_hex,
    sign_merchant_request,
)
from gardeshpay.webhooks import verify_webhook

FIXTURE = (
    Path(__file__).resolve().parents[3]
    / "platform-contracts"
    / "fixtures"
    / "merchant-api-hmac.json"
)


def test_matches_platform_contracts_merchant_api_hmac_fixture() -> None:
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert sha256_hex(fixture["body"]) == fixture["bodySha256Hex"]

    canonical = merchant_canonical(
        fixture["method"],
        fixture["pathWithQuery"],
        fixture["timestamp"],
        fixture["nonce"],
        fixture["bodySha256Hex"],
    )
    signature = hmac_sha256_base64(fixture["secret"], canonical)
    assert (
        sign_merchant_request(
            secret=fixture["secret"],
            method=fixture["method"],
            path_with_query=fixture["pathWithQuery"],
            timestamp=fixture["timestamp"],
            nonce=fixture["nonce"],
            body=fixture["body"],
        )
        == signature
    )
    assert signature  # base64


def test_verify_webhook_accepts_live_x_paygate_signature() -> None:
    secret = "test-secret-16chars"
    raw_body = '{"paymentId":"p1","status":"SUCCEEDED"}'
    t = "1698052800"
    sig = hmac_sha256_hex(secret, f"{t}.{raw_body}")
    result = verify_webhook(
        secret=secret,
        raw_body=raw_body,
        headers={
            "X-PayGate-Signature": f"sha256={sig}",
            "X-PayGate-Timestamp": t,
            "X-PayGate-Event": "payment.succeeded",
        },
        now_seconds=1698052800,
    )
    assert result["ok"] is True
    assert result.get("eventType") == "payment.succeeded"


def test_verify_webhook_rejects_bad_signature() -> None:
    result = verify_webhook(
        secret="test-secret-16chars",
        raw_body="{}",
        headers={
            "X-PayGate-Signature": "sha256=deadbeef",
            "X-PayGate-Timestamp": "1698052800",
        },
        now_seconds=1698052800,
    )
    assert result["ok"] is False
