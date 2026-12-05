"""Official GardeshPay Merchant API client (server-side only)."""

from .client import GardeshPay
from .errors import GardeshPayError
from .hmac import (
    hmac_sha256_base64,
    hmac_sha256_hex,
    merchant_canonical,
    new_idempotency_key,
    new_nonce,
    sha256_hex,
    sign_merchant_request,
    unix_seconds,
)
from .webhooks import verify_webhook

__all__ = [
    "GardeshPay",
    "GardeshPayError",
    "hmac_sha256_base64",
    "hmac_sha256_hex",
    "merchant_canonical",
    "new_idempotency_key",
    "new_nonce",
    "sha256_hex",
    "sign_merchant_request",
    "unix_seconds",
    "verify_webhook",
]

__version__ = "0.1.0"
