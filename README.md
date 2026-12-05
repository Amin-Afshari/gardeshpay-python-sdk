# GardeshPay Python SDK (`gardeshpay-sdk`)

Official **Python** client for the **GardeshPay Merchant API**.

It wraps the payment APIs merchants call from their backend: create → redirect buyer → verify before fulfill, with **API key + HMAC-SHA256** request signing (and webhook signature helpers).

```bash
pip install gardeshpay-sdk
```

> **Server-side only.** Never put `api_key` / `hmac_secret` in browser or mobile client code.

---

## What this package does

| You call | SDK does |
|----------|----------|
| `create_payment(...)` | `POST /v1/payments` + HMAC headers + idempotency |
| `verify_payment(id)` | `POST /v1/payments/{id}/verify` (fulfillment gate) |
| `get_payment(id)` | `GET /v1/payments/{id}` |
| `verify_webhook(...)` | Check inbound webhook HMAC (notification only) |

Same HTTP API as cURL / OpenAPI — just less boilerplate.

---

## Quick start

```python
import os
from gardeshpay import GardeshPay

gp = GardeshPay(
    api_key=os.environ["GARDESHPAY_API_KEY"],
    hmac_secret=os.environ["GARDESHPAY_HMAC_SECRET"],
    base_url=os.environ["GARDESHPAY_BASE_URL"],  # e.g. https://api.example.com/v1
)

# 1) Create payment
payment = gp.create_payment(
    order_ref="ORD-1001",
    amount_rial=250_000,
    return_url="https://shop.example.com/return",
    description="Order 1001",
    customer_mobile="09121234567",
    customer_full_name="Mina Karimi",
)

# 2) Redirect the buyer
redirect_to = payment.get("startPayUrl") or payment.get("checkoutUrl")
# return redirect(redirect_to)

# 3) On returnUrl — ALWAYS verify before fulfill
verified = gp.verify_payment(payment["paymentId"])
if verified.get("status") == "SUCCEEDED":
    # ship / unlock order
    ...
```

CamelCase kwargs (`orderRef`, `amountRial`, …) are also accepted.

---

## Auth (HMAC)

Every request is signed as:

```text
METHOD\nPATH?QUERY\nTIMESTAMP\nNONCE\nSHA256_HEX(body)
X-Signature = Base64(HMAC-SHA256(hmac_secret, canonical))
```

Headers sent automatically:

- `X-Api-Key`
- `X-Timestamp` (unix seconds)
- `X-Nonce`
- `X-Signature`
- `Idempotency-Key` on create / verify

Get keys from the merchant portal after your gateway is **ACTIVE** (API keys page).

---

## Webhooks (optional notifications)

Webhooks are **not** proof of payment. Always `verify_payment` (or GET status) before fulfill.

```python
import os
from gardeshpay import verify_webhook

result = verify_webhook(
    secret=os.environ["GARDESHPAY_WEBHOOK_SECRET"],
    raw_body=raw_body,  # exact request body bytes/str
    headers=request.headers,
)
if not result["ok"]:
    # return 401
    ...
# enqueue background verify_payment(payment_id) — then fulfill
```

---

## API reference

### `GardeshPay(...)`

| Option | Required | Description |
|--------|----------|-------------|
| `api_key` | yes | Portal API key (`pk_…`) |
| `hmac_secret` | yes | HMAC secret for that key |
| `base_url` | yes | Base URL **including** `/v1` |
| `timeout_ms` | no | Default `30000` |

### `create_payment(...)`

| Field | Required | Notes |
|-------|----------|-------|
| `order_ref` / `orderRef` | yes | Your order id |
| `amount_rial` / `amountRial` | yes | Integer Rials |
| `return_url` / `returnUrl` | yes | Buyer browser return (not proof) |
| `callback_url` / `callbackUrl` | no | Optional webhook override |
| `description` | no | max 256 |
| `expires_in_sec` / `expiresInSec` | no | 60–86400 |
| `gateway_id` / `gatewayId` | no | UUID when API key is not gateway-bound |
| `customer_mobile` / `customerMobile` | no (recommended) | `09…` or `+98…` |
| `customer_full_name` / `customerFullName` | no | max 128 |
| `idempotency_key` / `idempotencyKey` | no | Auto UUID if omitted |

Returns `paymentId`, `authority`, `checkoutUrl`, `startPayUrl` (when present), `status`, …

### `verify_payment(payment_id)`

Fulfill only when `status == "SUCCEEDED"`. Safe to retry (idempotent).

### `get_payment(payment_id)`

Read current payment status (not a substitute for `verify_payment` before fulfill).

### Errors

Failed HTTP calls raise `GardeshPayError` with `status`, optional `code` / `correlation_id`, and problem-details body when present.

---

## Development

```bash
python -m pip install -e ".[dev]"
pytest
```

Requires Python **3.10+** (stdlib only at runtime).

---

## License

MIT © GardeshPay
