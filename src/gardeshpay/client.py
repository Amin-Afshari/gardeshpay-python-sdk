"""Official GardeshPay Merchant API client (server-side only).

Create → redirect buyer → ``verify_payment`` before fulfill.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Mapping
from urllib.parse import quote

from .errors import GardeshPayError
from .hmac import new_idempotency_key, new_nonce, sign_merchant_request, unix_seconds


def _compact(fields: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in fields.items() if value is not None}


class GardeshPay:
    def __init__(
        self,
        *,
        api_key: str,
        hmac_secret: str,
        base_url: str,
        timeout_ms: int = 30_000,
    ) -> None:
        api_key = (api_key or "").strip()
        hmac_secret = (hmac_secret or "").strip()
        base_url = (base_url or "").strip()
        if not api_key:
            raise ValueError("api_key is required")
        if not hmac_secret:
            raise ValueError("hmac_secret is required")
        if not base_url:
            raise ValueError("base_url is required (include /v1)")
        self.api_key = api_key
        self.hmac_secret = hmac_secret
        self.base_url = base_url.rstrip("/")
        self.timeout_ms = timeout_ms

    def create_payment(self, **input: Any) -> dict[str, Any]:
        """Create a payment and return checkout / start-pay URLs."""
        body = _compact(
            {
                "orderRef": input.get("order_ref", input.get("orderRef")),
                "amountRial": input.get("amount_rial", input.get("amountRial")),
                "returnUrl": input.get("return_url", input.get("returnUrl")),
                "callbackUrl": input.get("callback_url", input.get("callbackUrl")),
                "description": input.get("description"),
                "expiresInSec": input.get("expires_in_sec", input.get("expiresInSec")),
                "gatewayId": input.get("gateway_id", input.get("gatewayId")),
                "customerMobile": input.get("customer_mobile", input.get("customerMobile")),
                "customerFullName": input.get(
                    "customer_full_name", input.get("customerFullName")
                ),
            }
        )
        idem = input.get("idempotency_key", input.get("idempotencyKey")) or new_idempotency_key()
        correlation = input.get("correlation_id", input.get("correlationId"))
        return self._request(
            "POST",
            "/payments",
            body=body,
            idempotency_key=str(idem),
            correlation_id=str(correlation) if correlation else None,
        )

    def get_payment(self, payment_id: str) -> dict[str, Any]:
        """GET payment status (masked)."""
        return self._request("GET", f"/payments/{quote(payment_id, safe='')}")

    def verify_payment(
        self,
        payment_id: str,
        *,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Authoritative verify before fulfillment (idempotent).

        Fulfill only when ``status == "SUCCEEDED"``.
        """
        return self._request(
            "POST",
            f"/payments/{quote(payment_id, safe='')}/verify",
            body=None,
            idempotency_key=idempotency_key or new_idempotency_key(),
        )

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: Mapping[str, Any] | None = None,
        idempotency_key: str | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        path_with_query = path if path.startswith("/") else f"/{path}"
        url = f"{self.base_url}{path_with_query}"
        if method.upper() == "GET" or body is None:
            body_text = ""
        else:
            body_text = json.dumps(body, ensure_ascii=False, separators=(",", ":"))

        timestamp = unix_seconds()
        nonce = new_nonce()
        # Sign against the public path as exposed under /v1 (matches Java filter).
        sign_path = f"/v1{path_with_query}"
        signature = sign_merchant_request(
            secret=self.hmac_secret,
            method=method,
            path_with_query=sign_path,
            timestamp=timestamp,
            nonce=nonce,
            body=body_text,
        )

        headers = {
            "Accept": "application/json",
            "X-Api-Key": self.api_key,
            "X-Timestamp": timestamp,
            "X-Nonce": nonce,
            "X-Signature": signature,
        }
        if body_text:
            headers["Content-Type"] = "application/json"
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        if correlation_id:
            headers["X-Correlation-Id"] = correlation_id

        data = body_text.encode("utf-8") if method.upper() != "GET" else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
        timeout_sec = max(self.timeout_ms / 1000.0, 0.001)
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as res:
                status = getattr(res, "status", None) or res.getcode()
                text = res.read().decode("utf-8")
        except urllib.error.HTTPError as err:
            text = err.read().decode("utf-8", errors="replace")
            status = err.code
            json_body = _parse_json(text)
            problem = json_body if isinstance(json_body, dict) else None
            message = (
                str(problem.get("detail") or problem.get("title") or f"HTTP {status}")
                if problem
                else f"HTTP {status}"
            )
            raise GardeshPayError(
                message,
                status=status,
                code=str(problem["code"]) if problem and problem.get("code") is not None else None,
                correlation_id=(
                    str(problem["correlationId"])
                    if problem and problem.get("correlationId") is not None
                    else None
                ),
                problem=problem,
                body_text=text,
            ) from err
        except urllib.error.URLError as err:
            raise GardeshPayError(str(err.reason or err), status=0) from err

        json_body = _parse_json(text) if text else None
        if status < 200 or status >= 300:
            problem = json_body if isinstance(json_body, dict) else None
            message = (
                str(problem.get("detail") or problem.get("title") or f"HTTP {status}")
                if problem
                else f"HTTP {status}"
            )
            raise GardeshPayError(
                message,
                status=status,
                code=str(problem["code"]) if problem and problem.get("code") is not None else None,
                correlation_id=(
                    str(problem["correlationId"])
                    if problem and problem.get("correlationId") is not None
                    else None
                ),
                problem=problem,
                body_text=text,
            )

        if isinstance(json_body, dict) and isinstance(json_body.get("data"), dict):
            return json_body["data"]
        return json_body if isinstance(json_body, dict) else {}


def _parse_json(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None
