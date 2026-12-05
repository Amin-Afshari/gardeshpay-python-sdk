"""Exceptions for the GardeshPay Merchant API client."""

from __future__ import annotations

from typing import Any


class GardeshPayError(Exception):
    def __init__(
        self,
        message: str,
        *,
        status: int,
        code: str | None = None,
        correlation_id: str | None = None,
        problem: dict[str, Any] | None = None,
        body_text: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.correlation_id = correlation_id
        self.problem = problem
        self.body_text = body_text
