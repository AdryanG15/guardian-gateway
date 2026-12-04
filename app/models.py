"""Pydantic request / response contracts.

``extra="forbid"`` keeps clients from smuggling unexpected fields into the
audit record, and the patterns keep log-injection characters out of userId.
"""

from __future__ import annotations

from typing import Dict, Optional

from pydantic import BaseModel, ConfigDict, Field


class InquiryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    userId: str = Field(
        min_length=1,
        max_length=128,
        pattern=r"^[A-Za-z0-9._@\-]+$",
        description="Opaque caller identifier. No spaces or control characters.",
    )
    message: str = Field(
        min_length=1,
        max_length=4000,
        description="Free-text inquiry that may contain PII.",
    )


class InquiryResponse(BaseModel):
    requestId: str
    userId: str
    sanitizedMessage: str
    redactions: Dict[str, int]
    answer: str
    status: str
    latencyMs: int
    circuitState: str


class RedactionCounts(BaseModel):
    email: int = 0
    credit_card: int = 0
    ssn: int = 0
    total: int = 0


class MockAIConfigRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: str = Field(pattern=r"^(never|always|every_other|next_n)$")
    nextNFailures: int = Field(default=0, ge=0, le=100)


class ErrorResponse(BaseModel):
    requestId: Optional[str] = None
    status: str = "error"
    detail: str
    answer: Optional[str] = None
