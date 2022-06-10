"""Strict request and response models for the ceremony ledger API.

Big integers cross the HTTP boundary as canonical decimal strings so that browser
JavaScript never has to represent a 2048-bit value as a JSON number. Secrets are
base64 so arbitrary bytes survive the round trip.
"""

from __future__ import annotations

import re
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

DECIMAL_PATTERN = re.compile(r"^(0|[1-9][0-9]*)$")
BASE64_PATTERN = re.compile(r"^[A-Za-z0-9+/]*={0,2}$")
MAX_DECIMAL_LENGTH = 700

# Every big integer crosses HTTP as a bounded decimal string. The bound mirrors
# the codec parser and prevents interpreter-level int conversion limits from
# surfacing as HTTP 500 responses.
DecimalString = Annotated[str, Field(min_length=1, max_length=MAX_DECIMAL_LENGTH)]


class ShareIn(BaseModel):
    """A share supplied by a client; value is a canonical decimal string."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    index: int = Field(ge=1, le=255)
    value: DecimalString

    @field_validator("value")
    @classmethod
    def _decimal(cls, value: str) -> str:
        if not DECIMAL_PATTERN.match(value):
            raise ValueError("share value must be a canonical decimal string")
        return value


class SplitIn(BaseModel):
    """Request to split a secret and record the ceremony."""

    model_config = ConfigDict(extra="forbid")

    secret: str = Field(default="", max_length=400)
    threshold: int = Field(ge=1, le=255)
    total: int = Field(ge=1, le=255)
    group: str | None = None
    coefficients: list[DecimalString] | None = Field(default=None, max_length=255)

    @field_validator("secret")
    @classmethod
    def _base64(cls, value: str) -> str:
        if not BASE64_PATTERN.match(value):
            raise ValueError("secret must be standard base64")
        return value

    @field_validator("coefficients")
    @classmethod
    def _coefficients(cls, value: list[DecimalString] | None) -> list[DecimalString] | None:
        if value is None:
            return None
        for coefficient in value:
            if not DECIMAL_PATTERN.match(coefficient):
                raise ValueError("coefficients must be canonical decimal strings")
        return value

    @model_validator(mode="after")
    def _ordering(self) -> SplitIn:
        if self.threshold > self.total:
            raise ValueError("threshold must not exceed total")
        return self


class CombineIn(BaseModel):
    """Request to reconstruct a secret, optionally with Feldman verification."""

    model_config = ConfigDict(extra="forbid")

    shares: list[ShareIn] = Field(min_length=1, max_length=255)
    commitments: list[DecimalString] | None = Field(default=None, max_length=255)
    expectedLength: int | None = Field(default=None, ge=0, le=65535)
    group: str | None = None

    @field_validator("commitments")
    @classmethod
    def _commitments(cls, value: list[DecimalString] | None) -> list[DecimalString] | None:
        if value is None:
            return None
        for commitment in value:
            if not DECIMAL_PATTERN.match(commitment):
                raise ValueError("commitments must be canonical decimal strings")
        return value


class VerifyIn(BaseModel):
    """Request to verify shares against Feldman commitments."""

    model_config = ConfigDict(extra="forbid")

    shares: list[ShareIn] = Field(min_length=1, max_length=255)
    commitments: list[DecimalString] = Field(min_length=1, max_length=255)
    threshold: int | None = Field(default=None, ge=1, le=255)
    group: str | None = None

    @field_validator("commitments")
    @classmethod
    def _commitments(cls, value: list[DecimalString]) -> list[DecimalString]:
        for commitment in value:
            if not DECIMAL_PATTERN.match(commitment):
                raise ValueError("commitments must be canonical decimal strings")
        return value


class RegisterIn(BaseModel):
    """Register public ceremony metadata produced client-side."""

    model_config = ConfigDict(extra="forbid")

    threshold: int = Field(ge=1, le=255)
    total: int = Field(ge=1, le=255)
    secretLength: int = Field(ge=0, le=65535)
    commitments: list[DecimalString] = Field(min_length=1, max_length=255)
    group: str | None = None

    @field_validator("commitments")
    @classmethod
    def _commitments(cls, value: list[DecimalString]) -> list[DecimalString]:
        for commitment in value:
            if not DECIMAL_PATTERN.match(commitment):
                raise ValueError("commitments must be canonical decimal strings")
        return value

    @model_validator(mode="after")
    def _ordering(self) -> RegisterIn:
        if self.threshold > self.total:
            raise ValueError("threshold must not exceed total")
        if len(self.commitments) != self.threshold:
            raise ValueError("commitment count must equal threshold")
        return self


class GroupOut(BaseModel):
    """Public description of a supported group."""

    name: str
    p: str
    q: str
    g: str
    securityBits: int
    production: bool
    description: str
    maxSecretBytes: int


class GroupsOut(BaseModel):
    groups: list[GroupOut]


class HealthOut(BaseModel):
    status: str
    service: str
    version: str
    groups: list[str]
    database: str


class CeremonyOut(BaseModel):
    id: str
    group: str
    threshold: int
    total: int
    secretLength: int
    commitments: list[str]
    digest: str
    createdAt: str


class CeremonyListOut(BaseModel):
    items: list[CeremonyOut]
    total: int
    limit: int
    offset: int


class AuditEntryOut(BaseModel):
    seq: int
    action: str
    ceremonyId: str | None
    digest: str
    prevHash: str
    entryHash: str
    createdAt: str


class AuditListOut(BaseModel):
    items: list[AuditEntryOut]
    total: int
    limit: int
    offset: int


class AuditVerifyOut(BaseModel):
    ok: bool
    entries: int
    head: str
    firstBadSeq: int | None
    reason: str | None


class SplitOut(BaseModel):
    ceremony: CeremonyOut
    payload: dict
    payloadJson: str


class CombineOut(BaseModel):
    secret: str
    secretLength: int
    verified: bool
    threshold: int | None
    group: str
    sharesUsed: int
    auditSeq: int | None


class VerificationItemOut(BaseModel):
    index: int
    ok: bool
    reason: str | None


class VerifyOut(BaseModel):
    results: list[VerificationItemOut]
    allValid: bool
    faultyIndices: list[int]
    threshold: int
    group: str
    auditSeq: int | None
