"""Shared answer for a verification row a ``verification.create.before`` hook vetoed."""

from __future__ import annotations

from ..types import APIError


def verification_failed() -> APIError:
    """TS ``BASE_ERROR_CODES.FAILED_TO_CREATE_VERIFICATION`` (core error/codes.ts:63), 500:
    never hand out a code, link or challenge that was not stored (bde96d18d)."""
    return APIError(500, "FAILED_TO_CREATE_VERIFICATION", "Unable to create verification")
