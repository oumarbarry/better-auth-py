"""Phone-number plugin — SMS-OTP sign-in, verification, and password reset.

Port of better-auth's ``plugins/phone-number`` (v1.6.23). Wire/storage fidelity is the
contract: a Python app and a TS app share one DB, so the verification-value format
(``"<code>:<attempts>"`` under ``phone-number-otp-<phoneNumber>``; reset OTPs under
``phone-number-reset-<phoneNumber>``, the v1.7.16 identifiers), the camelCase ``phoneNumber`` /
``phoneNumberVerified`` user columns, the JSON response shapes, and every error string
match the TS source exactly (routes.ts / index.ts / error-codes.ts / schema.ts).

The single-use guarantee rests on ``internalAdapter.consumeVerificationValue`` (atomic,
expiry-gated) exactly as in TS: the first concurrent caller wins the row, every racer
gets ``None`` and is rejected — so one code can never satisfy two verifications.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
from datetime import timedelta
from typing import TYPE_CHECKING, Any, ClassVar

from ..adapters.base import Where
from ..crypto import dummy_verify, generate_otp, verify_password
from ..endpoints import assert_password_not_too_long, validate_password
from ..plugins import HookSet, Plugin, PluginHook, RateLimitRule, Route
from ..schema import Field, Schema
from ..session import create_session, utcnow
from ..types import APIError, AuthResponse, Ctx
from ._verification import verification_failed

if TYPE_CHECKING:
    from ..auth import BetterAuth

logger = logging.getLogger("better_auth.phone_number")

#: exact TS strings (phone-number/error-codes.ts) — surfaced on ``auth.error_codes``.
ERROR_CODES: dict[str, str] = {
    "INVALID_PHONE_NUMBER": "Invalid phone number",
    "PHONE_NUMBER_EXIST": "Phone number already exists",
    "PHONE_NUMBER_NOT_EXIST": "phone number isn't registered",
    "INVALID_PHONE_NUMBER_OR_PASSWORD": "Invalid phone number or password",
    "UNEXPECTED_ERROR": "Unexpected error",
    "OTP_NOT_FOUND": "OTP not found",
    "OTP_EXPIRED": "OTP expired",
    "INVALID_OTP": "Invalid OTP",
    "PHONE_NUMBER_NOT_VERIFIED": "Phone number not verified",
    "PHONE_NUMBER_PENDING_VERIFICATION": "Phone number requires account ownership proof",
    "PHONE_NUMBER_CANNOT_BE_SET": "Phone number can only be set by verifying it",
    "PHONE_NUMBER_CANNOT_BE_UPDATED": "Phone number cannot be updated",
    "SEND_OTP_NOT_IMPLEMENTED": "sendOTP not implemented",
    "TOO_MANY_ATTEMPTS": "Too many attempts",
}

_PHONE_FIELD = "phoneNumber"
_VERIFIED_FIELD = "phoneNumberVerified"
# body keys the verify endpoint consumes itself; everything else is an additionalField
_VERIFY_RESERVED = ("phoneNumber", "code", "disableSession", "updatePhoneNumber")


async def _maybe_await(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


# The prefix keeps a phone number from addressing another flow's verification record
# (TS v1.7.30 routes.ts:1037-1044).
def _otp_identifier(phone: str) -> str:
    return f"phone-number-otp-{phone}"


def _reset_identifier(phone: str) -> str:
    return f"phone-number-reset-{phone}"


def _body_phone(ctx: Ctx | None) -> Any:
    if ctx is None:
        return None
    try:
        return ctx.body().get(_PHONE_FIELD)
    except APIError:  # not a JSON body, e.g. a provider's form_post callback
        return None


def _err(code: str, status: int) -> APIError:
    return APIError(status, code, ERROR_CODES[code])


def _required_str(body: dict[str, Any], key: str) -> str:
    """A required string body field. Plugin routes carry no body schema, so this is the
    presence/type gate (400 on missing) and the seam that types the value as ``str``."""
    value = body.get(key)
    if not isinstance(value, str):
        raise APIError(400, "INVALID_BODY", f"'{key}' is required")
    return value


class PhoneNumberPlugin(Plugin):
    """SMS-OTP sign-in / verification / password reset via phone number.

    Constructor kwargs mirror the TS ``PhoneNumberOptions`` (snake_case) with identical
    defaults. ``send_otp`` is required in practice (endpoints raise
    ``SEND_OTP_NOT_IMPLEMENTED`` 501 when it is missing).
    """

    id = "phone-number"
    error_codes: ClassVar[dict[str, str]] = ERROR_CODES
    # user.phoneNumber (unique, sortable, returned) + user.phoneNumberVerified
    # (returned, input:false) — camelCase columns shared with the TS schema (schema.ts).
    # ponytail: the TS `schema` field-name override isn't exposed — it needs fieldName
    # plumbing this port lacks and no behaviour depends on it; add when that lands.
    schema: ClassVar[Schema] = {
        "user": {
            _PHONE_FIELD: Field(
                "string", required=False, unique=True, sortable=True, returned=True
            ),
            _VERIFIED_FIELD: Field("boolean", required=False, returned=True, input=False),
        }
    }

    def __init__(
        self,
        *,
        otp_length: int = 6,
        expires_in: int = 300,
        allowed_attempts: int = 3,
        send_otp: Any = None,
        verify_otp: Any = None,
        send_password_reset_otp: Any = None,
        phone_number_validator: Any = None,
        require_verification: bool = False,
        callback_on_verification: Any = None,
        # {"get_temp_email": fn(phone)->str, "get_temp_name"?: fn(phone)->str}
        sign_up_on_verification: dict[str, Any] | None = None,
    ) -> None:
        self.otp_length = otp_length
        self.expires_in = expires_in
        self.allowed_attempts = allowed_attempts
        self.send_otp = send_otp
        self.verify_otp = verify_otp
        self.send_password_reset_otp = send_password_reset_otp
        self.phone_number_validator = phone_number_validator
        self.require_verification = require_verification
        self.callback_on_verification = callback_on_verification
        self.sign_up_on_verification = sign_up_on_verification
        self._auth: BetterAuth | None = None

    # --- init: contribute the disassociation databaseHook -----------------------------

    def init(self, auth: BetterAuth) -> None:
        """Register the user hooks that keep an unproven number out of the database, where
        it would be unique and could squat someone else's, and that reset
        ``phoneNumberVerified`` with a cleared ``phoneNumber`` (TS v1.7.30 index.ts:43-112).

        ponytail: contribute the hook by appending to the live ``auth.internal.hooks``
        list — the internal adapter is built before ``init()`` runs, so mutating its
        normalized hook list is the one seam that takes effect (mirrors how
        haveibeenpwned appends to ``auth.password_checks``).
        """

        async def before_create(data: dict[str, Any], ctx: Any = None) -> Any:
            if data.get(_PHONE_FIELD) is None or data.get(_VERIFIED_FIELD) is True:
                return None
            if _body_phone(ctx):
                raise _err("PHONE_NUMBER_CANNOT_BE_SET", 400)
            return {"data": {_PHONE_FIELD: None, _VERIFIED_FIELD: False}}

        async def before_update(data: dict[str, Any], ctx: Any = None) -> Any:
            # Atomically reset the verified flag when the number is cleared, in the
            # SAME write — so a released number is never left flagged verified.
            if _PHONE_FIELD in data and data[_PHONE_FIELD] is None:
                return {"data": {**data, _VERIFIED_FIELD: False}}
            # A request sets a number through the verified path or an admin update only, so
            # a profile sync cannot claim one. Removed in place: a hook result can only
            # add or replace keys.
            if (
                ctx is not None
                and _PHONE_FIELD in data
                and data.get(_VERIFIED_FIELD) is not True
                and ctx.request.path != "/admin/update-user"
            ):
                del data[_PHONE_FIELD]
            return None

        auth.internal.hooks.append(
            {"user": {"create": {"before": before_create}, "update": {"before": before_update}}}
        )
        self._auth = auth

    # --- TS BetterAuthPlugin surface --------------------------------------------------

    def rate_limit(self) -> list[RateLimitRule]:
        return [
            RateLimitRule(
                window=60, max=10, path_matcher=lambda path: path.startswith("/phone-number")
            )
        ]

    def hooks(self) -> HookSet:
        def blocks_phone_change(ctx: Ctx) -> bool:
            # Block any phoneNumber change on /update-user except disassociation (null).
            if ctx.request.path != "/update-user":
                return False
            body = ctx.body()
            return _PHONE_FIELD in body and body[_PHONE_FIELD] is not None

        async def reject(ctx: Ctx) -> AuthResponse | None:
            raise _err("PHONE_NUMBER_CANNOT_BE_UPDATED", 400)

        return HookSet(before=[PluginHook(blocks_phone_change, reject)])

    def routes(self) -> list[Route]:
        return [
            ("POST", "/sign-in/phone-number", self._sign_in),
            ("POST", "/phone-number/send-otp", self._send_otp),
            ("POST", "/phone-number/verify", self._verify),
            ("POST", "/phone-number/request-password-reset", self._request_password_reset),
            ("POST", "/phone-number/reset-password", self._reset_password),
        ]

    # --- helpers ----------------------------------------------------------------------

    async def _validate_phone(self, phone: str) -> None:
        if self.phone_number_validator is not None and not await _maybe_await(
            self.phone_number_validator(phone)
        ):
            raise _err("INVALID_PHONE_NUMBER", 400)

    def _expires_at(self) -> Any:
        return utcnow() + timedelta(seconds=self.expires_in)

    async def _run_send(self, send: Any, phone: str, code: str, ctx: Ctx) -> None:
        """Run a send callback so its failure never fails the request.

        ponytail: TS isolates SMS-send failures via ``advanced.backgroundTasks.handler``
        (``runInBackgroundOrAwait``); this port has no such config seam, so the closest
        mechanism is await-then-suppress — the code is still delivered/recorded before we
        respond (tests read it synchronously), but a provider error can't 500 the request.
        """
        try:
            await _maybe_await(send({"phoneNumber": phone, "code": code}, ctx))
        except Exception:
            logger.exception("phone-number send callback failed")

    async def _consume_otp(
        self, internal: Any, identifier: str, provided_code: str, *, restore: bool = False
    ) -> None:
        """Atomic OTP verification against the stored ``"<code>:<attempts>"`` row.

        Mirrors TS ``verifyPhoneNumberOTP`` (routes.ts:849): expiry gate, attempt-budget
        peek, then the atomic consume that is the race gate. On a wrong code still within
        budget the row is recreated with the same value/expiry and ``attempts+1``; once
        the budget is spent the row is deleted and not recreated (locked out). With
        ``restore`` a correct code is written back so a follow-up call can spend it.
        """
        existing = await internal.find_verification_value(identifier)
        if existing is None:
            raise _err("OTP_NOT_FOUND", 400)
        if existing["expiresAt"] < utcnow():
            await internal.delete_verification_by_identifier(identifier)
            raise _err("OTP_EXPIRED", 400)

        allowed = 3 if self.allowed_attempts is None else self.allowed_attempts
        if _parse_attempts(existing["value"]) >= allowed:
            await internal.delete_verification_by_identifier(identifier)
            raise _err("TOO_MANY_ATTEMPTS", 403)

        consumed = await internal.consume_verification_value(identifier)
        if consumed is None:
            raise _err("INVALID_OTP", 400)

        otp_value = consumed["value"].partition(":")[0]
        attempts = _parse_attempts(consumed["value"])
        if attempts >= allowed:
            raise _err("TOO_MANY_ATTEMPTS", 403)
        if otp_value != provided_code:
            await internal.restore_verification_value(
                identifier, f"{otp_value}:{attempts + 1}", consumed
            )
            raise _err("INVALID_OTP", 400)
        if not restore:
            return
        restored = await internal.restore_verification_value(
            identifier, consumed["value"], consumed
        )
        if restored is None:
            raise APIError(500, "INTERNAL_SERVER_ERROR", "Unable to complete OTP verification")
        if restored["value"] != consumed["value"]:
            raise _err("INVALID_OTP", 400)

    async def _verify_and_consume(
        self, internal: Any, phone: str, code: str, ctx: Ctx | None, identifier: str | None = None
    ) -> None:
        """TS ``verifyAndConsumePhoneNumberOTP`` (v1.7.6 routes.ts:320-341): a custom
        verifier bypasses the internal store but still clears any stored row."""
        identifier = identifier or _otp_identifier(phone)
        if self.verify_otp is not None:
            if not await _maybe_await(self.verify_otp({"phoneNumber": phone, "code": code}, ctx)):
                raise _err("INVALID_OTP", 400)
            await internal.delete_verification_by_identifier(identifier)
            return
        await self._consume_otp(internal, identifier, code)

    async def consume_phone_number_otp(
        self, phone_number: str, code: str, ctx: Ctx | None = None
    ) -> dict[str, Any]:
        """TS server-only ``consumePhoneNumberOTP`` (v1.7.6 routes.ts:343-363): verify and
        burn an OTP without updating a user or creating a session. Not mounted on the
        HTTP router."""
        if self._auth is None:
            raise RuntimeError("plugin.init() has not run yet")
        await self._verify_and_consume(self._auth.internal, phone_number, code, ctx)
        return {"status": True}

    async def _credential_account(self, ctx: Ctx, user_id: str) -> dict[str, Any] | None:
        return await ctx.adapter.find_one(
            "account", [Where("userId", user_id), Where("providerId", "credential")]
        )

    # --- endpoints --------------------------------------------------------------------

    async def _sign_in(self, ctx: Ctx) -> AuthResponse:
        body = ctx.body()
        phone = _required_str(body, "phoneNumber")
        password = _required_str(body, "password")
        await self._validate_phone(phone)
        assert_password_not_too_long(ctx.auth, password)  # phone-number/routes.ts:109

        user = await ctx.adapter.find_one("user", [Where("phoneNumber", phone)])
        if user is None:
            await asyncio.to_thread(dummy_verify, password)  # no timing hint on who exists
            raise _err("INVALID_PHONE_NUMBER_OR_PASSWORD", 401)

        if self.require_verification and not user.get(_VERIFIED_FIELD):
            # Send a fresh OTP and refuse the sign-in.
            code = generate_otp(self.otp_length)
            stored = await ctx.internal.create_verification_value(
                {
                    "value": f"{code}:0",
                    "identifier": _otp_identifier(phone),
                    "expiresAt": self._expires_at(),
                }
            )
            if stored is None:  # a hook vetoed the code: never send it (bde96d18d)
                raise verification_failed()
            if self.send_otp is not None:
                await self._run_send(self.send_otp, phone, code, ctx)
            raise _err("PHONE_NUMBER_NOT_VERIFIED", 401)

        account = await self._credential_account(ctx, user["id"])
        if account is None:
            await asyncio.to_thread(dummy_verify, password)
            raise _err("INVALID_PHONE_NUMBER_OR_PASSWORD", 401)
        if not account.get("password"):
            raise _err("UNEXPECTED_ERROR", 401)
        if not await asyncio.to_thread(verify_password, account["password"], password):
            raise _err("INVALID_PHONE_NUMBER_OR_PASSWORD", 401)

        remember_me = body.get("rememberMe") is not False
        session, cookies = await create_session(
            ctx.auth, user["id"], ctx.request, remember_me, ctx=ctx
        )
        response = AuthResponse(
            body={"token": session["token"], "user": ctx.auth.parse_user_output(user)}
        )
        for cookie in cookies:
            response.set_cookie(cookie)
        return response

    async def _send_otp(self, ctx: Ctx) -> AuthResponse:
        if self.send_otp is None:
            raise _err("SEND_OTP_NOT_IMPLEMENTED", 501)
        body = ctx.body()
        phone = _required_str(body, "phoneNumber")
        await self._validate_phone(phone)

        code = generate_otp(self.otp_length)
        stored = await ctx.internal.create_verification_value(
            {
                "value": f"{code}:0",
                "identifier": _otp_identifier(phone),
                "expiresAt": self._expires_at(),
            }
        )
        if stored is None:
            raise verification_failed()
        await self._run_send(self.send_otp, phone, code, ctx)
        return AuthResponse(body={"message": "code sent"})

    async def _verify(self, ctx: Ctx) -> AuthResponse:
        body = ctx.body()
        phone = _required_str(body, "phoneNumber")
        code = _required_str(body, "code")

        await self._verify_and_consume(ctx.internal, phone, code, ctx)

        if body.get("updatePhoneNumber"):
            return await self._verify_update_phone(ctx, phone)

        user = await ctx.adapter.find_one("user", [Where("phoneNumber", phone)])
        if user is None:
            if self.sign_up_on_verification is None:
                raise _err("PHONE_NUMBER_NOT_EXIST", 400)
            user = await self._sign_up(ctx, phone, body)
        else:
            user = await ctx.internal.update_user(user["id"], {_VERIFIED_FIELD: True})
        if user is None:
            raise APIError(500, "FAILED_TO_UPDATE_USER", "Failed to update user")

        await self._fire_callback(ctx, phone, user)

        if not body.get("disableSession"):
            session, cookies = await create_session(ctx.auth, user["id"], ctx.request, ctx=ctx)
            response = AuthResponse(
                body={
                    "status": True,
                    "token": session["token"],
                    "user": ctx.auth.parse_user_output(user),
                }
            )
            for cookie in cookies:
                response.set_cookie(cookie)
            return response
        return AuthResponse(
            body={"status": True, "token": None, "user": ctx.auth.parse_user_output(user)}
        )

    async def _verify_update_phone(self, ctx: Ctx, phone: str) -> AuthResponse:
        # changes a sign-in method: the cookie cache is not enough (TS v1.7.30 routes.ts:557)
        # Ahead of TS (which allows it): an API key must not change a sign-in method,
        # or a key holder could add their own phone and sign in with full sessions.
        session = await ctx.get_authoritative_session()
        if session is None:
            raise APIError(401, "USER_NOT_FOUND", "User not found")
        existing = await ctx.adapter.find_many("user", [Where("phoneNumber", phone)])
        if existing:
            raise _err("PHONE_NUMBER_EXIST", 400)
        user = await ctx.internal.update_user(
            session["user"]["id"], {_PHONE_FIELD: phone, _VERIFIED_FIELD: True}
        )
        if user is None:
            raise APIError(500, "FAILED_TO_UPDATE_USER", "Failed to update user")
        await self._fire_callback(ctx, phone, user)
        return AuthResponse(
            body={
                "status": True,
                "token": session["session"]["token"],
                "user": ctx.auth.parse_user_output(user),
            }
        )

    async def _sign_up(self, ctx: Ctx, phone: str, body: dict[str, Any]) -> dict[str, Any]:
        rest = {k: v for k, v in body.items() if k not in _VERIFY_RESERVED}
        additional = ctx.auth.parse_user_input(rest, "create")
        cfg = self.sign_up_on_verification or {}
        get_temp_name = cfg.get("get_temp_name")
        user = await ctx.internal.create_user(
            {
                **additional,
                "email": cfg["get_temp_email"](phone),
                "name": get_temp_name(phone) if get_temp_name else phone,
                _PHONE_FIELD: phone,
                _VERIFIED_FIELD: True,
            },
            source={"method": "phone-number"},  # phone-number/routes.ts:598-611
            ctx=ctx,
        )
        if user is None:
            raise APIError(500, "FAILED_TO_CREATE_USER", "Failed to create user")
        return user

    async def _fire_callback(self, ctx: Ctx, phone: str, user: dict[str, Any]) -> None:
        if self.callback_on_verification is not None:
            await _maybe_await(
                self.callback_on_verification({"phoneNumber": phone, "user": user}, ctx)
            )

    async def _request_password_reset(self, ctx: Ctx) -> AuthResponse:
        body = ctx.body()
        phone = _required_str(body, "phoneNumber")
        user = await ctx.adapter.find_one("user", [Where("phoneNumber", phone)])
        # The OTP row is written regardless of user existence (TS order), under the
        # reset-scoped identifier, as "<code>:0".
        code = generate_otp(self.otp_length)
        stored = await ctx.internal.create_verification_value(
            {
                "value": f"{code}:0",
                "identifier": _reset_identifier(phone),
                "expiresAt": self._expires_at(),
            }
        )
        # No enumeration: same answer for a missing number, a vetoed code and, with
        # require_verification, an unverified one (TS v1.7.30 routes.ts:772-778).
        if (
            stored is None
            or user is None
            or (self.require_verification and not user.get(_VERIFIED_FIELD))
        ):
            return AuthResponse(body={"status": True})
        if self.send_password_reset_otp is not None:
            await self._run_send(self.send_password_reset_otp, phone, code, ctx)
        return AuthResponse(body={"status": True})

    async def _reset_password(self, ctx: Ctx) -> AuthResponse:
        body = ctx.body()
        phone = _required_str(body, "phoneNumber")
        new_password = _required_str(body, "newPassword")
        otp = _required_str(body, "otp")
        identifier = _reset_identifier(phone)
        validate_password(ctx, new_password)  # PASSWORD_TOO_SHORT / PASSWORD_TOO_LONG
        # Check the code without spending it, so a refused password leaves it usable. A
        # custom verifier has no such preview and spends it here (TS v1.7.30 routes.ts:849).
        if self.verify_otp is not None:
            await self._verify_and_consume(ctx.internal, phone, otp, ctx, identifier)
        else:
            await self._consume_otp(ctx.internal, identifier, otp, restore=True)

        user = await ctx.adapter.find_one("user", [Where("phoneNumber", phone)])
        if user is None:
            raise _err("UNEXPECTED_ERROR", 400)
        # An unverified number does not prove the account is the caller's.
        if self.require_verification and not user.get(_VERIFIED_FIELD):
            raise _err("PHONE_NUMBER_PENDING_VERIFICATION", 400)

        hashed = await ctx.auth.hash_password_checked(new_password, ctx.request.path)
        if self.verify_otp is None:
            await self._consume_otp(ctx.internal, identifier, otp)
        cfg = ctx.auth.email_and_password
        await ctx.internal.reset_credential_password(
            user["id"], hashed, cfg.revoke_sessions_on_password_reset
        )
        on_reset = cfg.on_password_reset
        if on_reset is not None:
            await on_reset({"user": user}, ctx.request)
        return AuthResponse(body={"status": True})


def _parse_attempts(value: str) -> int:
    """Counter half of a ``"<code>:<attempts>"`` value (TS v1.7.6 routes.ts:919
    ``parseVerificationAttempts``). A missing counter (the requireVerification sign-in
    path stores the bare code) or a corrupt or negative one counts as 0."""
    parts = value.split(":")
    raw = parts[1] if len(parts) > 1 else "0"
    try:
        attempts = int(raw.strip() or "0") if "_" not in raw else 0
    except ValueError:
        return 0
    return attempts if 0 < attempts <= 2**53 - 1 else 0
