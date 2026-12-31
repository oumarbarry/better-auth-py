"""better-auth ``two-factor`` plugin, ported to Python.

Second-factor auth via TOTP, emailed/SMS OTP, and backup codes, with a trusted-device
cookie, per-challenge attempt budget and per-account lockout. Verified against TS
``packages/better-auth/src/plugins/two-factor/`` at v1.6.23.

Cross-runtime fidelity is a hard requirement: a ``twoFactor`` row written by the TS library
(XChaCha20-encrypted TOTP secret in ``secret``; XChaCha20-encrypted JSON array of backup
codes in ``backupCodes``) is read/written identically here — the crypto lives in
``crypto.py`` (TS-byte-verified).

Storage / identifier schemes (must match TS exactly):
- TOTP secret: ``generate_random_string(32)`` (charset ``a-z0-9A-Z-_``), ``symmetric_encrypt``-ed.
- Sign-in challenge: signed ``two_factor`` cookie whose value is the verification identifier
  ``2fa-<random20>``; a companion counter row ``2fa-attempts-<identifier>`` gates the budget.
- OTP: verification row ``2fa-otp-<challengeKey>`` with value ``"<storedOTP>:<attempts>"``.
- Trust device: HMAC ``createHMAC("SHA-256","base64urlnopad").sign(secret,"<userId>!<trustId>")``;
  cookie value ``"<token>!<trustId>"`` signed with the standard cookie signer; a verification
  row maps ``trustId -> userId``.

The ``/totp/generate`` and ``/two-factor/view-backup-codes`` server-only endpoints are exposed
as plain async methods (``generate_totp_code`` / ``view_backup_codes``) and are NOT mounted on
the HTTP router (a POST to their path 404s), mirroring TS ``createAuthEndpoint.serverOnly``.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hmac
import inspect
import json
import logging
import math
import time
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, ClassVar

from ..adapters.base import Where
from ..crypto import (
    default_key_hasher,
    generate_random_string,
    generate_totp,
    otpauth_url,
    same_text,
    sign_hmac_b64url,
    sign_value,
    symmetric_decrypt,
    symmetric_encrypt,
    totp_steps,
    unsign_value,
    verify_password,
)
from ..endpoints import assert_password_not_too_long, require_fields
from ..plugins import HookSet, Plugin, PluginHook, RateLimitRule
from ..schema import Field, Reference, Schema
from ..session import build_cookie, clear_cookie, cookie_name, create_session, get_session, utcnow
from ..types import APIError, AuthResponse, BetterAuthError, Ctx
from ._verification import verification_failed

if TYPE_CHECKING:
    from ..auth import BetterAuth

logger = logging.getLogger("better_auth")

# --- constants (TS constant.ts) -------------------------------------------------------

TWO_FACTOR_COOKIE_NAME = "two_factor"
TRUST_DEVICE_COOKIE_NAME = "trust_device"
TRUST_DEVICE_COOKIE_MAX_AGE = 30 * 24 * 60 * 60  # 30 days
DEFAULT_TWO_FACTOR_ALLOWED_ATTEMPTS = 5
DEFAULT_ACCOUNT_LOCKOUT_MAX_FAILED_ATTEMPTS = 10
DEFAULT_ACCOUNT_LOCKOUT_DURATION_SECONDS = 15 * 60
#: TS ``ctx.context.appName`` default (used as the fallback TOTP issuer).
DEFAULT_APP_NAME = "Better Auth"

#: charset for backup codes — TS ``generateRandomString(len, "a-z","A-Z","0-9")``.
_BACKUP_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

#: TS ``TWO_FACTOR_ERROR_CODES`` — exact strings (a shared client keys on these). The dict
#: KEY is the wire ``code``; the value is the ``message``.
ERROR_CODES: dict[str, str] = {
    "OTP_NOT_ENABLED": "OTP not enabled",
    "OTP_NOT_CONFIGURED": "OTP is not available",
    "OTP_HAS_EXPIRED": "OTP has expired",
    "TOTP_NOT_ENABLED": "TOTP not enabled",
    "TOTP_ALREADY_ENABLED": "TOTP is already enabled",
    "TOTP_NOT_CONFIGURED": "TOTP is not available",
    "TWO_FACTOR_NOT_ENABLED": "Two factor isn't enabled",
    "BACKUP_CODES_NOT_ENABLED": "Backup codes aren't enabled",
    "INVALID_BACKUP_CODE": "Invalid backup code",
    "INVALID_CODE": "Invalid code",
    "TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE": "Too many attempts. Please request a new code.",
    "ACCOUNT_TEMPORARILY_LOCKED": (
        "Too many failed verification attempts. Your account is temporarily locked. "
        "Please try again later."
    ),
    "INVALID_TWO_FACTOR_COOKIE": "Invalid two factor cookie",
    # ours (maintainer decision 29/12): see ``allow_unverified_email``
    "EMAIL_NOT_VERIFIED": "Verify your email before enabling two-factor authentication",
}
#: TS naming alias.
TWO_FACTOR_ERROR_CODES = ERROR_CODES


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def _err(status: int, key: str) -> APIError:
    return APIError(status, key, ERROR_CODES[key])


def _as_datetime(value: Any) -> datetime | None:
    if value is None or isinstance(value, datetime):
        return value
    if isinstance(value, str):
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    return None


async def _find_credential_account(auth: BetterAuth, user_id: str) -> dict[str, Any] | None:
    return await auth.adapter.find_one(
        "account", [Where("userId", user_id), Where("providerId", "credential")]
    )


async def _should_require_password(
    auth: BetterAuth, user_id: str, allow_passwordless: bool
) -> bool:
    """TS ``shouldRequirePassword`` — always require unless ``allow_passwordless`` and the
    user has no credential account with a password."""
    if not allow_passwordless:
        return True
    account = await _find_credential_account(auth, user_id)
    return bool(account and account.get("password"))


async def _password_valid(auth: BetterAuth, user_id: str, password: str) -> bool:
    account = await _find_credential_account(auth, user_id)
    if not account or not account.get("password"):
        return False
    return await asyncio.to_thread(verify_password, account["password"], password)


#: the request's ``(required, trust cookie)``, see ``requires_second_factor``
_STATE_ATTR = "_two_factor_state"


class _Challenge:
    """The result of :meth:`TwoFactorPlugin._verify_two_factor` — a sign-in 2FA challenge
    (cookie present, no session) or an authenticated re-verification. Mirrors TS
    ``verifyTwoFactor(ctx)``'s ``{valid, invalid, session, key, beginAttempt}``."""

    def __init__(
        self,
        plugin: TwoFactorPlugin,
        *,
        is_sign_in: bool,
        user: dict[str, Any],
        session: dict[str, Any],
        identifier: str | None,
        key: str,
        dont_remember: bool,
        expires_at: datetime | None,
    ) -> None:
        self.plugin = plugin
        self.is_sign_in = is_sign_in
        self.user = user
        self.session = session
        self.identifier = identifier
        self.key = key
        self.dont_remember = dont_remember
        self.expires_at = expires_at

    def invalid(self, error_key: str) -> None:
        raise _err(401, error_key)

    async def begin_attempt(self, allowed: int) -> _Attempt:
        """Consume the per-challenge counter as the atomic race gate; a spent budget
        cancels the whole challenge (TS ``beginAttempt``). Re-verify is uncapped."""
        if not self.is_sign_in:
            return _Attempt(_noop, _noop)
        assert self.identifier is not None  # sign-in challenge always has an identifier
        auth = self.plugin.auth
        counter_id = f"2fa-attempts-{self.identifier}"
        try:
            consumed = await auth.internal.consume_verification_value(counter_id)
        except Exception:
            consumed = None
        if not consumed:
            raise _err(401, "INVALID_TWO_FACTOR_COOKIE")
        try:
            parsed = int(consumed["value"])
        except (TypeError, ValueError):
            parsed = -1
        attempts = parsed if parsed >= 0 else allowed
        if attempts >= allowed:
            # Budget spent: cancel the whole challenge so every factor must restart. A
            # failed cancel fails closed (TS verify-two-factor.ts:164-174).
            try:
                await auth.internal.consume_verification_value(self.identifier)
            except Exception as exc:
                raise APIError(
                    500,
                    "FAILED_TO_INVALIDATE_TWO_FACTOR_CHALLENGE",
                    "Failed to invalidate two-factor challenge",
                ) from exc
            raise _err(400, "TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE")
        expires_at = self.expires_at

        async def rearm(count: int) -> None:
            with contextlib.suppress(Exception):
                await auth.internal.create_verification_value(
                    {"value": str(count), "identifier": counter_id, "expiresAt": expires_at}
                )

        async def record_failure() -> None:
            await rearm(attempts + 1)

        async def restore() -> None:
            await rearm(attempts)

        return _Attempt(record_failure, restore)

    async def _consume(self) -> dict[str, Any]:
        # The 2FA challenge is single-use and time-bounded: burn it atomically before
        # completing so a stale replay or a concurrent second use cannot each succeed.
        # The consume returns None for an expired/already-consumed row.
        assert self.identifier is not None  # sign-in challenge always has an identifier
        consumed = await self.plugin.auth.internal.consume_verification_value(self.identifier)
        if not consumed or consumed["value"] != self.user["id"]:
            # ponytail: the consumed row is deleted, so the cookie is now inert; we skip an
            # active clear because APIError responses don't carry cookies in this port.
            raise _err(401, "INVALID_TWO_FACTOR_COOKIE")
        return consumed

    async def complete(self) -> list[str]:
        """Burn a sign-in challenge without minting a session; return the cookies to set
        (TS ``completeChallenge``, 234a09f63). Re-verification has nothing to burn."""
        if not self.is_sign_in:
            return []
        await self._consume()
        return [clear_cookie(self.plugin.auth, TWO_FACTOR_COOKIE_NAME)]

    async def valid(
        self, ctx: Ctx, *, trust_device: bool = False, extra_cookies: list[str] | None = None
    ) -> AuthResponse:
        """Mint the session (sign-in) or return ``{token, user}`` (re-verify)."""
        auth = self.plugin.auth
        if not self.is_sign_in:
            resp = AuthResponse(
                body={
                    "token": self.session["session"]["token"],
                    "user": auth.parse_user_output(self.user),
                }
            )
            for cookie in extra_cookies or []:
                resp.set_cookie(cookie)
            return resp

        consumed = await self._consume()
        session, cookies = await create_session(
            auth,
            consumed["value"],
            ctx.request,
            remember_me=not self.dont_remember,
            user=self.user,
            ctx=ctx,
        )
        resp = AuthResponse(
            body={"token": session["token"], "user": auth.parse_user_output(self.user)}
        )
        for cookie in cookies:
            resp.set_cookie(cookie)
        resp.set_cookie(clear_cookie(auth, TWO_FACTOR_COOKIE_NAME))
        trust = await self.plugin._make_trust_cookie(self.user["id"]) if trust_device else None
        if trust is not None:  # a vetoed trust record leaves the device untrusted
            resp.set_cookie(trust)
            resp.set_cookie(clear_cookie(auth, "dont_remember"))
        return resp


async def _noop() -> None:
    return None


class _Attempt:
    def __init__(self, record_failure: Any, restore: Any) -> None:
        self.record_failure = record_failure
        self.restore = restore


class TwoFactorPlugin(Plugin):
    """Port of TS ``twoFactor(options)``. Sub-options are snake_case dicts mirroring the TS
    option groups (``totp_options``, ``otp_options``, ``backup_code_options``,
    ``account_lockout``)."""

    id = "two-factor"
    error_codes: ClassVar[dict[str, str]] = ERROR_CODES

    def __init__(
        self,
        *,
        issuer: str | None = None,
        two_factor_table: str = "twoFactor",
        totp_options: dict[str, Any] | None = None,
        otp_options: dict[str, Any] | None = None,
        backup_code_options: dict[str, Any] | None = None,
        skip_verification_on_enable: bool = False,
        allow_passwordless: bool = False,
        allow_unverified_email: bool = False,
        two_factor_cookie_max_age: int = 600,
        trust_device_max_age: int = TRUST_DEVICE_COOKIE_MAX_AGE,
        account_lockout: dict[str, Any] | None = None,
    ) -> None:
        self.issuer = issuer
        self.table = two_factor_table
        self.skip_verification_on_enable = skip_verification_on_enable
        self.allow_passwordless = allow_passwordless
        #: ours: enabling is refused while the email is unverified, so someone who signed
        #: up with another person's address cannot lock the real owner out with a second
        #: factor. Proving the email removes a second factor set before (internal_adapter
        #: ``_strip_unproven_access``).
        self.allow_unverified_email = allow_unverified_email
        self.two_factor_cookie_max_age = two_factor_cookie_max_age
        self.trust_device_max_age = trust_device_max_age
        self.account_lockout = account_lockout or {}

        totp = totp_options or {}
        self._totp_digits = totp.get("digits") or 6
        self._totp_period = totp.get("period") or 30
        self._totp_disable = bool(totp.get("disable"))
        self._totp_allow_passwordless = totp.get("allow_passwordless", allow_passwordless)

        otp = otp_options or {}
        self._otp_digits = otp.get("digits") or 6
        self._otp_period_seconds = (otp.get("period") or 3) * 60
        self._otp_allowed_attempts = otp.get("allowed_attempts") or 5
        self._otp_store: Any = otp.get("store_otp", "plain")
        self._otp_send = otp.get("send_otp")

        backup = backup_code_options or {}
        self._backup_amount = backup.get("amount", 10)
        self._backup_length = backup.get("length", 10)
        self._backup_store: Any = backup.get("store_backup_codes", "encrypted")
        self._backup_custom_generate = backup.get("custom_backup_codes_generate")
        self._backup_allow_passwordless = backup.get("allow_passwordless", allow_passwordless)

        # Instance schema (overrides the base ClassVar) — the table name is configurable, so
        # the model key must match ``self.table`` (TS ``mergeSchema`` with ``modelName``).
        self.schema: Schema = {
            "user": {
                "twoFactorEnabled": Field("boolean", required=False, default=False, input=False),
            },
            self.table: {
                "secret": Field("string", required=True, returned=False, index=True),
                "backupCodes": Field("string", required=True, returned=False),
                "userId": Field(
                    "string",
                    required=True,
                    returned=False,
                    references=Reference("user", "id"),
                    index=True,
                ),
                "verified": Field("boolean", required=False, default=True, input=False),
                "failedVerificationCount": Field(
                    "number", required=False, default=0, input=False, returned=False
                ),
                "lockedUntil": Field("datetime", required=False, input=False, returned=False),
            },
        }
        self._auth: BetterAuth | None = None

    @property
    def auth(self) -> BetterAuth:
        assert self._auth is not None, "plugin.init() has not run yet"
        return self._auth

    # --- lifecycle --------------------------------------------------------------------

    def init(self, auth: BetterAuth) -> None:
        self._auth = auth
        # a second factor set up before the email was proven goes when it is
        auth.internal.unproven_credentials.append((self.table, "userId"))

    def _assert_email_verified(self, user: dict[str, Any]) -> None:
        if not self.allow_unverified_email and not user.get("emailVerified"):
            raise _err(403, "EMAIL_NOT_VERIFIED")

    def routes(self) -> list[tuple[str, str, Any]]:
        return [
            ("POST", "/two-factor/enable", self._route_enable),
            ("POST", "/two-factor/disable", self._route_disable),
            ("POST", "/two-factor/get-totp-uri", self._route_get_totp_uri),
            ("POST", "/two-factor/verify-totp", self._route_verify_totp),
            ("POST", "/two-factor/send-otp", self._route_send_otp),
            ("POST", "/two-factor/verify-otp", self._route_verify_otp),
            ("POST", "/two-factor/verify-backup-code", self._route_verify_backup_code),
            ("POST", "/two-factor/generate-backup-codes", self._route_generate_backup_codes),
        ]

    def hooks(self) -> HookSet:
        return HookSet(after=[PluginHook(self._sign_in_matcher, self._after_sign_in)])

    def rate_limit(self) -> list[RateLimitRule]:
        return [
            RateLimitRule(window=10, max=3, path_matcher=lambda p: p.startswith("/two-factor/"))
        ]

    # --- password gate ----------------------------------------------------------------

    async def _require_password(
        self, user_id: str, password: str | None, allow_passwordless: bool
    ) -> None:
        if not await _should_require_password(self.auth, user_id, allow_passwordless):
            return
        if not password:
            raise APIError(400, "INVALID_PASSWORD", "Invalid password")
        assert_password_not_too_long(self.auth, password)  # utils/password.ts:31/48
        if not await _password_valid(self.auth, user_id, password):
            raise APIError(400, "INVALID_PASSWORD", "Invalid password")

    def _decrypt_totp_secret(self, stored: str) -> str | bytes:
        """TS ``decryptTOTPSecret`` (totp/index.ts:66): a secret imported from another provider
        is stored as ``base32:<secret>`` and used as its decoded bytes; generated secrets
        never contain ``:``."""
        secret = symmetric_decrypt(self.auth.secret_config, stored)
        if not secret.startswith("base32:"):
            return secret
        encoded = secret[len("base32:") :].upper()
        return base64.b32decode(encoded + "=" * (-len(encoded) % 8))

    async def _session(self, ctx: Ctx) -> dict[str, Any]:
        result, _cookies = await get_session(self.auth, ctx.request)
        if result is None or not result.get("session"):
            raise APIError(401, "UNAUTHORIZED", "Unauthorized")
        return result

    # --- backup codes -----------------------------------------------------------------

    def _generate_backup_codes(self) -> list[str]:
        if self._backup_custom_generate is not None:
            return list(self._backup_custom_generate())
        codes = []
        for _ in range(self._backup_amount):
            code = generate_random_string(self._backup_length, _BACKUP_ALPHABET)
            codes.append(f"{code[:5]}-{code[5:]}")
        return codes

    async def _encode_backup_codes(self, codes: list[str]) -> str:
        payload = json.dumps(codes)
        store = self._backup_store
        if store == "encrypted":
            return symmetric_encrypt(self.auth.secret, payload)
        if isinstance(store, dict) and "encrypt" in store:
            return await _maybe_await(store["encrypt"](payload))
        return payload

    async def _decode_backup_codes(self, stored: str) -> list[str] | None:
        store = self._backup_store
        if store == "encrypted":
            decrypted = symmetric_decrypt(self.auth.secret_config, stored)
        elif isinstance(store, dict) and "decrypt" in store:
            decrypted = await _maybe_await(store["decrypt"](stored))
        else:
            decrypted = stored
        try:
            result = json.loads(decrypted)
        except (ValueError, TypeError):
            return None
        return result if isinstance(result, list) else None

    # --- OTP storage ------------------------------------------------------------------

    async def _store_otp(self, code: str) -> str:
        store = self._otp_store
        if store == "hashed":
            return default_key_hasher(code)
        if isinstance(store, dict) and "hash" in store:
            return await _maybe_await(store["hash"](code))
        if isinstance(store, dict) and "encrypt" in store:
            return await _maybe_await(store["encrypt"](code))
        if store == "encrypted":
            return symmetric_encrypt(self.auth.secret, code)
        return code

    async def _compare_otp(self, stored: str, provided: str) -> bool:
        store = self._otp_store
        if store == "hashed":
            return same_text(stored, default_key_hasher(provided))
        if isinstance(store, dict) and "hash" in store:
            return same_text(stored, await _maybe_await(store["hash"](provided)))
        if isinstance(store, dict) and "decrypt" in store:
            plain = await _maybe_await(store["decrypt"](stored))
            return hmac.compare_digest(plain.encode(), provided.encode())
        if store == "encrypted":
            plain = symmetric_decrypt(self.auth.secret_config, stored)
            return hmac.compare_digest(plain.encode(), provided.encode())
        return hmac.compare_digest(stored.encode(), provided.encode())

    # --- account lockout --------------------------------------------------------------

    def _lockout(self) -> tuple[bool, int, int]:
        cfg = self.account_lockout
        return (
            cfg.get("enabled", True),
            cfg.get("max_failed_attempts", DEFAULT_ACCOUNT_LOCKOUT_MAX_FAILED_ATTEMPTS),
            cfg.get("duration_seconds", DEFAULT_ACCOUNT_LOCKOUT_DURATION_SECONDS),
        )

    async def _assert_not_locked(self, tf: dict[str, Any]) -> None:
        enabled, _max, _dur = self._lockout()
        locked_until = _as_datetime(tf.get("lockedUntil"))
        if not enabled or locked_until is None:
            return
        if locked_until > utcnow():
            raise _err(429, "ACCOUNT_TEMPORARILY_LOCKED")
        # Clear the expired lock, guarded so a concurrently-set lock is not wiped.
        await self.auth.adapter.increment_one(
            self.table,
            [Where("id", tf["id"]), Where("lockedUntil", utcnow(), "lte")],
            increment={},
            set={"failedVerificationCount": 0, "lockedUntil": None},
        )

    async def _record_failure(self, tf: dict[str, Any]) -> None:
        enabled, max_failed, duration = self._lockout()
        if not enabled:
            return
        updated = await self.auth.adapter.increment_one(
            self.table, [Where("id", tf["id"])], increment={"failedVerificationCount": 1}
        )
        if (updated or {}).get("failedVerificationCount", 0) >= max_failed:
            # Guarded so a concurrent reset cannot be overwritten by a stale lock
            # (TS verify-two-factor.ts:284-297).
            await self.auth.adapter.increment_one(
                self.table,
                [Where("id", tf["id"]), Where("failedVerificationCount", max_failed, "gte")],
                increment={},
                set={"lockedUntil": utcnow() + timedelta(seconds=duration)},
            )

    async def _reset_failures(self, tf: dict[str, Any]) -> None:
        enabled, _max, _dur = self._lockout()
        if not enabled:
            return
        await self.auth.adapter.update(
            self.table, [Where("id", tf["id"])], {"failedVerificationCount": 0, "lockedUntil": None}
        )

    # --- verify-two-factor challenge --------------------------------------------------

    async def _verify_two_factor(self, ctx: Ctx) -> _Challenge:
        auth = self.auth
        result = await ctx.get_authoritative_session(allow_outside_store=True)
        if result is not None and result.get("session"):
            user = result["user"]
            key = f"{user['id']}!{result['session']['id']}"
            return _Challenge(
                self,
                is_sign_in=False,
                user=user,
                session=result,
                identifier=None,
                key=key,
                dont_remember=False,
                expires_at=None,
            )
        # sign-in challenge: read the signed two_factor cookie (its value is the identifier)
        raw = ctx.request.cookies().get(cookie_name(auth, TWO_FACTOR_COOKIE_NAME))
        identifier = unsign_value(auth.verification_secrets, raw) if raw else None
        if not identifier:
            raise _err(401, "INVALID_TWO_FACTOR_COOKIE")
        verification = await auth.internal.find_verification_value(identifier)
        # TS verify-two-factor.ts (d34e6b130): an expired challenge row is no challenge.
        expires = _as_datetime(verification["expiresAt"]) if verification else None
        if not verification or expires is None or expires <= utcnow():
            raise _err(401, "INVALID_TWO_FACTOR_COOKIE")
        user = await auth.adapter.find_one("user", [Where("id", verification["value"])])
        if not user:
            raise _err(401, "INVALID_TWO_FACTOR_COOKIE")
        dont_remember = cookie_name(auth, "dont_remember") in ctx.request.cookies()
        return _Challenge(
            self,
            is_sign_in=True,
            user=user,
            session={"session": None, "user": user},
            identifier=identifier,
            key=identifier,
            dont_remember=dont_remember,
            expires_at=verification["expiresAt"],
        )

    # --- enable / disable -------------------------------------------------------------

    async def _route_enable(self, ctx: Ctx) -> AuthResponse:
        # Enabling replaces the session, so a cached cookie must not outlive a revocation.
        result = await ctx.require_authoritative_session(allow_outside_store=True)
        user = result["user"]
        self._assert_email_verified(user)
        body = ctx.body()
        await self._require_password(user["id"], body.get("password"), self.allow_passwordless)
        # TS two-factor/index.ts:72 `method: z.enum(["otp", "totp"]).default("totp")`.
        method = body.get("method", "totp")
        if method not in ("otp", "totp"):
            raise APIError(400, "INVALID_BODY", "method must be 'otp' or 'totp'")
        if method == "otp" and not self._otp_send:
            raise _err(400, "OTP_NOT_CONFIGURED")
        if method == "totp" and self._totp_disable:
            raise _err(400, "TOTP_NOT_CONFIGURED")

        async def enable_user() -> list[str]:
            updated = await self.auth.internal.update_user(user["id"], {"twoFactorEnabled": True})
            assert updated is not None
            _new_session, cookies = await self._replace_session(ctx, result["session"], updated)
            return cookies

        cookies: list[str] = []
        if method == "otp":
            # OTP enablement is immediate and needs no twoFactor row (index.ts:210-229).
            resp = AuthResponse(body={"method": "otp"})
            for cookie in await enable_user():
                resp.set_cookie(cookie)
            return resp

        existing = await self.auth.adapter.find_one(self.table, [Where("userId", user["id"])])
        if existing and existing.get("verified") is not False:
            raise _err(400, "TOTP_ALREADY_ENABLED")  # index.ts:231-242
        codes = self._generate_backup_codes()
        encrypted_codes = await self._encode_backup_codes(codes)
        secret = generate_random_string(32)
        encrypted_secret = symmetric_encrypt(self.auth.secret, secret)
        if self.skip_verification_on_enable:
            cookies = await enable_user()
        totp_data = {
            "secret": encrypted_secret,
            "backupCodes": encrypted_codes,
            "verified": self.skip_verification_on_enable,
        }
        if existing:
            # Restart an unverified enrollment in place (index.ts:278-283).
            await self.auth.adapter.update(self.table, [Where("id", existing["id"])], totp_data)
        else:
            await self.auth.adapter.create(self.table, {**totp_data, "userId": user["id"]})
        issuer = body.get("issuer") or self.issuer or DEFAULT_APP_NAME
        uri = otpauth_url(
            secret, issuer, user["email"], digits=self._totp_digits, period=self._totp_period
        )
        resp = AuthResponse(body={"method": "totp", "totpURI": uri, "backupCodes": codes})
        for cookie in cookies:
            resp.set_cookie(cookie)
        return resp

    async def _route_disable(self, ctx: Ctx) -> AuthResponse:
        # Sensitive: a DB-backed (cache-bypassing) session so a replayed cookie-cache
        # payload cannot authorize it.
        result = await ctx.require_authoritative_session(allow_outside_store=True)
        user = result["user"]
        body = ctx.body()
        await self._require_password(user["id"], body.get("password"), self.allow_passwordless)

        updated = await self.auth.internal.update_user(user["id"], {"twoFactorEnabled": False})
        assert updated is not None
        await self.auth.adapter.delete_many(self.table, [Where("userId", updated["id"])])
        _new_session, cookies = await self._replace_session(ctx, result["session"], updated)

        resp = AuthResponse(body={"status": True})
        for cookie in cookies:
            resp.set_cookie(cookie)
        # revoke the trust-device record + cookie
        raw = ctx.request.cookies().get(cookie_name(self.auth, TRUST_DEVICE_COOKIE_NAME))
        trust = unsign_value(self.auth.verification_secrets, raw) if raw else None
        if trust:
            _token, _sep, trust_id = trust.partition("!")
            if trust_id:
                await self.auth.internal.delete_verification_by_identifier(trust_id)
            resp.set_cookie(clear_cookie(self.auth, TRUST_DEVICE_COOKIE_NAME))
        return resp

    # --- TOTP -------------------------------------------------------------------------

    async def _route_get_totp_uri(self, ctx: Ctx) -> AuthResponse:
        if self._totp_disable:
            raise APIError(400, "TOTP_NOT_CONFIGURED", "totp isn't configured")
        result = await self._session(ctx)
        user = result["user"]
        tf = await self.auth.adapter.find_one(self.table, [Where("userId", user["id"])])
        if not tf:
            raise _err(400, "TOTP_NOT_ENABLED")
        secret = self._decrypt_totp_secret(tf["secret"])
        await self._require_password(
            user["id"], ctx.body().get("password"), self._totp_allow_passwordless
        )
        uri = otpauth_url(
            secret,
            self.issuer or DEFAULT_APP_NAME,
            user["email"],
            digits=self._totp_digits,
            period=self._totp_period,
        )
        return AuthResponse(body={"totpURI": uri})

    async def _replace_session(
        self, ctx: Ctx, old: dict[str, Any], user: dict[str, Any]
    ) -> tuple[dict[str, Any], list[str]]:
        """A new session in place of ``old`` after 2FA changes, keeping its createdAt. A
        session built from an API key has no row to replace and must not turn into one
        (TS 9ec7f6cf1)."""
        if ctx._session_outside_store:
            return old, []
        session, cookies = await create_session(
            self.auth,
            user["id"],
            ctx.request,
            remember_me=True,
            user=user,
            ctx=ctx,
            created_at=_as_datetime(old.get("createdAt")),
        )
        await self.auth.internal.delete_session(old["token"])
        return session, cookies

    async def _claim_totp_step(self, two_factor_id: str, user_id: str, step: int) -> bool:
        """Record that a TOTP step was used; False when it already was, so each code
        verifies once (RFC 6238 section 5.2). Mirrors TS be9ef8506 ``claimTOTPStep``.

        Secondary-only verification storage counts the step with ``increment``. Database
        storage reserves a row whose primary key derives from the step, so a concurrent
        duplicate is refused; with ``generate_id`` "serial", False or a callable the id
        column type is unknown, so a plain row is written and only a later request sees it.
        """
        internal = self.auth.internal
        identifier = f"totp-used:{two_factor_id}:{step}"
        # One period past the window covers servers whose clock runs a little behind.
        expires_at = datetime.fromtimestamp((step + 3) * self._totp_period, timezone.utc)
        storage = internal.secondary_storage
        if storage is not None and not internal.verification_store_in_database:
            ttl = max(1, math.ceil(expires_at.timestamp() - time.time()))
            increment = getattr(storage, "increment", None)
            if increment is not None:
                return await increment(identifier, ttl) == 1
        # The paths below check then write. The lock makes that atomic in this process;
        # across processes only the reservation's primary key or ``increment`` is.
        async with internal._verification_consume_lock(identifier):
            if storage is not None and not internal.verification_store_in_database:
                # ponytail: one process only; storages should implement increment.
                if await storage.get(identifier) is not None:
                    return False
                await storage.set(identifier, "1", ttl)
                return True
            existing = await internal.find_verification_value(identifier)
            if existing:
                expires = _as_datetime(existing.get("expiresAt"))
                if expires is None or expires > utcnow():
                    return False
            generate_id = self.auth.adapter.advanced.generate_id
            if generate_id is True or generate_id == "uuid":
                return await internal.reserve_verification_value(identifier, user_id, expires_at)
            created = await internal.create_verification_value(
                {"identifier": identifier, "value": user_id, "expiresAt": expires_at}
            )
        if not created:
            raise BetterAuthError(
                "A verification create hook cancelled the record of a used TOTP code, "
                "so the code cannot be accepted."
            )
        return True

    async def _route_verify_totp(self, ctx: Ctx) -> AuthResponse:
        if self._totp_disable:
            raise APIError(400, "TOTP_NOT_CONFIGURED", "totp isn't configured")
        body = ctx.body()
        require_fields(body, "code")
        challenge = await self._verify_two_factor(ctx)
        user = challenge.user
        is_sign_in = challenge.is_sign_in
        tf = await self.auth.adapter.find_one(self.table, [Where("userId", user["id"])])
        if not tf:
            raise _err(400, "TOTP_NOT_ENABLED")
        # During sign-in, reject explicitly-unverified rows (abandoned enrollments); use
        # ``is False`` (not falsy) so null/absent pre-migration rows stay valid.
        if is_sign_in and tf.get("verified") is False:
            raise _err(400, "TOTP_NOT_ENABLED")
        if is_sign_in:
            await self._assert_not_locked(tf)
        attempt = (
            await challenge.begin_attempt(DEFAULT_TWO_FACTOR_ALLOWED_ATTEMPTS)
            if is_sign_in
            else None
        )
        try:
            decrypted = self._decrypt_totp_secret(tf["secret"])
            steps = totp_steps(
                body["code"], secret=decrypted, digits=self._totp_digits, period=self._totp_period
            )
            # A code whose step was already used fails like a wrong code. Ahead of TS: its
            # fix (be9ef8506) was reverted before 1.7.31 shipped; same storage keys.
            status = bool(steps)
            for step in steps:
                status = await self._claim_totp_step(tf["id"], user["id"], step) and status
        except Exception:
            if attempt:
                await attempt.restore()
            raise
        if not status:
            if attempt:
                await attempt.record_failure()
            if is_sign_in:
                await self._record_failure(tf)
            challenge.invalid("INVALID_CODE")
        if is_sign_in:
            await self._reset_failures(tf)

        # Enrollment mode: row exists but isn't verified yet.
        if tf.get("verified") is not True:
            if not user.get("twoFactorEnabled"):
                self._assert_email_verified(user)
                active = challenge.session["session"]
                updated = await self.auth.internal.update_user(
                    user["id"], {"twoFactorEnabled": True}
                )
                assert updated is not None
                new_session, cookies = await self._replace_session(ctx, active, updated)
                # Mark verified only after all session ops succeed (retry-safe).
                await self.auth.adapter.update(
                    self.table, [Where("id", tf["id"])], {"verified": True}
                )
                resp = AuthResponse(
                    body={
                        "token": new_session["token"],
                        "user": self.auth.parse_user_output(updated),
                    }
                )
                for cookie in cookies:
                    resp.set_cookie(cookie)
                return resp
            await self.auth.adapter.update(self.table, [Where("id", tf["id"])], {"verified": True})
        return await challenge.valid(ctx, trust_device=bool(body.get("trustDevice")))

    # --- OTP --------------------------------------------------------------------------

    async def _route_send_otp(self, ctx: Ctx) -> AuthResponse:
        if not self._otp_send:
            logger.error("send otp isn't configured. Please configure otpOptions.sendOTP.")
            raise APIError(400, "OTP_NOT_CONFIGURED", "otp isn't configured")
        challenge = await self._verify_two_factor(ctx)
        code = generate_random_string(self._otp_digits, "0123456789")
        stored = await self._store_otp(code)
        if not await self.auth.internal.create_verification_value(
            {
                "value": f"{stored}:0",
                "identifier": f"2fa-otp-{challenge.key}",
                "expiresAt": utcnow() + timedelta(seconds=self._otp_period_seconds),
            }
        ):
            raise verification_failed()  # bde96d18d
        await _maybe_await(self._otp_send({"user": challenge.user, "otp": code}, ctx))
        return AuthResponse(body={"status": True})

    async def _route_verify_otp(self, ctx: Ctx) -> AuthResponse:
        body = ctx.body()
        require_fields(body, "code")
        challenge = await self._verify_two_factor(ctx)
        is_sign_in = challenge.is_sign_in
        tf: dict[str, Any] | None = None
        if is_sign_in:
            tf = await self.auth.adapter.find_one(
                self.table, [Where("userId", challenge.user["id"])]
            )
            # OTP-only accounts have no row; the shared lockout applies only when one
            # exists (TS otp/index.ts:319-334).
            if tf:
                await self._assert_not_locked(tf)
        # Consume the OTP row atomically as the race gate.
        otp_identifier = f"2fa-otp-{challenge.key}"
        consumed = await self.auth.internal.consume_verification_value(otp_identifier)
        if not consumed:
            raise _err(400, "OTP_HAS_EXPIRED")
        stored_otp, _sep, counter = consumed["value"].partition(":")
        try:
            attempts = int(counter)
        except (TypeError, ValueError):
            attempts = 0
        if attempts >= self._otp_allowed_attempts:
            raise _err(400, "TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE")
        if await self._compare_otp(stored_otp, body["code"]):
            if tf:
                await self._reset_failures(tf)
            if not challenge.user.get("twoFactorEnabled"):
                self._assert_email_verified(challenge.user)
                active = challenge.session["session"]
                if not active:
                    raise APIError(400, "FAILED_TO_CREATE_SESSION", "failed to create session")
                updated = await self.auth.internal.update_user(
                    challenge.user["id"], {"twoFactorEnabled": True}
                )
                assert updated is not None
                new_session, cookies = await self._replace_session(ctx, active, updated)
                resp = AuthResponse(
                    body={
                        "token": new_session["token"],
                        "user": self.auth.parse_user_output(updated),
                    }
                )
                for cookie in cookies:
                    resp.set_cookie(cookie)
                return resp
            return await challenge.valid(ctx, trust_device=bool(body.get("trustDevice")))
        # Wrong code within budget: re-arm the row with the incremented counter + same expiry.
        # yields to a code resent while this guess was checked (61bfa16c5)
        await self.auth.internal.restore_verification_value(
            otp_identifier, f"{stored_otp}:{attempts + 1}", consumed
        )
        if tf:
            await self._record_failure(tf)
        challenge.invalid("INVALID_CODE")
        raise AssertionError("unreachable")  # invalid() always raises

    # --- backup codes -----------------------------------------------------------------

    async def _route_verify_backup_code(self, ctx: Ctx) -> AuthResponse:
        body = ctx.body()
        require_fields(body, "code")
        challenge = await self._verify_two_factor(ctx)
        user = challenge.user
        is_sign_in = challenge.is_sign_in
        tf = await self.auth.adapter.find_one(self.table, [Where("userId", user["id"])])
        if not tf:
            raise _err(400, "BACKUP_CODES_NOT_ENABLED")
        if is_sign_in:
            await self._assert_not_locked(tf)
        attempt = (
            await challenge.begin_attempt(DEFAULT_TWO_FACTOR_ALLOWED_ATTEMPTS)
            if is_sign_in
            else None
        )
        try:
            codes = await self._decode_backup_codes(tf["backupCodes"])
        except Exception:
            if attempt:
                await attempt.restore()
            raise
        code = body["code"]
        matched = codes is not None and code in codes
        updated_codes = [c for c in codes if c != code] if codes is not None else None
        if not matched or updated_codes is None:
            if attempt:
                await attempt.record_failure()
            if is_sign_in:
                await self._record_failure(tf)
            raise _err(401, "INVALID_BACKUP_CODE")

        encoded = await self._encode_backup_codes(updated_codes)
        # Rewrite the set minus the used code via a CAS guarded on the old value: a lost
        # race (concurrent use of the same code) → 409, so a code is single-use.
        updated = await self.auth.adapter.increment_one(
            self.table,
            [Where("id", tf["id"]), Where("backupCodes", tf["backupCodes"])],
            increment={},
            set={"backupCodes": encoded},
        )
        if not updated:
            raise APIError(409, "CONFLICT", "Failed to verify backup code. Please try again.")
        if is_sign_in:
            await self._reset_failures(tf)
        if not body.get("disableSession"):
            return await challenge.valid(ctx, trust_device=bool(body.get("trustDevice")))
        cookies = await challenge.complete()
        session = challenge.session["session"]
        resp = AuthResponse(
            body={
                "token": session["token"] if session else None,
                "user": self.auth.parse_user_output(user),
            }
        )
        for cookie in cookies:
            resp.set_cookie(cookie)
        return resp

    async def _route_generate_backup_codes(self, ctx: Ctx) -> AuthResponse:
        # a cached session can predate enrollment: read the stored user (d079059d5)
        result = await ctx.require_authoritative_session(allow_outside_store=True)
        user = result["user"]
        if not user.get("twoFactorEnabled"):
            raise _err(400, "TWO_FACTOR_NOT_ENABLED")
        await self._require_password(
            user["id"], ctx.body().get("password"), self._backup_allow_passwordless
        )
        tf = await self.auth.adapter.find_one(self.table, [Where("userId", user["id"])])
        if not tf:
            raise _err(400, "TWO_FACTOR_NOT_ENABLED")
        codes = self._generate_backup_codes()
        encoded = await self._encode_backup_codes(codes)
        await self.auth.adapter.update(
            self.table, [Where("id", tf["id"])], {"backupCodes": encoded}
        )
        return AuthResponse(body={"status": True, "backupCodes": codes})

    # --- server-only (not HTTP-dispatchable) ------------------------------------------

    async def view_backup_codes(self, user_id: str) -> dict[str, Any]:
        """TS server-only ``viewBackupCodes`` — the user's decrypted backup codes."""
        tf = await self.auth.adapter.find_one(self.table, [Where("userId", user_id)])
        if not tf:
            raise _err(400, "BACKUP_CODES_NOT_ENABLED")
        codes = await self._decode_backup_codes(tf["backupCodes"])
        if codes is None:
            raise _err(400, "INVALID_BACKUP_CODE")
        return {"status": True, "backupCodes": codes}

    async def generate_totp_code(self, secret: str) -> dict[str, str]:
        """TS server-only ``generateTOTP`` — a current TOTP code for ``secret``."""
        if self._totp_disable:
            raise APIError(400, "TOTP_NOT_CONFIGURED", "totp isn't configured")
        return {"code": generate_totp(secret, digits=self._totp_digits, period=self._totp_period)}

    # --- trust device / sign-in gate --------------------------------------------------

    async def _make_trust_cookie(self, user_id: str) -> str | None:
        """None when a ``verification.create.before`` hook vetoed the record (bde96d18d)."""
        auth = self.auth
        max_age = self.trust_device_max_age
        trust_id = f"trust-device-{generate_random_string(32)}"
        token = sign_hmac_b64url(auth.secret, f"{user_id}!{trust_id}")
        if not await auth.internal.create_verification_value(
            {
                "value": user_id,
                "identifier": trust_id,
                "expiresAt": utcnow() + timedelta(seconds=max_age),
            }
        ):
            return None
        return build_cookie(
            auth,
            sign_value(auth.secret, f"{token}!{trust_id}"),
            max_age,
            TRUST_DEVICE_COOKIE_NAME,
        )

    def _sign_in_matcher(self, ctx: Ctx) -> bool:
        return ctx.request.path in (
            "/sign-in/email",
            "/sign-in/username",
            "/sign-in/phone-number",
        )

    def _scrub_session_cookies(self, response: AuthResponse) -> None:
        """Drop the credential sign-in's session_token/session_data Set-Cookie headers and
        replace them with explicit clears, so no valid signed session cookie leaks on a
        2FA-required sign-in. The same token may already sit in what the bearer,
        one-time-token and multi-session plugins add."""
        auth = self.auth
        session_name = cookie_name(auth, "session_token")
        data_name = cookie_name(auth, "session_data")
        kept: list[tuple[str, str]] = []
        for header, value in response.headers:
            if header.lower() in ("set-auth-token", "set-ott"):
                continue
            if header.lower() == "set-cookie":
                name = value.split("=", 1)[0]
                if name in (session_name, data_name) or name.startswith(
                    (data_name + ".", session_name + "_multi-")
                ):
                    continue
            kept.append((header, value))
        response.headers = kept
        response.set_cookie(clear_cookie(auth, "session_token"))
        response.set_cookie(clear_cookie(auth, "session_data"))

    async def requires_second_factor(self, ctx: Ctx) -> bool:
        """Whether the sign-in this request just completed still needs its second factor
        (TS v1.7.30 ``shouldRequireTwoFactor``). Plugins that act on a new session ask
        before this plugin's own hook has run; the answer is kept for the request, since
        that hook then replaces the trusted device's record."""
        state = getattr(ctx, _STATE_ATTR, None)
        if state is None:
            state = await self._second_factor_state(ctx)
            setattr(ctx, _STATE_ATTR, state)
        return state[0]

    async def _second_factor_state(self, ctx: Ctx) -> tuple[bool, str | None]:
        """``(required, trust cookie)``. A valid HMAC plus a live server record is a trusted
        device."""
        auth = self.auth
        user = (ctx.new_session or {}).get("user") or {}
        if not self._sign_in_matcher(ctx) or not user.get("twoFactorEnabled"):
            return False, None
        raw = ctx.request.cookies().get(cookie_name(auth, TRUST_DEVICE_COOKIE_NAME))
        trust_cookie = unsign_value(auth.verification_secrets, raw) if raw else None
        token, _sep, trust_id = (trust_cookie or "").partition("!")
        if not token or not trust_id:
            return True, trust_cookie
        signed = f"{user['id']}!{trust_id}"
        if not any(
            hmac.compare_digest(token.encode(), sign_hmac_b64url(key, signed).encode())
            for key in auth.verification_secrets
        ):
            return True, trust_cookie
        record = await auth.internal.find_verification_value(trust_id)
        expires = _as_datetime(record["expiresAt"]) if record else None
        trusted = (
            record is not None
            and record["value"] == user["id"]
            and expires is not None
            and expires > utcnow()
        )
        return not trusted, trust_cookie

    async def _after_sign_in(self, ctx: Ctx) -> AuthResponse | None:
        data = ctx.new_session
        if data is None:
            return None
        user = data.get("user") or {}
        if not user.get("twoFactorEnabled"):
            return None
        auth = self.auth
        required = await self.requires_second_factor(ctx)
        trust_cookie = getattr(ctx, _STATE_ATTR)[1]
        if not required:  # trusted device: rotate its record and let the sign-in proceed
            trust_id = trust_cookie.partition("!")[2]
            await auth.internal.delete_verification_by_identifier(trust_id)
            trust = await self._make_trust_cookie(user["id"])
            ctx.response.set_cookie(trust or clear_cookie(auth, TRUST_DEVICE_COOKIE_NAME))
            return None
        if trust_cookie:
            ctx.response.set_cookie(clear_cookie(auth, TRUST_DEVICE_COOKIE_NAME))

        # Delete the just-created session and reset newSession so downstream hooks don't see
        # a session that no longer exists, then arm the 2FA challenge.
        await auth.internal.delete_session(data["session"]["token"])
        ctx.new_session = None

        max_age = self.two_factor_cookie_max_age
        identifier = f"2fa-{generate_random_string(20)}"
        expires_at = utcnow() + timedelta(seconds=max_age)
        if not await auth.internal.create_verification_value(
            {"value": user["id"], "identifier": identifier, "expiresAt": expires_at}
        ):
            raise verification_failed()  # bde96d18d: no challenge that can never verify
        tf = await auth.adapter.find_one(self.table, [Where("userId", user["id"])])
        counter = await auth.internal.create_verification_value(
            {"value": "0", "identifier": f"2fa-attempts-{identifier}", "expiresAt": expires_at}
        )
        if not counter and tf:  # index.ts:615
            await auth.internal.delete_verification_by_identifier(identifier)
            raise verification_failed()

        self._scrub_session_cookies(ctx.response)
        ctx.response.set_cookie(
            build_cookie(auth, sign_value(auth.secret, identifier), max_age, TWO_FACTOR_COOKIE_NAME)
        )

        methods: list[str] = []
        if not self._totp_disable and tf and tf.get("verified") is not False:
            methods.append("totp")
        if self._otp_send:
            methods.append("otp")

        ctx.response.status = 200
        ctx.response.body = {"twoFactorRedirect": True, "twoFactorMethods": methods}
        ctx.response.media_type = None
        return ctx.response


__all__ = ["ERROR_CODES", "TWO_FACTOR_ERROR_CODES", "TwoFactorPlugin"]
