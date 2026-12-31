"""Core endpoint handlers, mirroring better-auth's routes and response shapes."""

from __future__ import annotations

import asyncio
import inspect
import logging
import re
from collections.abc import Callable
from datetime import timedelta
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

import httpx
import jwt as pyjwt

from .adapters.base import NO_LIMIT, Where
from .base_url import append_query_params
from .config import UserOptions
from .crypto import (
    decode_email_verification_token,
    dummy_verify,
    generate_id,
    generate_random_string,
    sign_email_verification_token,
    verify_password,
)
from .oauth import (
    OAuthFetchError,
    OAuthTokens,
    get_access_token,
    link_social,
    oauth_callback,
    refresh_token,
    sign_in_social,
)
from .oauth.flow import (
    _decrypt as decrypt_oauth_token,
)
from .oauth.flow import (
    _valid_access_token,
    account_selection,
    parse_stored_scopes,
    resolve_user_account,
)
from .session import (
    create_session,
    delete_session_cookies,
    get_session,
    read_token,
    set_session_cookies,
    utcnow,
)
from .types import APIError, AuthResponse, Ctx, no_store_headers

if TYPE_CHECKING:
    from .auth import BetterAuth

logger = logging.getLogger("better_auth")

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+\Z")


def require_fields(body: dict[str, Any], *names: str) -> None:
    for name in names:
        if body.get(name) in (None, ""):
            raise APIError(400, "INVALID_BODY", f"'{name}' is required")
        if not isinstance(body[name], str):
            raise APIError(400, "INVALID_BODY", f"'{name}' must be a string")


def validate_email(email: str) -> str:
    if not EMAIL_RE.match(email):
        raise APIError(400, "INVALID_EMAIL", "Invalid email")
    return email.lower()


def assert_password_not_too_long(auth: BetterAuth, password: str) -> None:
    """TS utils/password.ts:14 ``assertPasswordNotTooLong``: every endpoint that verifies
    a password calls this before any scrypt work, so oversized input is never hashed.
    The type is checked here too: a JSON list or number reaching scrypt would be a 500."""
    if not isinstance(password, str):
        raise APIError(400, "INVALID_BODY", "Password must be a string")
    if len(password) > auth.email_and_password.max_password_length:
        raise APIError(400, "PASSWORD_TOO_LONG", "Password too long")


def validate_password(ctx: Ctx, password: str) -> None:
    if len(password) < ctx.auth.email_and_password.min_password_length:
        raise APIError(400, "PASSWORD_TOO_SHORT", "Password too short")
    assert_password_not_too_long(ctx.auth, password)


def _require_email_password_enabled(ctx: Ctx) -> None:
    if not ctx.auth.email_and_password.enabled:
        raise APIError(400, "EMAIL_PASSWORD_DISABLED", "Email and password is not enabled")


async def _credential_account(ctx: Ctx, user_id: str) -> dict[str, Any] | None:
    """``findCredentialAccount`` (internal-adapter.ts:1182-1191, v1.7.6): the credential
    account is keyed by the user id, so a row with another ``accountId`` is not it."""
    return await ctx.adapter.find_one(
        "account",
        [
            Where("userId", user_id),
            Where("providerId", "credential"),
            Where("accountId", user_id),
        ],
    )


async def _send_verification_email(ctx: Ctx, user: dict[str, Any], callback_url: str) -> bool:
    """Mints a signed HS256 JWT (no DB row — matches TS `email-verification.ts:15`,
    `createEmailVerificationToken`), so tokens are stateless and cross-runtime
    interoperable with a TS better-auth deployment sharing the same secret."""
    cfg = ctx.auth.email_verification
    if cfg.send_verification_email is None:
        return False
    token = sign_email_verification_token(
        ctx.auth.secret,
        user["email"],
        expires_in=cfg.expires_in,
        extra_payload={"userId": user["id"]},
    )
    url = (
        f"{ctx.auth.base_url}{ctx.auth.base_path}/verify-email"
        f"?token={token}&callbackURL={quote(callback_url, safe='')}"
    )
    await cfg.send_verification_email(user, url, token)
    return True


def _user_options(ctx: Ctx) -> UserOptions:
    return ctx.auth.user


def _verify_email_url(ctx: Ctx, token: str, callback_url: str) -> str:
    return (
        f"{ctx.auth.base_url}{ctx.auth.base_path}/verify-email"
        f"?token={token}&callbackURL={quote(callback_url, safe='')}"
    )


def _failed_to_update_user() -> APIError:
    return APIError(400, "FAILED_TO_UPDATE_USER", "Failed to update user")


async def _try_update_user(
    ctx: Ctx,
    user: dict[str, Any],
    changes: dict[str, Any],
    suppress: Callable[[dict[str, Any]], bool] | None = None,
) -> dict[str, Any] | None:
    """The stored row after the update, or None when a before-hook vetoed it, or left a
    payload ``suppress`` refuses (TS d5895a573 ``tryUpdatePersistedUser``). What goes into
    a session cookie comes from here, never from the request."""
    passed = False

    def on_write(data: dict[str, Any]) -> bool:
        nonlocal passed
        passed = not (suppress is not None and suppress(data))
        return passed

    updated = await ctx.internal.update(
        "user", [Where("id", user["id"])], changes, ctx=ctx, on_write=on_write
    )
    if not passed:
        return None
    if updated is not None:
        return updated
    stored = await ctx.adapter.find_one("user", [Where("id", user["id"])])
    if stored is None:
        raise _failed_to_update_user()
    return stored


async def _update_user_or_fail(
    ctx: Ctx, user: dict[str, Any], changes: dict[str, Any]
) -> dict[str, Any]:
    """TS 956eb2f14 ``updatePersistedUser``: a vetoed update is a 400."""
    updated = await _try_update_user(ctx, user, changes)
    if updated is None:
        raise _failed_to_update_user()
    return updated


# --- email & password -----------------------------------------------------------------


async def sign_up_email(ctx: Ctx) -> AuthResponse:
    cfg = ctx.auth.email_and_password
    if not cfg.enabled or cfg.disable_sign_up:
        raise APIError(
            400, "EMAIL_PASSWORD_SIGN_UP_DISABLED", "Email and password sign up is not enabled"
        )
    body = ctx.body()
    require_fields(body, "name", "email", "password")
    email = validate_email(body["email"])
    validate_password(ctx, body["password"])
    extra = ctx.auth.parse_user_input(body, "create")  # configured additionalFields

    # sign-up.ts:235 — enumeration protection: when verification is required or
    # auto-sign-in is disabled, an existing email must be indistinguishable from
    # a fresh sign-up (fabricated user, 200) rather than leaking existence via 422.
    should_return_generic_duplicate = cfg.require_email_verification or not cfg.auto_sign_in
    existing = await ctx.internal.find_user_by_email(email)
    if existing is not None:
        # equalize timing with the real-signup path (which also runs checks + hash)
        await ctx.auth.hash_password_checked(body["password"], ctx.request.path)
        if should_return_generic_duplicate:
            now = utcnow()
            synthetic_user = {
                **extra,
                "id": generate_id(),
                "name": body["name"],
                "email": email,
                "emailVerified": False,
                "image": body.get("image"),
                "createdAt": now,
                "updatedAt": now,
            }
            return AuthResponse(
                body={"token": None, "user": ctx.auth.parse_user_output(synthetic_user)}
            )
        raise APIError(
            422, "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL", "User already exists. Use another email."
        )

    now = utcnow()
    # check+hash BEFORE any write: a rejected password (e.g. haveibeenpwned) must not
    # leave an orphaned user row (TS sign-up.ts hashes first)
    password_hash = await ctx.auth.hash_password_checked(body["password"], ctx.request.path)
    user = {
        **extra,
        "id": generate_id(),
        "name": body["name"],
        "email": email,
        "emailVerified": False,  # input:false in better-auth — never taken from the body
        "image": body.get("image"),
        "createdAt": now,
        "updatedAt": now,
    }

    def opaque_or_fail() -> AuthResponse:
        # sign-up.ts (d5895a573): under generic-duplicate mode a gate rejection (403) or a
        # vetoed user or account gets the same opaque success as an existing email
        if should_return_generic_duplicate:
            return AuthResponse(
                body={
                    "token": None,
                    "user": ctx.auth.parse_user_output({**user, "id": generate_id()}),
                }
            )
        raise APIError(400, "FAILED_TO_CREATE_USER", "Failed to create user")

    try:
        # sign-up.ts:333-343: createUser with the email-password provisioning source
        created = await ctx.internal.create_user(
            user, source={"method": "email-password"}, ctx=ctx, force_allow_id=True
        )
    except APIError as error:
        if error.status == 403 and should_return_generic_duplicate:
            return opaque_or_fail()
        raise
    if created is None:  # a vetoed user: the adapter itself returns the row or raises
        return opaque_or_fail()
    user = created  # sign-up.ts:366-420: the rest of the flow uses the stored row
    account = await ctx.internal.create(
        "account",
        {
            "id": generate_id(),
            "accountId": user["id"],
            "providerId": "credential",
            "userId": user["id"],
            "password": password_hash,
            "createdAt": now,
            "updatedAt": now,
        },
        ctx=ctx,
    )
    if account is None:
        # TS 956eb2f14: a vetoed credential account takes its user with it, no session.
        # ponytail: the user's after-create hook has already run; a transaction around both
        # writes would hold it back (TS d5895a573 does), at the cost of the email send inside.
        await ctx.adapter.delete("user", [Where("id", user["id"])])
        return opaque_or_fail()

    if cfg.require_email_verification or ctx.auth.email_verification.send_on_sign_up:
        # TS 1c3410a5c: the user is saved, so a failed send is logged and the sign-up
        # stands (a user.create.before hook is the way to refuse one)
        try:
            await _send_verification_email(ctx, user, body.get("callbackURL") or "/")
        except Exception:
            logger.exception("Failed to send the sign-up verification email")

    if should_return_generic_duplicate:  # requireEmailVerification || autoSignIn===false
        return AuthResponse(body={"token": None, "user": ctx.auth.parse_user_output(user)})

    session, cookies = await create_session(
        ctx.auth, user["id"], ctx.request, body.get("rememberMe", True), ctx=ctx
    )
    response = AuthResponse(
        body={"token": session["token"], "user": ctx.auth.parse_user_output(user)}
    )
    for cookie in cookies:
        response.set_cookie(cookie)
    return response


async def sign_in_email(ctx: Ctx) -> AuthResponse:
    _require_email_password_enabled(ctx)
    body = ctx.body()
    require_fields(body, "email", "password")
    email = validate_email(body["email"])  # sign-in.ts:484
    password = body["password"]
    assert_password_not_too_long(ctx.auth, password)  # sign-in.ts:527

    user = await ctx.internal.find_user_by_email(email)
    if user is None:
        await asyncio.to_thread(dummy_verify, password)  # timing equalization, like better-auth
        raise APIError(401, "INVALID_EMAIL_OR_PASSWORD", "Invalid email or password")
    account = await _credential_account(ctx, user["id"])
    if account is None or not account.get("password"):
        await asyncio.to_thread(dummy_verify, password)
        raise APIError(401, "INVALID_EMAIL_OR_PASSWORD", "Invalid email or password")
    if not await asyncio.to_thread(verify_password, account["password"], password):
        raise APIError(401, "INVALID_EMAIL_OR_PASSWORD", "Invalid email or password")

    if ctx.auth.email_and_password.require_email_verification and not user["emailVerified"]:
        await _send_verification_email(ctx, user, body.get("callbackURL") or "/")
        raise APIError(403, "EMAIL_NOT_VERIFIED", "Email not verified")

    callback_url = body.get("callbackURL")
    if callback_url:
        ctx.auth.ensure_trusted_url(callback_url)
    session, cookies = await create_session(
        ctx.auth, user["id"], ctx.request, body.get("rememberMe", True), ctx=ctx
    )
    response = AuthResponse(
        body={
            "redirect": bool(callback_url),
            "token": session["token"],
            "url": callback_url,
            "user": ctx.auth.parse_user_output(user),
        }
    )
    for cookie in cookies:
        response.set_cookie(cookie)
    return response


# --- session --------------------------------------------------------------------------


def _query_flag(ctx: Ctx, name: str) -> bool:
    value = ctx.request.query.get(name)
    return value is not None and value not in ("false", "0")


async def get_session_handler(ctx: Ctx, is_post_request: bool = False) -> AuthResponse:
    result, cookies = await get_session(
        ctx.auth,
        ctx.request,
        disable_cache=_query_flag(ctx, "disableCookieCache"),
        disable_refresh=_query_flag(ctx, "disableRefresh"),
        is_post_request=is_post_request,
    )
    if result is not None:
        body = {
            "session": ctx.auth.parse_session_output(result["session"]),
            "user": ctx.auth.parse_user_output(result["user"]),
        }
        if "needsRefresh" in result:  # deferSessionRefresh read (session.ts:446-452)
            body["needsRefresh"] = result["needsRefresh"]
        result = body
    response = AuthResponse(
        body=result,
        headers=[("cache-control", "no-store"), ("pragma", "no-cache")],
    )
    for cookie in cookies:
        response.set_cookie(cookie)
    return response


async def get_session_post(ctx: Ctx) -> AuthResponse:
    """``/get-session`` is ``method: ["GET","POST"]`` (session.ts:36), but POST is only a
    session read when ``session.deferSessionRefresh`` is enabled — otherwise the handler
    throws (session.ts:82-86) with TS's verbatim code/message (core error/codes.ts:66-67).
    With the option on, POST is the write half: it performs the refresh and the expired-row
    cleanup that the deferred GET skipped."""
    if not ctx.auth.session_options.defer_session_refresh:
        raise APIError(
            405,
            "METHOD_NOT_ALLOWED_DEFER_SESSION_REQUIRED",
            "POST method requires deferSessionRefresh to be enabled in session config",
        )
    return await get_session_handler(ctx, is_post_request=True)


async def _provider_logout_url(ctx: Ctx, user_id: str, body: dict[str, Any]) -> str | None:
    """sign-out.ts:101-152 (430c89549): the end-session URL of the most recently updated
    linked account whose provider offers RP-initiated logout.

    A provider opts in with ``async create_end_session_url(*, id_token,
    post_logout_redirect_uri, state) -> str | None`` (TS ``createEndSessionURL``).
    """
    accounts = await ctx.adapter.find_many("account", [Where("userId", user_id)], limit=NO_LIMIT)
    providers = ctx.auth.social_providers
    logout_accounts = sorted(
        (
            a
            for a in accounts
            if callable(getattr(providers.get(a["providerId"]), "create_end_session_url", None))
        ),
        key=lambda a: a["updatedAt"],
        reverse=True,
    )
    callback_url = body.get("callbackURL")
    post_logout = _absolute(ctx, callback_url) if callback_url else None
    seen: set[str] = set()
    for account in logout_accounts:
        if account["providerId"] in seen:
            continue
        seen.add(account["providerId"])
        create = providers[account["providerId"]].create_end_session_url
        try:
            url = create(
                id_token=decrypt_oauth_token(ctx, account.get("idToken")),
                post_logout_redirect_uri=post_logout,
                state=body.get("state"),
            )
            if inspect.isawaitable(url):
                url = await url
        except Exception:
            logger.exception('Failed to create logout URL for provider "%s"', account["providerId"])
            continue
        if url:
            return str(url)
    return None


async def sign_out(ctx: Ctx) -> AuthResponse:
    """POST /sign-out (sign-out.ts:77-166): drop the session when there is one, expire
    the cookies, and hand back the provider logout URL when a linked provider has one."""
    body = ctx.body()
    token = read_token(ctx.auth, ctx.request)
    current = None
    if token:
        try:
            current = await ctx.adapter.find_one("session", [Where("token", token)])
        except Exception:
            logger.exception("Failed to read session from database")
        try:
            await ctx.internal.delete_many("session", [Where("token", token)], ctx=ctx)
        except Exception:
            logger.exception("Failed to delete session from database")
    logout_url = None
    if current is not None:
        try:
            logout_url = await _provider_logout_url(ctx, current["userId"], body)
        except Exception:
            logger.exception("Failed to create provider logout URL")
    response = AuthResponse(body={"success": True})
    if logout_url:
        redirect = not body.get("disableRedirect")
        if redirect:
            response.headers.append(("location", logout_url))
        response.body = {"success": True, "url": logout_url, "redirect": redirect}
    _clear_session(response, ctx)
    return response


async def list_sessions(ctx: Ctx) -> AuthResponse:
    # lists every session token: a revoked cached session or an API key must not (60d9eeb87)
    result = await ctx.require_authoritative_session()
    sessions = await ctx.adapter.find_many(
        "session",
        [Where("userId", result["user"]["id"]), Where("expiresAt", utcnow(), "gt")],
        limit=NO_LIMIT,
    )
    # TS 352503768: session tokens stay out of caches
    return AuthResponse(
        body=[ctx.auth.parse_session_output(s) for s in sessions], headers=no_store_headers()
    )


async def revoke_session(ctx: Ctx) -> AuthResponse:
    """POST /revoke-session — anti-enumeration: an unknown or foreign token is a
    silent no-op, never an error (matches TS `session.ts:812`)."""
    result = await ctx.require_authoritative_session()
    body = ctx.body()
    require_fields(body, "token")
    where = [Where("token", body["token"])]
    session = await ctx.adapter.find_one("session", where)
    if session is not None and session["userId"] == result["user"]["id"]:
        await ctx.internal.delete_many("session", where, ctx=ctx)
        if await ctx.adapter.find_one("session", where) is not None:
            return AuthResponse(body={"status": False})  # TS 7e229f009: a hook kept it
    response = AuthResponse(body={"status": True})
    if body["token"] == result["session"]["token"]:  # TS 946177e50
        _clear_session(response, ctx)
    return response


async def revoke_sessions(ctx: Ctx) -> AuthResponse:
    result = await ctx.require_authoritative_session()
    await ctx.internal.delete_many("session", [Where("userId", result["user"]["id"])], ctx=ctx)
    response = AuthResponse(body={"status": True})
    _clear_session(response, ctx)  # TS 946177e50
    return response


async def revoke_other_sessions(ctx: Ctx) -> AuthResponse:
    result = await ctx.require_authoritative_session()
    await ctx.internal.delete_many(
        "session",
        [
            Where("userId", result["user"]["id"]),
            Where("token", result["session"]["token"], "ne"),
        ],
        ctx=ctx,
    )
    return AuthResponse(body={"status": True})


async def update_session(ctx: Ctx) -> AuthResponse:
    """POST /update-session — writes configured additional session fields and
    refreshes the session cookie (update-session.ts).

    The body is filtered through the schema-driven input allowlist
    (`parse_session_input`): only configured additional fields whose `input`
    attribute permits writes pass through. Core columns and unknown keys are
    dropped — with no additional fields configured this yields nothing writable,
    which is the 400 "No fields to update". This closes a privilege-escalation
    vector where a client could pre-write plugin-owned authority fields.
    """
    # re-signs the session cookie: the cookie cache alone is not enough (60d9eeb87)
    result = await ctx.require_authoritative_session(allow_outside_store=True)
    updates = ctx.auth.parse_session_input(ctx.body(), "update")
    if not updates:
        raise APIError(400, "BAD_REQUEST", "No fields to update")
    updates["updatedAt"] = utcnow()
    written: dict[str, Any] | None = None

    def on_write(data: dict[str, Any]) -> bool:
        nonlocal written
        written = data
        return True

    new_session = await ctx.internal.update(
        "session", [Where("token", result["session"]["token"])], updates, ctx=ctx, on_write=on_write
    )
    if new_session is None:
        if written is None or not ctx._session_outside_store:
            # TS v1.7.30 update-session.ts:88-94: no stored row means revoked (or vetoed):
            # clear the cookies and fail closed rather than sign the request's values.
            raise APIError(
                401,
                "FAILED_TO_GET_SESSION",
                "Failed to get session",
                headers=[("set-cookie", c) for c in delete_session_cookies(ctx.auth)],
            )
        # a session with no stored row (an API key): what the hooks let through
        new_session = {**result["session"], **written}
    response = AuthResponse(body={"session": ctx.auth.parse_session_output(new_session)})
    for cookie in await set_session_cookies(ctx.auth, ctx.request, new_session, result["user"]):
        response.set_cookie(cookie)
    return response


# --- user -----------------------------------------------------------------------------


async def update_user(ctx: Ctx) -> AuthResponse:
    """POST /update-user — `email` is never updatable here (use /change-email);
    refreshes the session cookie with the merged user afterwards, matching TS
    `update-user.ts`'s `setSessionCookie` call.

    Note: TS also throws `BODY_MUST_BE_AN_OBJECT` for a non-dict JSON body, but
    `ctx.body()`/`AuthRequest.json()` (types.py, out of scope for this change)
    already rejects non-object bodies earlier with `INVALID_BODY` — that TS
    error code is unreachable through this stack and is intentionally not
    duplicated here.
    """
    # re-signs the session cookie: the cookie cache alone is not enough (60d9eeb87)
    result = await ctx.require_authoritative_session(allow_outside_store=True)
    body = ctx.body()
    if body.get("email"):
        raise APIError(400, "EMAIL_CAN_NOT_BE_UPDATED", "Email can not be updated")
    updates = {key: body[key] for key in ("name", "image") if key in body}
    updates.update(ctx.auth.parse_user_input(body, "update"))  # configured additionalFields
    if not updates:
        raise APIError(400, "BAD_REQUEST", "No fields to update")
    updates["updatedAt"] = utcnow()
    user = await _update_user_or_fail(ctx, result["user"], updates)
    response = AuthResponse(body={"status": True})
    for cookie in await set_session_cookies(ctx.auth, ctx.request, result["session"], user):
        response.set_cookie(cookie)
    return response


async def change_password(ctx: Ctx) -> AuthResponse:
    result = await ctx.require_authoritative_session()
    body = ctx.body()
    require_fields(body, "newPassword", "currentPassword")
    validate_password(ctx, body["newPassword"])
    assert_password_not_too_long(ctx.auth, body["currentPassword"])  # update-user.ts:260
    user = result["user"]

    account = await _credential_account(ctx, user["id"])
    if account is None or not account.get("password"):
        raise APIError(400, "CREDENTIAL_ACCOUNT_NOT_FOUND", "Credential account not found")
    if not await asyncio.to_thread(verify_password, account["password"], body["currentPassword"]):
        raise APIError(400, "INVALID_PASSWORD", "Invalid password")

    await ctx.internal.update(
        "account",
        [Where("id", account["id"])],
        {
            "password": await ctx.auth.hash_password_checked(body["newPassword"], ctx.request.path),
            "updatedAt": utcnow(),
        },
        ctx=ctx,
    )
    token = None
    response = AuthResponse(body=None)
    if body.get("revokeOtherSessions"):
        # TS semantics: revoke ALL sessions (including the current one), then
        # mint a brand-new session and set its cookie (update-user.ts:291).
        await ctx.internal.delete_many("session", [Where("userId", user["id"])], ctx=ctx)
        new_session, cookies = await create_session(ctx.auth, user["id"], ctx.request, ctx=ctx)
        token = new_session["token"]
        for cookie in cookies:
            response.set_cookie(cookie)
    response.body = {"token": token, "user": ctx.auth.parse_user_output(user)}
    return response


async def set_password(ctx: Ctx) -> AuthResponse:
    """Let an OAuth-only user add a credential password.

    TS keeps ``setPassword`` server-only. This port has always served it, and its client
    calls it, so the route stays but asks for a fresh session: a stolen older one must not
    be able to add a password of its own."""
    result = await _require_fresh_session(ctx)
    body = ctx.body()
    require_fields(body, "newPassword")
    validate_password(ctx, body["newPassword"])
    account = await _credential_account(ctx, result["user"]["id"])
    if account is not None and account.get("password"):
        raise APIError(400, "PASSWORD_ALREADY_SET", "User already has a password set")
    now = utcnow()
    password_hash = await ctx.auth.hash_password_checked(body["newPassword"], ctx.request.path)
    if account is not None:  # update-user.ts:343-350: fill the passwordless credential row
        await ctx.internal.update(
            "account",
            [Where("id", account["id"])],
            {"password": password_hash, "updatedAt": now},
            ctx=ctx,
        )
        return AuthResponse(body={"status": True})
    created = await ctx.internal.create(
        "account",
        {
            "id": generate_id(),
            "accountId": result["user"]["id"],
            "providerId": "credential",
            "userId": result["user"]["id"],
            "password": password_hash,
            "createdAt": now,
            "updatedAt": now,
        },
        ctx=ctx,
    )
    if created is None:  # TS 956eb2f14
        raise _failed_to_update_user()
    return AuthResponse(body={"status": True})


async def verify_password_handler(ctx: Ctx) -> AuthResponse:
    """POST /verify-password — TS marks this ``scope:"server"`` (server-only,
    not client-callable) but still routes it through the shared HTTP handler;
    this port does the same. Wire shape matches TS exactly: ``{status:true}``
    on success, throws ``INVALID_PASSWORD`` (never ``{valid:false}``) on
    mismatch.
    """
    result = await ctx.require_authoritative_session()
    body = ctx.body()
    require_fields(body, "password")
    assert_password_not_too_long(ctx.auth, body["password"])  # utils/password.ts:31
    account = await _credential_account(ctx, result["user"]["id"])
    if account is None or not account.get("password"):
        raise APIError(400, "CREDENTIAL_ACCOUNT_NOT_FOUND", "Credential account not found")
    if not await asyncio.to_thread(verify_password, account["password"], body["password"]):
        raise APIError(400, "INVALID_PASSWORD", "Invalid password")
    return AuthResponse(body={"status": True})


# --- password reset -------------------------------------------------------------------


#: TS password.ts:117-166: the one reply of /request-password-reset, sent or not
_RESET_REQUESTED = {
    "status": True,
    "message": "If this email exists in our system, check your email for the reset link",
}


async def request_password_reset(ctx: Ctx) -> AuthResponse:
    _require_email_password_enabled(ctx)
    cfg = ctx.auth.email_and_password
    body = ctx.body()
    require_fields(body, "email")
    if cfg.send_reset_password is None:
        raise APIError(400, "RESET_PASSWORD_DISABLED", "Reset password isn't enabled")

    redirect_to = body.get("redirectTo") or "/"
    ctx.auth.ensure_trusted_url(redirect_to)  # before the lookup: a refusal names nobody
    user = await ctx.internal.find_user_by_email(body["email"])
    if user is None:
        # constant response — no user enumeration
        return AuthResponse(body={**_RESET_REQUESTED})

    token = generate_random_string(32)
    verification = await ctx.internal.create_verification_value(  # password.ts:127
        {
            "identifier": f"reset-password:{token}",
            "value": user["id"],
            "expiresAt": utcnow() + timedelta(seconds=cfg.reset_password_token_expires_in),
        }
    )
    if verification is None:
        # TS bde96d18d: a vetoed token is not sent; the reply matches an unknown email's
        logger.warning("Reset Password: a verification hook vetoed the reset token")
        return AuthResponse(body={**_RESET_REQUESTED})
    url = (
        f"{ctx.auth.base_url}{ctx.auth.base_path}/reset-password/{token}"
        f"?callbackURL={quote(redirect_to, safe='')}"
    )
    await cfg.send_reset_password(user, url, token)
    return AuthResponse(body={**_RESET_REQUESTED})


def _set_query_params(url: str, params: dict[str, str]) -> str:
    """``url.searchParams.set`` for each param: replaces a same-named key, keeps the
    fragment (password.ts:14-37 ``redirectError``/``redirectCallback``)."""
    parts = urlsplit(url)
    pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in params]
    query = urlencode([*pairs, *params.items()])
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


async def reset_password_redirect(ctx: Ctx) -> AuthResponse:
    """GET /reset-password/{token}: the email-link landing. Forwards a live token, or
    redirects with ``error=INVALID_TOKEN`` when it is unknown or expired (password.ts:212-228).
    """
    token = ctx.params["token"]
    callback_url = ctx.request.query.get("callbackURL")
    if not callback_url:
        return AuthResponse(
            redirect_to=f"{ctx.auth.base_url}{ctx.auth.base_path}/error?error=invalid_token"
        )
    ctx.auth.ensure_trusted_url(callback_url)
    target = (
        callback_url if callback_url.startswith("http") else f"{ctx.auth.base_url}{callback_url}"
    )
    verification = await ctx.internal.find_verification_value(f"reset-password:{token}")
    if verification is None or verification["expiresAt"] < utcnow():
        return AuthResponse(redirect_to=_set_query_params(target, {"error": "INVALID_TOKEN"}))
    return AuthResponse(redirect_to=_set_query_params(target, {"token": token}))


async def reset_password(ctx: Ctx) -> AuthResponse:
    _require_email_password_enabled(ctx)
    body = ctx.body()
    require_fields(body, "newPassword")
    token = body.get("token") or ctx.request.query.get("token")
    if not token:
        raise APIError(400, "INVALID_TOKEN", "Invalid token")
    validate_password(ctx, body["newPassword"])

    # The token is spent right before the write (TS v1.7.30 password.ts:280-320), so a
    # refused password leaves the link usable. Racers and expired tokens both get None.
    identifier = f"reset-password:{token}"
    row = await ctx.internal.find_verification_value(identifier)
    if row is None or row["expiresAt"] < utcnow():
        raise APIError(400, "INVALID_TOKEN", "Invalid token")
    user_id = row["value"]
    # password.ts:299-303 (v1.7.6): the user must still exist
    reset_user = await ctx.adapter.find_one("user", [Where("id", user_id)])
    if reset_user is None:
        raise APIError(400, "USER_NOT_FOUND", "User not found")
    password_hash = await ctx.auth.hash_password_checked(body["newPassword"], ctx.request.path)
    consumed = await ctx.internal.consume_verification_value(identifier)
    if consumed is None or consumed["value"] != user_id:
        raise APIError(400, "INVALID_TOKEN", "Invalid token")
    # Ours, TS keeps emailVerified as it was: the link reached the inbox, which proves the
    # address, so an unverified user is promoted and loses what it accrued before.
    updated = await ctx.internal.reset_credential_password(
        user_id,
        password_hash,
        ctx.auth.email_and_password.revoke_sessions_on_password_reset,
        verify_email=not reset_user["emailVerified"],
    )
    on_password_reset = ctx.auth.email_and_password.on_password_reset
    if on_password_reset is not None:
        await on_password_reset({"user": updated or reset_user}, ctx.request)
    return AuthResponse(body={"status": True})


# --- email verification ---------------------------------------------------------------


_RESEND_MINIMUM_SECONDS = 0.5


async def send_verification_email_handler(ctx: Ctx) -> AuthResponse:
    if ctx.auth.email_verification.send_verification_email is None:
        raise APIError(400, "VERIFICATION_EMAIL_NOT_ENABLED", "Verification email isn't enabled")
    body = ctx.body()
    require_fields(body, "email")
    email = validate_email(body["email"])
    callback_url = body.get("callbackURL") or "/"
    ctx.auth.ensure_trusted_url(callback_url)
    session = await ctx.get_session()
    if session is not None:
        if session["user"]["email"].lower() != email:
            raise APIError(400, "EMAIL_MISMATCH", "Email mismatch")
        if session["user"].get("emailVerified"):
            raise APIError(400, "EMAIL_ALREADY_VERIFIED", "Email is already verified")
        await _send_verification_email(ctx, session["user"], callback_url)
        return AuthResponse(body={"status": True})
    # Anyone can ask without a session: same answer and a common minimum time whether the
    # address is unknown, verified or waiting (email-verification.ts:186-224).
    floor = asyncio.create_task(asyncio.sleep(_RESEND_MINIMUM_SECONDS))
    try:
        user = await ctx.internal.find_user_by_email(email)
        if user is not None and not user.get("emailVerified"):
            await _send_verification_email(ctx, user, callback_url)
    finally:
        await floor
    return AuthResponse(body={"status": True})


async def verify_email(ctx: Ctx) -> AuthResponse:
    """GET /verify-email — token is a stateless HS256 JWT (email-verification.ts:224),
    decoded rather than looked up. On plain verification success TS returns
    `{"status": true, "user": null}` (line 484/540) — never the verified user —
    and the JWT isn't single-use: an already-verified user gets the same answer and
    no session, so a link found later is not a way to sign in.

    The `userId` claim binds the link to the account it was sent for (TS v1.7.30
    email-verification.ts:318-491): an address that changed hands does not carry the
    links of its former owner.

    When the JWT carries `updateTo`/`requestType`, this is the change-email flow
    (email-verification.ts:328-476): the email is moved to `updateTo`, with the
    two-step confirmation→verification handshake or the legacy immediate-update
    branch selected by `requestType`.
    """
    token = ctx.request.query.get("token")
    callback_url = ctx.request.query.get("callbackURL")
    if callback_url:
        ctx.auth.ensure_trusted_url(callback_url)

    def fail(code: str) -> AuthResponse:
        if callback_url:  # email-verification.ts:293-301
            target = append_query_params(_absolute(ctx, callback_url), {"error": code})
            return AuthResponse(redirect_to=target)
        raise APIError(401, code, code.replace("_", " ").capitalize())

    def succeed(user: dict[str, Any] | None, cookies: list[str]) -> AuthResponse:
        if callback_url:
            response = AuthResponse(redirect_to=_absolute(ctx, callback_url))
        else:
            response = AuthResponse(body={"status": True, "user": user})
        for cookie in cookies:
            response.set_cookie(cookie)
        return response

    if not token:
        return fail("INVALID_TOKEN")
    try:
        payload = decode_email_verification_token(ctx.auth.verification_secrets, token)
    except pyjwt.ExpiredSignatureError:
        return fail("TOKEN_EXPIRED")
    except pyjwt.InvalidTokenError:
        return fail("INVALID_TOKEN")

    email = payload.get("email")
    update_to = payload.get("updateTo")
    request_type = payload.get("requestType")
    user_id = payload.get("userId")

    if update_to:
        if not user_id:
            return fail("INVALID_TOKEN")
        user = await ctx.adapter.find_one("user", [Where("id", user_id)])
        if user is None:
            return fail("USER_NOT_FOUND")
        if user["email"].lower() != email:
            return fail("INVALID_TOKEN")
        return await _verify_change_email(
            ctx, user, email, update_to, request_type, callback_url, fail, succeed
        )

    user = await ctx.internal.find_user_by_email(email) if email else None
    if user is None:
        return fail("USER_NOT_FOUND")
    if user_id and user_id != user["id"]:
        return fail("INVALID_TOKEN")
    if user["emailVerified"]:
        return succeed(None, [])

    # ours, TS still reports success: a vetoed verification is not one, and signs nobody in
    verified = await _update_user_or_fail(ctx, user, {"emailVerified": True, "updatedAt": utcnow()})

    cookies: list[str] = []
    if ctx.auth.email_verification.auto_sign_in_after_verification:
        current = await ctx.get_session()
        if current is not None and current["user"]["id"] == user["id"]:
            cookies = await set_session_cookies(ctx.auth, ctx.request, current["session"], verified)
        else:
            _session, cookies = await create_session(ctx.auth, user["id"], ctx.request, ctx=ctx)

    return succeed(None, cookies)


async def _verify_change_email(
    ctx: Ctx,
    user: dict[str, Any],
    email: Any,
    update_to: Any,
    request_type: Any,
    callback_url: str | None,
    fail: Any,
    succeed: Any,
) -> AuthResponse:
    """Change-email confirmation/verification handshake (email-verification.ts:328-476).

    ponytail: `afterEmailVerification` hook is not called here: `EmailVerification`
    has no such field yet (only `send_verification_email` and the boolean flags);
    wire it in when that config grows the callback.
    """
    cfg = ctx.auth.email_verification
    session = await ctx.get_session()
    if session is not None and session["user"]["id"] != user["id"]:
        return fail("INVALID_USER")

    async def session_cookies(target_user: dict[str, Any]) -> list[str]:
        # the link proves the new inbox, not the account: it refreshes an existing
        # session and never starts one
        if session is None:
            return []
        return await set_session_cookies(ctx.auth, ctx.request, session["session"], target_user)

    if request_type == "change-email-confirmation":
        # step 1: user confirmed from the OLD address -> email the NEW address a
        # second token that actually performs the update
        new_token = sign_email_verification_token(
            ctx.auth.secret,
            email,
            update_to=update_to,
            expires_in=cfg.expires_in,
            extra_payload={"requestType": "change-email-verification", "userId": user["id"]},
        )
        if cfg.send_verification_email is not None:
            url = _verify_email_url(ctx, new_token, callback_url or "/")
            await cfg.send_verification_email({**user, "email": update_to}, url, new_token)
        # TS returns {status:true} here (no user key), redirecting when a callbackURL is set
        if callback_url:
            return AuthResponse(redirect_to=_absolute(ctx, callback_url))
        return AuthResponse(body={"status": True})

    if request_type == "change-email-verification":
        # step 2: apply the change. ``emailVerified`` stays as it was: whoever never proved
        # the current address does not get a verified one from the change.
        changes = {"email": update_to, "updatedAt": utcnow()}
        # ours, TS still signs the requested email: a vetoed change is a 400
        updated_user = await _update_user_or_fail(ctx, user, changes)
        return succeed(updated_user, await session_cookies(updated_user))

    # legacy single-step flow: update immediately (unverified) then re-verify the new address
    changes = {"email": update_to, "emailVerified": False, "updatedAt": utcnow()}
    updated_user = await _update_user_or_fail(ctx, user, changes)
    if cfg.send_verification_email is not None:
        new_token = sign_email_verification_token(
            ctx.auth.secret,
            update_to,
            expires_in=cfg.expires_in,
            extra_payload={"userId": user["id"]},
        )
        url = _verify_email_url(ctx, new_token, callback_url or "/")
        await cfg.send_verification_email(updated_user, url, new_token)
    return succeed(updated_user, await session_cookies(updated_user))


def _absolute(ctx: Ctx, url: str) -> str:
    return f"{ctx.auth.base_url}{url}" if url.startswith("/") else url


async def change_email(ctx: Ctx) -> AuthResponse:
    """POST /change-email — request an email change (update-user.ts changeEmail).

    Picks one of three flows by session state / config, all returning
    ``{status:true}`` (never leaking whether the target email exists):
    immediate update (unverified current email + updateEmailWithoutVerification),
    a confirmation email to the current address (verified current email +
    sendChangeEmailConfirmation), or a verification email to the new address.
    """
    result = await ctx.require_authoritative_session()
    user = result["user"]
    opts = _user_options(ctx).change_email
    if not opts.enabled:
        raise APIError(400, "CHANGE_EMAIL_DISABLED", "Change email is disabled")
    body = ctx.body()
    require_fields(body, "newEmail")
    new_email = validate_email(body["newEmail"])
    if new_email == user["email"]:
        raise APIError(400, "BAD_REQUEST", "Email is the same")

    cfg = ctx.auth.email_verification
    can_update_without_verification = (
        user["emailVerified"] is not True and opts.update_email_without_verification
    )
    can_send_verification = cfg.send_verification_email is not None
    can_send_confirmation = bool(
        can_send_verification and user["emailVerified"] and opts.send_change_email_confirmation
    )
    if (
        not can_update_without_verification
        and not can_send_confirmation
        and not can_send_verification
    ):
        raise APIError(400, "BAD_REQUEST", "Verification email isn't enabled")

    callback_url = body.get("callbackURL") or "/"

    existing = await ctx.internal.find_user_by_email(new_email)
    if existing is not None:
        # simulate token generation to keep timing indistinguishable from a fresh email
        sign_email_verification_token(
            ctx.auth.secret,
            user["email"],
            update_to=new_email,
            expires_in=cfg.expires_in,
            extra_payload={"userId": user["id"]},
        )
        return AuthResponse(body={"status": True})

    if can_update_without_verification:
        current = user["email"].lower()
        updated = await _try_update_user(
            ctx,
            user,
            {"email": new_email, "updatedAt": utcnow()},
            # a hook that strips or resets the email made the change a no-op
            suppress=lambda data: (
                not isinstance(data.get("email"), str) or data["email"].lower() == current
            ),
        )
        if updated is None:
            # TS d5895a573: the same answer as a taken address, nothing signed or sent
            sign_email_verification_token(
                ctx.auth.secret,
                user["email"],
                update_to=new_email,
                expires_in=cfg.expires_in,
                extra_payload={"userId": user["id"]},
            )
            return AuthResponse(body={"status": True})
        if updated["email"].lower() == current:
            raise _failed_to_update_user()
        response = AuthResponse(body={"status": True})
        cookies = await set_session_cookies(ctx.auth, ctx.request, result["session"], updated)
        for cookie in cookies:
            response.set_cookie(cookie)
        if can_send_verification:
            token = sign_email_verification_token(
                ctx.auth.secret,
                updated["email"],
                expires_in=cfg.expires_in,
                extra_payload={"userId": user["id"]},
            )
            url = _verify_email_url(ctx, token, callback_url)
            await cfg.send_verification_email(updated, url, token)
        return response

    if can_send_confirmation:
        token = sign_email_verification_token(
            ctx.auth.secret,
            user["email"],
            update_to=new_email,
            expires_in=cfg.expires_in,
            extra_payload={"requestType": "change-email-confirmation", "userId": user["id"]},
        )
        url = _verify_email_url(ctx, token, callback_url)
        await opts.send_change_email_confirmation(user, new_email, url, token)
        return AuthResponse(body={"status": True})

    # redundant guard mirroring TS's final `if (!canSendVerification) throw`
    if cfg.send_verification_email is None:
        raise APIError(400, "BAD_REQUEST", "Verification email isn't enabled")
    token = sign_email_verification_token(
        ctx.auth.secret,
        user["email"],
        update_to=new_email,
        expires_in=cfg.expires_in,
        extra_payload={"requestType": "change-email-verification", "userId": user["id"]},
    )
    url = _verify_email_url(ctx, token, callback_url)
    await cfg.send_verification_email({**user, "email": new_email}, url, token)
    return AuthResponse(body={"status": True})


# --- user deletion --------------------------------------------------------------------


async def _purge_user(ctx: Ctx, user: dict[str, Any]) -> None:
    """TS v1.7.30 update-user.ts:378 ``deleteCurrentUser``: the accounts go too, or the
    orphan row would refuse that provider identity for good."""
    opts = _user_options(ctx).delete_user
    if opts.before_delete is not None:
        await opts.before_delete(user, ctx.request)
    await ctx.internal.delete_user(user["id"], ctx=ctx)
    if await ctx.adapter.find_one("user", [Where("id", user["id"])]) is not None:
        raise APIError(400, "FAILED_TO_DELETE_USER", "Failed to delete user")
    await ctx.internal.delete_user_sessions(user["id"])
    if opts.after_delete is not None:
        await opts.after_delete(user, ctx.request)


async def _consume_delete_token(ctx: Ctx, user: dict[str, Any], token: str | None) -> None:
    """Atomically burn a single-use delete token and verify it belongs to ``user``.

    Deletes the row before validating (like reset-password) so concurrent callbacks
    with the same token can only succeed once; a wrong-owner token is still burned.
    """
    row = await ctx.internal.consume_verification_value(f"delete-account-{token}")
    if row is None or row["value"] != user["id"]:  # update-user.ts:639, expired is None
        raise APIError(404, "INVALID_TOKEN", "Invalid token")


def _clear_session(response: AuthResponse, ctx: Ctx) -> None:
    for cookie in delete_session_cookies(ctx.auth):
        response.set_cookie(cookie)


async def delete_user(ctx: Ctx) -> AuthResponse:
    """POST /delete-user — delete the current account (update-user.ts deleteUser).

    Requires `user.deleteUser.enabled` (else 404). A fresh session OR a valid
    password is required for immediate deletion; when
    `sendDeleteAccountVerification` is set, emails a callback link instead.
    """
    opts = _user_options(ctx).delete_user
    if not opts.enabled:
        raise APIError(404, "NOT_FOUND", "Not found")
    result = await ctx.require_authoritative_session()
    user = result["user"]
    body = ctx.body()

    if body.get("password"):
        assert_password_not_too_long(ctx.auth, body["password"])  # update-user.ts:459
        account = await _credential_account(ctx, user["id"])
        if account is None or not account.get("password"):
            raise APIError(400, "CREDENTIAL_ACCOUNT_NOT_FOUND", "Credential account not found")
        if not await asyncio.to_thread(verify_password, account["password"], body["password"]):
            raise APIError(400, "INVALID_PASSWORD", "Invalid password")

    if body.get("token"):
        await _consume_delete_token(ctx, user, body["token"])
        await _purge_user(ctx, user)
        response = AuthResponse(body={"success": True, "message": "User deleted"})
        _clear_session(response, ctx)
        return response

    if opts.send_delete_account_verification is not None:
        token = generate_random_string(32)
        verification = await ctx.internal.create_verification_value(  # update-user.ts:509
            {
                "identifier": f"delete-account-{token}",
                "value": user["id"],
                "expiresAt": utcnow() + timedelta(seconds=opts.delete_token_expires_in),
            }
        )
        if verification is None:  # TS bde96d18d
            raise APIError(500, "FAILED_TO_CREATE_VERIFICATION", "Unable to create verification")
        url = (
            f"{ctx.auth.base_url}{ctx.auth.base_path}/delete-user/callback"
            f"?token={token}&callbackURL={quote(body.get('callbackURL') or '/', safe='')}"
        )
        await opts.send_delete_account_verification(user, url, token)
        return AuthResponse(body={"success": True, "message": "Verification email sent"})

    # no password + no verification email: fall back to session freshness
    fresh_age = getattr(ctx.auth.session_options, "fresh_age", 86400)
    if not body.get("password") and fresh_age != 0:
        age = (utcnow() - result["session"]["createdAt"]).total_seconds()
        if age >= fresh_age:
            raise APIError(400, "SESSION_EXPIRED", "Session is not fresh")

    await _purge_user(ctx, user)
    response = AuthResponse(body={"success": True, "message": "User deleted"})
    _clear_session(response, ctx)
    return response


async def delete_user_callback(ctx: Ctx) -> AuthResponse:
    """GET /delete-user/callback — complete deletion from the emailed token."""
    opts = _user_options(ctx).delete_user
    if not opts.enabled:
        raise APIError(404, "NOT_FOUND", "Not found")
    result = await ctx.get_authoritative_session()
    if result is None:
        raise APIError(404, "FAILED_TO_GET_USER_INFO", "Failed to get user info")
    await _consume_delete_token(ctx, result["user"], ctx.request.query.get("token"))
    await _purge_user(ctx, result["user"])

    callback_url = ctx.request.query.get("callbackURL")
    if callback_url:
        ctx.auth.ensure_trusted_url(callback_url)
        response = AuthResponse(redirect_to=_absolute(ctx, callback_url))
    else:
        response = AuthResponse(body={"success": True, "message": "User deleted"})
    _clear_session(response, ctx)
    return response


# --- accounts -------------------------------------------------------------------------


async def list_accounts(ctx: Ctx) -> AuthResponse:
    result = await ctx.require_session()
    accounts = await ctx.adapter.find_many(
        "account", [Where("userId", result["user"]["id"])], limit=NO_LIMIT
    )
    sanitized = []
    for account in accounts:
        # schema-driven output filter drops returned:false fields (tokens/password);
        # list-accounts additionally replaces the `scope` string with a `scopes` array.
        item = ctx.auth.parse_account_output(account)
        scope = item.pop("scope", None)
        item["scopes"] = parse_stored_scopes(scope)
        sanitized.append(item)
    return AuthResponse(body=sanitized)


async def _require_fresh_session(ctx: Ctx) -> dict[str, Any]:
    """TS ``freshSessionMiddleware`` (session.ts:598-616)."""
    result = await ctx.require_authoritative_session()
    fresh_age = ctx.auth.session_options.fresh_age
    if fresh_age != 0:
        age = (utcnow() - result["session"]["createdAt"]).total_seconds()
        if age >= fresh_age:
            raise APIError(403, "SESSION_NOT_FRESH", "Session is not fresh")
    return result


async def unlink_account(ctx: Ctx) -> AuthResponse:
    """POST /unlink-account (account.ts:453-509, v1.7.6): ``accountId`` is the Better
    Auth account id; the last account is refused before any lookup."""
    result = await _require_fresh_session(ctx)
    body = ctx.body()
    if ctx.auth.account.legacy_account_selection and "providerId" in body:
        return await _legacy_unlink_account(ctx, result["user"]["id"], body)
    if set(body) != {"accountId"} or not isinstance(body["accountId"], str):
        raise APIError(400, "INVALID_BODY", "'accountId' is required")
    accounts = await ctx.adapter.find_many(
        "account", [Where("userId", result["user"]["id"])], limit=NO_LIMIT
    )
    if len(accounts) == 1 and not ctx.auth.account.account_linking.allow_unlinking_all:
        raise APIError(400, "FAILED_TO_UNLINK_LAST_ACCOUNT", "You can't unlink your last account")
    account = next((a for a in accounts if a["id"] == body["accountId"]), None)
    if account is None:
        raise APIError(400, "ACCOUNT_NOT_FOUND", "Account not found")
    await ctx.internal.delete_one("account", [Where("id", account["id"])], ctx=ctx)
    return AuthResponse(body={"status": True})


async def _legacy_unlink_account(ctx: Ctx, user_id: str, body: dict[str, Any]) -> AuthResponse:
    """The 1.0 port's unlink (``account.legacy_account_selection``): every account of
    ``providerId``, narrowed by the provider's ``accountId`` when given."""
    accounts = await ctx.adapter.find_many("account", [Where("userId", user_id)], limit=NO_LIMIT)
    matching = [
        account
        for account in accounts
        if account["providerId"] == body["providerId"]
        and (not body.get("accountId") or account["accountId"] == body["accountId"])
    ]
    if not matching:
        raise APIError(400, "ACCOUNT_NOT_FOUND", "Account not found")
    allow_unlinking_all = ctx.auth.account.account_linking.allow_unlinking_all
    if not allow_unlinking_all and len(accounts) - len(matching) < 1:
        raise APIError(400, "FAILED_TO_UNLINK_LAST_ACCOUNT", "You can't unlink your last account")
    for account in matching:
        await ctx.internal.delete_one("account", [Where("id", account["id"])], ctx=ctx)
    return AuthResponse(body={"status": True})


async def _legacy_account_info_account(
    ctx: Ctx, user_id: str, query: dict[str, str]
) -> dict[str, Any]:
    """The 1.0 port's /account-info lookup (``account.legacy_account_selection``): the
    Better Auth id first when no ``providerId`` is given, else the provider's
    ``accountId`` optionally narrowed by ``providerId``."""
    accounts = await ctx.adapter.find_many("account", [Where("userId", user_id)], limit=NO_LIMIT)
    account_id = query.get("accountId")
    provider_id = query.get("providerId")
    if provider_id is None:
        by_row = next((a for a in accounts if a["id"] == account_id), None)
        if by_row is not None:
            return by_row
    matching = [
        acc
        for acc in accounts
        if account_id
        and acc["accountId"] == account_id
        and (not provider_id or acc["providerId"] == provider_id)
    ]
    if len(matching) > 1:
        raise APIError(
            400,
            "AMBIGUOUS_ACCOUNT",
            "Multiple accounts share this account ID. Pass a providerId to disambiguate.",
        )
    if not matching:
        raise APIError(400, "ACCOUNT_NOT_FOUND", "Account not found")
    return matching[0]


async def account_info(ctx: Ctx) -> AuthResponse:
    """GET /account-info — the provider's user-info for one linked account (account.ts).

    Returns ``{user, data, account}`` (the provider `getUserInfo` shape, with ``data``
    the raw provider profile, plus the selected account). The account is picked by its
    Better Auth id (``accountId``). Refreshes the access token first if it's near expiry
    (shared ``getValidAccessToken`` path). Every HTTP caller needs a valid session; the
    account must belong to the session user.
    """
    result = await ctx.require_session()
    query = dict(ctx.request.query)
    if ctx.auth.account.legacy_account_selection:
        account = await _legacy_account_info_account(ctx, result["user"]["id"], query)
    else:
        account = await resolve_user_account(ctx, result["user"]["id"], account_selection(query))

    provider = ctx.auth.social_providers.get(account["providerId"])
    if provider is None:
        raise APIError(
            400,
            "PROVIDER_NOT_CONFIGURED",
            "Account is not associated with a configured social provider.",
        )

    if not account.get("accessToken"):
        raise APIError(400, "ACCESS_TOKEN_NOT_FOUND", "Access token not found")

    valid = await _valid_access_token(ctx, account, provider)
    tokens = OAuthTokens(
        access_token=valid["accessToken"],
        id_token=valid["idToken"],
        scope=account.get("scope"),
    )
    try:
        info = await provider.fetch_user(tokens, ctx.auth.http)
    except (OAuthFetchError, httpx.HTTPError, ValueError):
        # A provider profile call that fails is TS's `null` user info (github.ts:147,
        # reddit.ts:115), like the callback's handling in oauth/flow.py.
        info = None
    if info is None:  # TS v1.7.6 account.ts:1048-1053
        raise APIError(401, "FAILED_TO_GET_USER_INFO", "Failed to get user info")
    return AuthResponse(
        body={
            "user": {
                "id": info.id,
                "name": info.name,
                "email": info.email,
                "image": info.image,
                "emailVerified": info.email_verified,
            },
            "data": info.raw,
            # account.ts:1054-1061 (v1.7.6): which account answered
            "account": {
                "id": account["id"],
                "providerId": account["providerId"],
                "accountId": account["accountId"],
            },
        }
    )


# --- misc -----------------------------------------------------------------------------


async def ok(ctx: Ctx) -> AuthResponse:
    return AuthResponse(body={"ok": True})


_ERROR_PAGE = """<!DOCTYPE html>
<html><head><title>Authentication Error</title></head>
<body style="font-family: system-ui; display: grid; place-items: center; min-height: 80vh">
<div style="text-align: center">
<h1>Authentication Error</h1>
<p>{error}</p>
<a href="/">Go home</a>
</div>
</body></html>"""


async def error_page(ctx: Ctx) -> AuthResponse:
    query = ctx.request.query
    raw_error = query.get("error", "Unknown error")
    # onAPIError.errorURL: hand the error off to the app's own page instead of rendering
    # (error.ts:396-428): a safe code, the description only when present, both before
    # any fragment of the configured URL.
    error_url = ctx.auth.on_api_error.error_url
    if error_url:
        safe_code = raw_error if re.fullmatch(r"[\'A-Za-z0-9_-]+", raw_error) else "UNKNOWN"
        params = {"error": safe_code}
        if query.get("error_description"):
            params["error_description"] = query["error_description"]
        return AuthResponse(redirect_to=append_query_params(error_url, params))
    error = re.sub(r"[^a-zA-Z0-9_\- .]", "", raw_error)
    return AuthResponse(body=_ERROR_PAGE.format(error=error), media_type="text/html")


ROUTES: list[tuple[str, str, Any]] = [
    ("GET", "/ok", ok),
    ("GET", "/error", error_page),
    ("POST", "/sign-up/email", sign_up_email),
    ("POST", "/sign-in/email", sign_in_email),
    ("POST", "/sign-in/social", sign_in_social),
    ("GET", "/callback/{provider}", oauth_callback),
    ("POST", "/callback/{provider}", oauth_callback),
    ("GET", "/get-session", get_session_handler),
    ("POST", "/get-session", get_session_post),
    ("POST", "/sign-out", sign_out),
    ("GET", "/list-sessions", list_sessions),
    ("POST", "/revoke-session", revoke_session),
    ("POST", "/revoke-sessions", revoke_sessions),
    ("POST", "/revoke-other-sessions", revoke_other_sessions),
    ("POST", "/update-user", update_user),
    ("POST", "/update-session", update_session),
    ("POST", "/change-email", change_email),
    ("POST", "/delete-user", delete_user),
    ("GET", "/delete-user/callback", delete_user_callback),
    ("POST", "/change-password", change_password),
    ("POST", "/set-password", set_password),
    ("POST", "/verify-password", verify_password_handler),
    ("POST", "/request-password-reset", request_password_reset),
    ("POST", "/forget-password", request_password_reset),  # legacy alias
    ("GET", "/reset-password/{token}", reset_password_redirect),
    ("POST", "/reset-password", reset_password),
    ("POST", "/send-verification-email", send_verification_email_handler),
    ("GET", "/verify-email", verify_email),
    ("POST", "/link-social", link_social),
    ("POST", "/refresh-token", refresh_token),
    ("POST", "/get-access-token", get_access_token),
    ("GET", "/list-accounts", list_accounts),
    ("POST", "/unlink-account", unlink_account),
    ("GET", "/account-info", account_info),
]
