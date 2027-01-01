"""bearer — accept ``Authorization: Bearer <token>`` and expose the session token via
``set-auth-token`` on responses.

Port of TS ``packages/better-auth/src/plugins/bearer/index.ts``.

Request-side raw/signed ``Authorization: Bearer`` reading lives in core
(``session.read_token``): it accepts the signed value or the raw session token, and
refuses the raw one when ``require_signature`` is set, so framework integrations that
load the session without hooks honour it too. This plugin adds (a) the response-side
``set-auth-token`` header + Access-Control-Expose-Headers merge (TS ``hooks.after``)
and (b) a before-hook, run ahead of every other hook, that puts a valid bearer in place
of the session cookie and refuses a cookie and a bearer for two different live
sessions (TS ``hooks.before``).
"""

from __future__ import annotations

from ..crypto import sign_value, unsign_value
from ..plugins import HookSet, Plugin, PluginHook, add_expose_headers
from ..session import cookie_name, utcnow
from ..types import APIError, AuthResponse, Ctx

_BEARER_SCHEME = "bearer "


def _has_authorization(ctx: Ctx) -> bool:
    return bool(ctx.request.headers.get("authorization"))


async def _is_live(ctx: Ctx, token: str) -> bool:
    found = await ctx.auth.internal.find_session(token)
    return found is not None and found["session"]["expiresAt"] > utcnow()


def _session_cookie_value(response: AuthResponse, name: str) -> str | None:
    """The session cookie's value from ``response``'s Set-Cookie headers, or None if
    absent or its Max-Age is 0 (a cleared cookie, e.g. sign-out — TS checks
    ``sessionCookie["max-age"] === 0``)."""
    for key, raw in response.headers:
        if key.lower() != "set-cookie":
            continue
        cookie_part, *attrs = raw.split(";")
        cname, _, cvalue = cookie_part.partition("=")
        if cname.strip() != name:
            continue
        for attr in attrs:
            attr_name, _, attr_value = attr.strip().partition("=")
            if attr_name.strip().lower() == "max-age" and attr_value.strip() == "0":
                return None
        return cvalue
    return None


class BearerPlugin(Plugin):
    id = "bearer"

    def __init__(self, require_signature: bool = False) -> None:
        self.require_signature = require_signature

    def hooks(self) -> HookSet:
        return HookSet(
            before=[
                PluginHook(
                    matcher=_has_authorization, handler=self._before, credential_normalizer=True
                )
            ],
            after=[PluginHook(matcher=lambda ctx: True, handler=self._after)],
        )

    async def _before(self, ctx: Ctx) -> None:
        """Mirrors TS's decision tree (bearer/index.ts, 829546c2b): a ``.``-containing
        token is already a signed value; otherwise (unless ``require_signature``) sign
        it. An invalid signature falls through unauthenticated. A valid bearer then
        replaces the session cookie on the request, unless the cookie holds a live
        session: the same one is a no-op, a different live bearer is a 400
        ``CONFLICTING_SESSION_CREDENTIALS``, and a dead bearer keeps the cookie."""
        authorization = ctx.request.headers.get("authorization", "")
        if authorization[: len(_BEARER_SCHEME)].lower() != _BEARER_SCHEME:
            return None
        token = authorization[len(_BEARER_SCHEME) :].strip()
        if not token:
            return None

        if "." in token:
            signed = token
        elif self.require_signature:
            return None  # core's read_token() refuses the raw value too
        else:
            signed = sign_value(ctx.auth.secret, token)

        raw = unsign_value(ctx.auth.verification_secrets, signed)
        if raw is None:
            return None  # invalid signature -> fall through unauthenticated

        name = cookie_name(ctx.auth)
        jar = ctx.request.cookies()
        cookie_token = unsign_value(ctx.auth.verification_secrets, jar.get(name, ""))
        if cookie_token == raw:
            return None
        if cookie_token is not None and await _is_live(ctx, cookie_token):
            if await _is_live(ctx, raw):
                raise APIError(
                    400,
                    "CONFLICTING_SESSION_CREDENTIALS",
                    "Conflicting session credentials in Cookie and Authorization headers",
                )
            return None

        # Drop the old session's cookies (its cache and dont-remember marker would
        # describe the wrong session), then inject the bearer re-signed in this port's
        # canonical (percent-encoded) form, whatever encoding the client sent.
        stale = {
            name,
            cookie_name(ctx.auth, "session_data"),
            cookie_name(ctx.auth, "dont_remember"),
        }
        kept = [f"{k}={v}" for k, v in jar.items() if k not in stale]
        kept.append(f"{name}={sign_value(ctx.auth.secret, raw)}")
        ctx.request.headers["cookie"] = "; ".join(kept)
        return None

    async def _after(self, ctx: Ctx) -> None:
        response = ctx.response
        if not isinstance(response, AuthResponse):
            return None
        value = _session_cookie_value(response, cookie_name(ctx.auth))
        if value is None:
            return None
        response.headers.append(("set-auth-token", value))
        add_expose_headers(response, "set-auth-token")
        return None
