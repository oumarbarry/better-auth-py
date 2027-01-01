"""Framework-agnostic HTTP primitives shared by the core and integrations."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .auth import BetterAuth


class APIError(Exception):
    """Error surfaced to the client as ``{"message": ..., "code": ...}`` with `status`.

    ``extra`` mirrors TS's APIError, which carries an arbitrary body object
    (better-call's ``error.body``) serialized verbatim — some endpoints add extra
    top-level fields (organization's ``missingPermissions``, api-key's
    ``details: {tryAgainIn}``). Merged into the rendered JSON body by
    ``BetterAuth._on_api_error``; ``code``/``message`` always win over ``extra``.

    ``headers`` ride the error response, like the headers TS attaches to a thrown APIError
    (core api/index.ts:36-53), e.g. ``Cache-Control: no-store`` from a ``noStore`` route.
    """

    def __init__(
        self,
        status: int,
        code: str,
        message: str | None = None,
        extra: dict[str, Any] | None = None,
        *,
        headers: list[tuple[str, str]] | None = None,
    ):
        self.status = status
        self.code = code
        self.message = message or code.replace("_", " ").capitalize()
        self.extra = extra
        self.headers = headers
        super().__init__(self.message)


class BetterAuthError(Exception):
    """Server-side invariant failure (TS ``BetterAuthError``): not an API response,
    surfaces as a 500 unless a caller maps it."""


def json_default(value: Any) -> str:
    if isinstance(value, datetime):
        return value.isoformat().replace("+00:00", "Z")
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def _refuse_constant(name: str) -> None:
    raise ValueError(f"{name} is not JSON")


def dump_json(body: Any) -> bytes:
    return json.dumps(body, default=json_default, separators=(",", ":")).encode()


@dataclass
class AuthRequest:
    """A request stripped of the mount prefix (``path`` starts at e.g. ``/sign-in/email``)."""

    method: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)  # lower-cased keys
    query: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    client_ip: str | None = None
    #: absolute request URL (scheme, host, path, query) when the integration knows it;
    #: TS reads ``request.url`` for the same-origin inference in the origin check
    url: str | None = None
    #: True when a plugin built the session itself (an API key, checked on each
    #: request): such a session gets no session cookies.
    session_outside_store: bool = False

    def cookies(self) -> dict[str, str]:
        """The request's cookies. Not ``http.cookies.SimpleCookie``: it stops at the first
        pair it finds malformed, so another application's ``prefs={"theme":"dark"}`` on the
        same domain would sign the user out."""
        jar: dict[str, str] = {}
        for pair in self.headers.get("cookie", "").split(";"):
            name, separator, value = pair.partition("=")
            value = value.strip()
            if len(value) > 1 and value[0] == value[-1] == '"':
                value = value[1:-1]
            if separator and name.strip():
                jar[name.strip()] = value
        return jar

    def json(self) -> dict[str, Any]:
        if not self.body:
            return {}
        try:
            # JSON.parse has no NaN or Infinity either
            data = json.loads(self.body, parse_constant=_refuse_constant)
            if b"\\ud" in self.body.lower():  # half a surrogate pair: no database stores it
                json.dumps(data, ensure_ascii=False).encode()
        except (ValueError, RecursionError):
            raise APIError(400, "INVALID_BODY", "Invalid JSON body") from None
        if not isinstance(data, dict):
            raise APIError(400, "INVALID_BODY", "Expected a JSON object")
        return data


def query_int(query: dict[str, str], name: str) -> int | None:
    """``name`` as a whole number, None when it is absent or empty, 400 when it is not one."""
    raw = query.get(name)
    if not raw:
        return None
    if not (raw.isascii() and raw.isdigit() and len(raw) < 16):
        raise APIError(400, "BAD_REQUEST", f"'{name}' must be a positive whole number")
    return int(raw)


def no_store_headers() -> list[tuple[str, str]]:
    """TS core ``NO_STORE_HEADERS`` for a response that carries a credential. A fresh
    list each call: a response appends its cookies to it."""
    return [("cache-control", "no-store"), ("pragma", "no-cache")]


@dataclass
class AuthResponse:
    """What every endpoint handler returns; integrations translate it to their framework."""

    status: int = 200
    body: Any = None
    headers: list[tuple[str, str]] = field(default_factory=list)
    redirect_to: str | None = None
    #: None means JSON; anything else (e.g. "text/html") sends `body` as-is
    media_type: str | None = None

    def set_cookie(self, value: str) -> None:
        self.headers.append(("set-cookie", value))


@dataclass
class Ctx:
    """Per-request context handed to endpoint handlers and plugin hooks."""

    auth: BetterAuth
    request: AuthRequest
    params: dict[str, str] = field(default_factory=dict)
    #: the outgoing response during after-hooks (None before the handler runs)
    response: Any = None
    #: ``{"session": ..., "user": ...}`` set when this request created a session (any
    #: path: email sign-in/up, oauth callback, verify-email auto-sign-in). After-hooks
    #: read it to react to a fresh login — mirrors TS ``ctx.context.newSession``.
    new_session: dict[str, Any] | None = None
    _body: dict[str, Any] | None = None
    _session: Any = None
    _session_loaded: bool = False

    @property
    def _session_outside_store(self) -> bool:
        """True when a plugin built the session itself (an API key)."""
        return self.request.session_outside_store

    @_session_outside_store.setter
    def _session_outside_store(self, value: bool) -> None:
        self.request.session_outside_store = value

    @property
    def adapter(self):
        return self.auth.adapter

    @property
    def internal(self):
        """The InternalAdapter seam — core writes route through it so databaseHooks fire."""
        return self.auth.internal

    def body(self, types: dict[str, Any] | None = None) -> dict[str, Any]:
        """The JSON body. ``types`` maps a field to the type(s) it must have when it is
        there and not null; anything else answers 400 instead of failing in the database."""
        if self._body is None:
            self._body = self.request.json()
        for name, expected in (types or {}).items():
            value = self._body.get(name)
            if value is None:
                continue
            is_bool = isinstance(value, bool)  # bool is an int in Python, not in JSON
            if not isinstance(value, expected) or (is_bool and expected is not bool):
                raise APIError(400, "INVALID_BODY", f"'{name}' has the wrong type")
        return self._body

    async def get_session(self) -> dict[str, Any] | None:
        """Return ``{"session": ..., "user": ...}`` for the request cookie, or None."""
        if not self._session_loaded:
            self._session = await self.auth.load_session(self.request)
            self._session_loaded = True
        return self._session

    async def get_authoritative_session(
        self, *, allow_outside_store: bool = False
    ) -> dict[str, Any] | None:
        """The session read from the database, never from the cookie cache (TS v1.7.30
        ``getAuthoritativeSessionFromCtx``): for changes to a sign-in method, where a
        session revoked a minute ago must not pass.

        A session a plugin built without a stored row (an API key) has nothing to
        re-read: it is refused unless ``allow_outside_store`` (TS 60d9eeb87).
        """
        if self._session_outside_store:
            return self._session if allow_outside_store else None
        from .session import get_session

        self._session, _cookies = await get_session(self.auth, self.request, disable_cache=True)
        self._session_loaded = True
        return self._session

    async def require_authoritative_session(
        self, *, allow_outside_store: bool = False
    ) -> dict[str, Any]:
        """:meth:`require_session` on the database's answer."""
        result = await self.get_authoritative_session(allow_outside_store=allow_outside_store)
        if result is None:
            raise APIError(401, "UNAUTHORIZED")
        return result

    async def require_session(self) -> dict[str, Any]:
        """The port's ``sessionMiddleware`` (TS session.ts:543-549): 401 ``UNAUTHORIZED``,
        message "Unauthorized" (the default derived from the code)."""
        result = await self.get_session()
        if result is None:
            raise APIError(401, "UNAUTHORIZED")
        return result
