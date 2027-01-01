"""GET /oauth2/authorize — the authorization-code flow + signed-query resume.

Port of TS ``packages/oauth-provider/src/authorize.ts`` (v1.7.6). GET query or form POST
(267229bd2). The flow: grant gate, request object and PAR handling, the authorization query
schema (errors go to a registered ``redirect_uri`` per RFC 6749 §4.1.2.1, else the error page),
client validation, redirect_uri match (exact + RFC 8252 §7.3 loopback-IP port-agnostic), scope
validation, the OIDC ``claims`` request (openid required, essential ``acr``), RFC 8707 resource
policy, PKCE enforcement, session/prompt gates (``max_age``, signed login/consent page redirects
or OIDC ``prompt=none`` error redirects), consent lookup (scopes, UserInfo claims, resources),
and authorization-code minting into the verification store with the bound resources.

Request-scoped state (TS ``defineRequestState`` / ``oAuthState``) is stashed on the ``Ctx``
object, which the core dispatcher threads through before-hook -> endpoint -> after-hook.
"""

from __future__ import annotations

import inspect
import json
import math
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ...crypto import generate_random_string
from ...session import utcnow
from ...types import APIError, AuthResponse, Ctx
from .claims import (
    LEVEL_0_ACR,
    can_satisfy_essential_acr_request,
    get_requested_user_info_claims,
    get_supported_claims,
    is_claims_request_input,
    is_valid_oidc_claims_request,
)
from .metadata import _issuer
from .resources import resolve_resource_policy, to_resource_list
from .signed_query import Pairs
from .token import _resource_issue
from .utils import (
    INSECURE_REDIRECT_URI_MESSAGE,
    OAuthError,
    client_allows_grant,
    find_consent,
    format_error_url,
    get_consent_reference_id,
    handle_redirect,
    is_loopback_ip,
    is_pkce_required,
    is_redirect_uri_transport_allowed,
    is_unambiguous_uri,
    normalize_timestamp_value,
    parse_prompt,
    redirect_uri_syntax_issue,
    search_params_to_query,
    sign_oauth_query,
    store_token,
)

# --- request-scoped state (TS oAuthState) --------------------------------------------

_STATE_ATTR = "_oauth_provider_state"

#: Code alphabet — TS ``generateRandomString(32, "a-z", "A-Z", "0-9")``.
_CODE_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def set_oauth_state(ctx: Ctx, state: dict[str, Any] | None) -> None:
    setattr(ctx, _STATE_ATTR, state)


def get_oauth_state(ctx: Ctx) -> dict[str, Any] | None:
    return getattr(ctx, _STATE_ATTR, None)


async def _maybe_await(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


def get_issuer(ctx: Ctx, opts: Any) -> str:
    """RFC 9207 issuer identifier — TS ``getIssuer`` (jwt-plugin issuer ?? baseURL, validated)."""
    return _issuer(ctx.auth, opts)


def _error_page(ctx: Ctx) -> str:
    cfg = getattr(ctx.auth, "on_api_error", None)
    return getattr(cfg, "error_url", None) or f"{ctx.auth.base_url}{ctx.auth.base_path}/error"


def get_error_url(ctx: Ctx, error: str, description: str) -> str:
    """Error page for pre-redirect_uri-validation failures — TS ``getErrorURL``."""
    return format_error_url(_error_page(ctx), error, description)


def serialize_authorization_query(query: dict[str, Any]) -> Pairs:
    """Flatten the authorization query into ordered pairs (skip ``None``) — TS
    ``serializeAuthorizationQuery``."""
    pairs: Pairs = []
    for key, value in query.items():
        if value is None:
            continue
        if isinstance(value, list):
            pairs.extend((key, str(item)) for item in value)
        else:
            pairs.append((key, str(value)))
    return pairs


def _redirect_with_code_url(redirect_uri: str, params: Pairs) -> str:
    """Apply ``URLSearchParams.set`` semantics (replace-then-append) to ``redirect_uri``."""
    parts = urlsplit(redirect_uri)
    existing = parse_qsl(parts.query, keep_blank_values=True)
    set_keys = {k for k, _ in params}
    merged = [(k, v) for k, v in existing if k not in set_keys] + params
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(merged), parts.fragment))


# --- signed prompt-page redirects ----------------------------------------------------


def sign_params(
    ctx: Ctx,
    opts: Any,
    query: dict[str, Any],
    *,
    post_login_cleared_for_session: str | None = None,
) -> str:
    """Sign the authorization query for an app-hosted page redirect — TS ``signParams``."""
    issued_at = int(utcnow().timestamp() * 1000)
    iat = issued_at // 1000
    # TS authorize.ts:1162 (850032813).
    exp = iat + (getattr(opts, "signed_query_expires_in", None) or opts.code_expires_in or 600)
    return sign_oauth_query(
        serialize_authorization_query(query),
        ctx.auth.secret,
        exp=exp,
        issued_at_ms=issued_at,
        post_login_cleared_for_session=post_login_cleared_for_session,
    )


def _redirect_with_prompt_code(
    ctx: Ctx,
    opts: Any,
    query: dict[str, Any],
    prompt_type: str,
    *,
    page: str | None = None,
    session_id: str | None = None,
) -> AuthResponse:
    """Redirect to the signed app-hosted page for ``prompt_type`` — TS ``redirectWithPromptCode``."""  # noqa: E501
    post_login = getattr(opts, "post_login", None)
    cleared = session_id if (prompt_type == "consent" and post_login) else None
    signed = sign_params(ctx, opts, query, post_login_cleared_for_session=cleared)

    path = opts.login_page
    if prompt_type == "select_account":
        path = (getattr(opts, "select_account", None) or {}).get("page") or opts.login_page
    elif prompt_type == "post_login":
        if not (post_login and post_login.get("page")):
            raise APIError(500, "INTERNAL_SERVER_ERROR", "postLogin should have been defined")
        path = post_login["page"]
    elif prompt_type == "consent":
        path = opts.consent_page
    elif prompt_type == "create":
        path = (getattr(opts, "signup", None) or {}).get("page") or opts.login_page
    return handle_redirect(ctx, f"{page or path}?{signed}")


def _redirect_prompt_none_error(
    ctx: Ctx, opts: Any, query: dict[str, Any], error: str, description: str
) -> AuthResponse:
    return handle_redirect(
        ctx,
        format_error_url(
            query["redirect_uri"], error, description, query.get("state"), get_issuer(ctx, opts)
        ),
    )


# --- authorization-code minting ------------------------------------------------------


async def redirect_with_authorization_code(
    ctx: Ctx,
    opts: Any,
    *,
    query: dict[str, Any],
    client_id: str,
    user_id: str,
    session_id: str,
    auth_time: int,
    reference_id: str | None,
    resource: list[str],
) -> AuthResponse:
    """Mint an authorization code into the verification store and redirect — TS
    ``redirectWithAuthorizationCode``."""
    code = generate_random_string(32, _CODE_ALPHABET)
    iat = int(utcnow().timestamp())
    exp = iat + (opts.code_expires_in or 600)
    value = json.dumps(
        {
            "type": "authorization_code",
            "query": query,
            "userId": user_id,
            "sessionId": session_id,
            # Omitted when unset, like TS JSON.stringify: the TS verification schema rejects null.
            **({"referenceId": reference_id} if reference_id is not None else {}),
            "authTime": auth_time,
            # Resources authorized for the grant, narrowed but never widened at /token.
            "resource": resource,
        },
        separators=(",", ":"),
    )
    stored = await ctx.internal.create_verification_value(
        {
            "identifier": await store_token(opts.store_tokens, code, "authorization_code"),
            "value": value,
            "createdAt": datetime.fromtimestamp(iat, tz=timezone.utc),
            "updatedAt": datetime.fromtimestamp(iat, tz=timezone.utc),
            "expiresAt": datetime.fromtimestamp(exp, tz=timezone.utc),
        }
    )
    # A verification.create.before hook can veto the code (TS authorize.ts:1089, bde96d18d).
    if not stored:
        return handle_redirect(
            ctx,
            format_error_url(
                query["redirect_uri"],
                "server_error",
                "unable to issue an authorization code",
                query.get("state"),
                get_issuer(ctx, opts),
            ),
        )

    params: Pairs = [("code", code)]
    if query.get("state"):
        params.append(("state", query["state"]))
    params.append(("iss", get_issuer(ctx, opts)))
    return handle_redirect(ctx, _redirect_with_code_url(query["redirect_uri"], params))


# --- authorization request validation (types/zod.ts:106, oauth-endpoint.ts:223) -----

_PROMPT_TOKENS = ("none", "consent", "login", "create", "select_account")
_DPOP_JKT = re.compile(r"^[A-Za-z0-9_-]{43}$")
_JS_DECIMAL = re.compile(r"^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$")
_JS_PREFIXED = re.compile(r"^0([xXoObB])([0-9A-Fa-f]+)$")


def _js_number(value: str) -> float:
    """JS ``Number(string)`` for the trimmed ``max_age`` text (NaN when not numeric)."""
    text = value.strip()
    prefixed = _JS_PREFIXED.match(text)
    if prefixed:
        base = {"x": 16, "o": 8, "b": 2}[prefixed.group(1).lower()]
        try:
            return float(int(prefixed.group(2), base))
        except ValueError:
            return math.nan
    if text in ("Infinity", "+Infinity"):
        return math.inf
    if text == "-Infinity":
        return -math.inf
    return float(text) if _JS_DECIMAL.match(text) else math.nan


def _prompt_issue(value: str) -> str | None:
    tokens = [t.strip() for t in value.split(" ") if t.strip()]
    if not tokens:
        return "prompt must include at least one value"
    for token in tokens:
        if token not in _PROMPT_TOKENS:
            return f"unsupported prompt value: {token}"
    if "none" in tokens and len(set(tokens)) > 1:
        return "prompt=none cannot be combined with other prompt values"
    return None


class _QueryIssue(Exception):
    def __init__(self, error: str, description: str) -> None:
        super().__init__(description)
        self.error = error
        self.description = description


def _string_field(query: dict[str, Any], field: str) -> str | None:
    value = query.get(field)
    if value is None:
        return None
    if isinstance(value, list):
        raise _QueryIssue("invalid_request", f"{field} must not appear more than once")
    if not isinstance(value, str):
        raise _QueryIssue("invalid_request", f"{field} must be a string")
    return value


def _enum_field(query: dict[str, Any], field: str, allowed: str, error: str) -> None:
    value = _string_field(query, field)
    if value is not None and value != allowed:
        raise _QueryIssue(error, f"{field} must be one of: {allowed}")


def parse_authorization_query(query: dict[str, Any]) -> dict[str, Any]:
    """TS ``authorizationQuerySchema`` + ``mapIssuesToOAuthError`` (first issue in schema
    order). Returns the parsed query (``max_age`` as an int); raises :class:`_QueryIssue`."""
    _enum_field(query, "response_type", "code", "unsupported_response_type")
    for field in ("request", "request_uri"):
        _string_field(query, field)
    redirect_uri = _string_field(query, "redirect_uri")
    if redirect_uri is not None:
        issue = redirect_uri_syntax_issue(redirect_uri)  # TS a3f50d064
        if issue:
            raise _QueryIssue("invalid_request", f"redirect_uri: {issue}")
    for field in ("scope", "state"):
        _string_field(query, field)
    client_id = _string_field(query, "client_id")
    if client_id is None:
        raise _QueryIssue("invalid_request", "client_id is required")
    if not client_id:
        raise _QueryIssue("invalid_request", "client_id: client_id is required")
    prompt = _string_field(query, "prompt")
    if prompt is not None:
        issue = _prompt_issue(prompt)
        if issue:
            raise _QueryIssue("invalid_request", f"prompt: {issue}")
    for field in ("display", "ui_locales"):
        _string_field(query, field)
    parsed = dict(query)
    max_age = query.get("max_age")
    if max_age is not None:
        if isinstance(max_age, str) and not max_age.strip():
            raise _QueryIssue(
                "invalid_request", "max_age: Too small: expected string to have >=1 characters"
            )
        if isinstance(max_age, bool) or not isinstance(max_age, (str, int, float)):
            raise _QueryIssue("invalid_request", "max_age: Invalid input")
        number = _js_number(max_age) if isinstance(max_age, str) else float(max_age)
        if not math.isfinite(number) or number != int(number) or number < 0:
            raise _QueryIssue("invalid_request", "max_age: max_age must be a non-negative integer")
        parsed["max_age"] = int(number)
    for field in ("acr_values", "login_hint", "id_token_hint", "code_challenge"):
        _string_field(query, field)
    _enum_field(query, "code_challenge_method", "S256", "invalid_request")
    _string_field(query, "nonce")
    claims = query.get("claims")
    if claims is not None and not is_claims_request_input(claims):
        raise _QueryIssue("invalid_request", "claims: Invalid input")
    dpop_jkt = _string_field(query, "dpop_jkt")
    if dpop_jkt is not None and not _DPOP_JKT.match(dpop_jkt):
        raise _QueryIssue(
            "invalid_request",
            "dpop_jkt: dpop_jkt must be a base64url-encoded SHA-256 JWK thumbprint",
        )
    resource = query.get("resource")
    if resource is not None:
        issue = _resource_issue(resource)
        if issue:
            raise _QueryIssue("invalid_request", f"resource: {issue}")
    return parsed


def _derive_response_mode(raw: dict[str, Any]) -> str:
    """TS ``deriveResponseMode`` (authorize.ts:106): OIDC Core §5 error channel."""
    mode = raw.get("response_mode")
    if mode in ("fragment", "query"):
        return mode
    response_type = raw.get("response_type")
    if isinstance(response_type, str) and re.search(r"\b(token|id_token)\b", response_type):
        return "fragment"
    return "query"


async def resolve_trusted_redirect_uri(
    ctx: Ctx, opts: Any, client_id: str | None, redirect_uri: str | None
) -> str | None:
    """TS ``resolveTrustedRedirectUri``: ``redirect_uri`` when it is registered for an enabled
    client, else ``None`` so callers fall back to the error page (no open redirect)."""
    if not client_id or not redirect_uri:
        return None
    from .client_crud import get_client

    try:
        client = await get_client(ctx, opts, client_id)
    except Exception:
        return None
    if not client or client.get("disabled"):
        return None
    is_web = client.get("applicationType") == "web"
    if not is_redirect_uri_transport_allowed(opts, redirect_uri, is_web):
        return None
    return redirect_uri if await _redirect_uri_allowed(opts, client, redirect_uri) else None


async def _redirect_uri_allowed(opts: Any, client: dict[str, Any], redirect_uri: str) -> bool:
    """TS authorize.ts:590: the built-in match, or ``validate_redirect_uri`` when configured.
    Callers apply the transport policy first. The callback never sees a URI a browser could
    read differently (TS ``isSafeCustomRedirectUri`` plus :func:`is_unambiguous_uri`), and
    a throwing callback rejects (fail closed)."""
    registered = client.get("redirectUris") or []
    default_result = _match_redirect_uri(
        registered, redirect_uri, is_web_client=client.get("applicationType") == "web"
    )
    validate = getattr(opts, "validate_redirect_uri", None)
    if not validate:
        return default_result
    if not is_unambiguous_uri(redirect_uri):
        return False
    try:
        return bool(await _maybe_await(validate(redirect_uri, list(registered), default_result)))
    except Exception:
        return False


async def redirect_on_error(
    ctx: Ctx, opts: Any, raw: dict[str, Any], error: str, description: str
) -> AuthResponse:
    """TS ``authorizeRedirectOnError`` (authorize.ts:366): deliver the error to a registered
    ``redirect_uri`` of an enabled client (RFC 6749 §4.1.2.1), else to the error page."""
    client_id = raw.get("client_id") if isinstance(raw.get("client_id"), str) else None
    redirect_uri = raw.get("redirect_uri") if isinstance(raw.get("redirect_uri"), str) else None
    trusted = await resolve_trusted_redirect_uri(ctx, opts, client_id, redirect_uri)
    if trusted:
        state = raw.get("state") if isinstance(raw.get("state"), str) else None
        return handle_redirect(
            ctx,
            format_error_url(
                trusted,
                error,
                description,
                state,
                get_issuer(ctx, opts),
                _derive_response_mode(raw),
            ),
        )
    return handle_redirect(ctx, get_error_url(ctx, error, description))


def request_query(ctx: Ctx) -> dict[str, Any]:
    """The GET query with repeated keys kept as lists (the TS router array-promotes them),
    read from the absolute request URL when the integration provides it."""
    url = ctx.request.url
    if url and "?" in url:
        raw = url.split("?", 1)[1].split("#", 1)[0]
        return search_params_to_query(parse_qsl(raw, keep_blank_values=True))
    return dict(ctx.request.query)


def form_query(ctx: Ctx) -> dict[str, Any]:
    """A form-encoded POST authorization request (267229bd2); repeated keys collapse to the
    last value like the TS form-body parser."""
    ctype = (ctx.request.headers.get("content-type") or "").lower()
    if "application/x-www-form-urlencoded" in ctype:
        return dict(parse_qsl(ctx.request.body.decode("utf-8", "replace"), keep_blank_values=True))
    try:
        body = ctx.body()
    except Exception:
        return {}
    return dict(body) if isinstance(body, dict) else {}


def _is_within_max_age(created_at: datetime, max_age: int) -> bool:
    """TS ``isWithinMaxAge`` (authorize.ts:50)."""
    if max_age == 0:
        return False
    return (utcnow() - created_at).total_seconds() * 1000 <= max_age * 1000


# --- main endpoint -------------------------------------------------------------------


async def authorize_endpoint(
    ctx: Ctx, opts: Any, query: dict[str, Any], settings: dict[str, Any] | None = None
) -> AuthResponse:
    settings = settings or {}

    # 1. Grant gate.
    if opts.grant_types and "authorization_code" not in opts.grant_types:
        raise APIError(404, "NOT_FOUND")

    query = dict(query)
    request_object = query.get("request") if isinstance(query.get("request"), str) else None
    request_uri = query.get("request_uri") if isinstance(query.get("request_uri"), str) else None
    if request_object is not None and request_uri is not None:
        return await redirect_on_error(
            ctx,
            opts,
            query,
            "invalid_request",
            "request and request_uri cannot be used together",
        )
    if request_object is not None:
        return await redirect_on_error(
            ctx, opts, query, "request_not_supported", "request object not supported"
        )

    # 2. PAR (request_uri) resolution — RFC 9126 §4: only client_id carried from the URL.
    if request_uri is not None:
        url_client_id = query.get("client_id") if isinstance(query.get("client_id"), str) else None
        if not url_client_id:
            return await redirect_on_error(
                ctx, opts, query, "invalid_request", "client_id is required"
            )
        resolver = getattr(opts, "request_uri_resolver", None)
        if resolver is None:
            return await redirect_on_error(
                ctx, opts, query, "request_uri_not_supported", "request_uri not supported"
            )
        resolved = await _maybe_await(
            resolver({"requestUri": request_uri, "clientId": url_client_id, "ctx": ctx})
        )
        if not resolved:
            return await redirect_on_error(
                ctx, opts, query, "invalid_request_uri", "request_uri is invalid or expired"
            )
        query = dict(resolved)
        query["client_id"] = url_client_id

    try:
        query = parse_authorization_query(query)
    except _QueryIssue as issue:
        return await redirect_on_error(ctx, opts, query, issue.error, issue.description)

    # ponytail: TS also stashes the resolved query in oAuthState here for the social
    # round-trip getOAuthState persistence; the port has no cross-request oAuthState store
    # (consent/continue read the same-request before-hook stash), so this is a no-op — skip.

    if not query.get("response_type"):
        return await redirect_on_error(
            ctx, opts, query, "invalid_request", "response_type is required"
        )

    prompt_set = parse_prompt(query.get("prompt") or "")
    prompt_none = "none" in prompt_set
    select_account = getattr(opts, "select_account", None)
    if "select_account" in prompt_set and not (select_account and select_account.get("page")):
        return handle_redirect(
            ctx, get_error_url(ctx, "unsupported_prompt_select_account", "unsupported prompt type")
        )
    if query.get("response_type") != "code":
        return handle_redirect(
            ctx, get_error_url(ctx, "unsupported_response_type", "unsupported response type")
        )

    # 4. Client validation.
    from .client_crud import get_client

    client = await get_client(ctx, opts, query["client_id"])
    if not client:
        return handle_redirect(ctx, get_error_url(ctx, "invalid_client", "client not found"))
    if client.get("disabled"):
        return handle_redirect(ctx, get_error_url(ctx, "client_disabled", "client is disabled"))
    if not client_allows_grant(client, "authorization_code"):
        return handle_redirect(
            ctx,
            get_error_url(
                ctx,
                "unauthorized_client",
                "client is not authorized to use the authorization_code grant",
            ),
        )

    # 5. redirect_uri match — exact string OR RFC 8252 §7.3 loopback-IP (port-agnostic).
    # TS authorize.ts:607 (a3f50d064): the HTTPS policy runs before the match.
    if query.get("redirect_uri") and not is_redirect_uri_transport_allowed(
        opts, query["redirect_uri"], client.get("applicationType") == "web"
    ):
        return handle_redirect(
            ctx, get_error_url(ctx, "invalid_request", INSECURE_REDIRECT_URI_MESSAGE)
        )
    if not query.get("redirect_uri") or not await _redirect_uri_allowed(
        opts, client, query["redirect_uri"]
    ):
        # TS authorize.ts:664 (c39714b75).
        description = (
            "invalid redirect uri" if query.get("redirect_uri") else ("redirect_uri is required")
        )
        return handle_redirect(ctx, get_error_url(ctx, "invalid_redirect", description))

    def rp_error(error: str, description: str) -> AuthResponse:
        return handle_redirect(
            ctx,
            format_error_url(
                query["redirect_uri"], error, description, query.get("state"), get_issuer(ctx, opts)
            ),
        )

    # 6. Scope validation.
    raw_scope = query.get("scope")
    requested_scopes = [s for s in raw_scope.split(" ") if s] if raw_scope else None
    if requested_scopes is not None:
        valid = set(client.get("scopes") or opts.scopes or [])
        invalid = [s for s in requested_scopes if s not in valid]
        if invalid:
            return rp_error(
                "invalid_scope", f"The following scopes are invalid: {', '.join(invalid)}"
            )
    # TS authorize.ts:680 (3a7e13c5e): checked before a missing scope falls back to defaults.
    if getattr(opts, "require_openid", False) and "openid" not in (requested_scopes or []):
        return rp_error("invalid_scope", "the openid scope is required")
    if requested_scopes is None:
        requested_scopes = client.get("scopes") or opts.scopes or []
        query["scope"] = " ".join(requested_scopes)

    # OIDC claims request (396120120, a966815b1).
    openid_requested = "openid" in requested_scopes
    if query.get("claims") is not None and not openid_requested:
        return rp_error(
            "invalid_request", "openid scope must be requested when using the claims parameter"
        )
    if openid_requested and not is_valid_oidc_claims_request(query.get("claims")):
        return rp_error("invalid_request", "claims must be a valid Claims request object")
    if openid_requested and not can_satisfy_essential_acr_request(query.get("claims"), LEVEL_0_ACR):
        return rp_error("access_denied", "essential acr requirement cannot be met")
    requested_user_info_claims = get_requested_user_info_claims(
        query.get("claims"), get_supported_claims(opts)
    )

    # RFC 8707: fail fast on unusable resources before consent (authorize.ts:597).
    if query.get("resource") is not None:
        try:
            await resolve_resource_policy(
                ctx,
                opts,
                resource=query["resource"],
                client_id=client["clientId"],
                requested_scopes=requested_scopes,
            )
        except OAuthError as error:
            return rp_error(error.error, error.description)

    # 7. PKCE enforcement.
    reason = is_pkce_required(client, requested_scopes, query.get("nonce"))
    if reason and not (query.get("code_challenge") and query.get("code_challenge_method")):
        return rp_error("invalid_request", reason)
    if query.get("code_challenge") or query.get("code_challenge_method"):
        if not (query.get("code_challenge") and query.get("code_challenge_method")):
            return rp_error(
                "invalid_request", "code_challenge and code_challenge_method must both be provided"
            )
        if query["code_challenge_method"] != "S256":
            return rp_error(
                "invalid_request", "invalid code_challenge method, only S256 is supported"
            )

    requested_resources = to_resource_list(query.get("resource")) or []

    # 8. Session / prompt gates. A stale session under max_age re-authenticates through the
    # login page, like prompt=login (0e1770ac7).
    session = await ctx.get_session()
    max_age = query.get("max_age")
    satisfied_max_age = (
        session is not None
        and max_age is not None
        and _is_within_max_age(_created_at(session["session"]), max_age)
    )
    stale_for_max_age = session is not None and max_age is not None and not satisfied_max_age
    if not session or stale_for_max_age or "login" in prompt_set or "create" in prompt_set:
        if prompt_none:
            return _redirect_prompt_none_error(
                ctx, opts, query, "login_required", "authentication required"
            )
        return _redirect_with_prompt_code(
            ctx, opts, query, "create" if "create" in prompt_set else "login"
        )
    if satisfied_max_age:
        query.pop("max_age", None)

    ctx_common = {
        "headers": ctx.request.headers,
        "user": session["user"],
        "session": session["session"],
        "scopes": requested_scopes,
    }

    if settings.get("isAuthorize") and "select_account" in prompt_set:
        return _redirect_with_prompt_code(ctx, opts, query, "select_account")
    if (
        settings.get("isAuthorize")
        and select_account
        and await _maybe_await(select_account["shouldRedirect"](ctx_common))
    ):
        if prompt_none:
            return _redirect_prompt_none_error(
                ctx,
                opts,
                query,
                "account_selection_required",
                "End-User account selection is required",
            )
        return _redirect_with_prompt_code(ctx, opts, query, "select_account")

    signup = getattr(opts, "signup", None)
    if signup and signup.get("shouldRedirect"):
        result = await _maybe_await(signup["shouldRedirect"](ctx_common))
        if result:
            if prompt_none:
                return _redirect_prompt_none_error(
                    ctx, opts, query, "interaction_required", "End-User interaction is required"
                )
            return _redirect_with_prompt_code(
                ctx, opts, query, "create", page=result if isinstance(result, str) else None
            )

    post_login = getattr(opts, "post_login", None)
    if (
        not settings.get("postLogin")
        and post_login
        # TS authorize.ts:887 (0a1a87e38): True when coming back through /oauth2/continue.
        # The client chooses to send that request, so it proves no selection.
        and await _maybe_await(
            post_login["shouldRedirect"](
                {**ctx_common, "isContinuation": bool(settings.get("isPostLoginContinuation"))}
            )
        )
    ):
        if prompt_none:
            return _redirect_prompt_none_error(
                ctx, opts, query, "interaction_required", "End-User interaction is required"
            )
        return _redirect_with_prompt_code(ctx, opts, query, "post_login")

    if "consent" in prompt_set:
        return _redirect_with_prompt_code(
            ctx, opts, query, "consent", session_id=session["session"]["id"]
        )

    reference_id = await get_consent_reference_id(
        opts, {"user": session["user"], "session": session["session"], "scopes": requested_scopes}
    )

    auth_time = int(_created_at(session["session"]).timestamp() * 1000)

    # 9. Consent.
    if client.get("skipConsent"):
        return await redirect_with_authorization_code(
            ctx,
            opts,
            query=query,
            client_id=client["clientId"],
            user_id=session["user"]["id"],
            session_id=session["session"]["id"],
            auth_time=auth_time,
            reference_id=reference_id,
            resource=requested_resources,
        )

    consent = await find_consent(ctx, client["clientId"], session["user"]["id"], reference_id)
    consented_claims = (consent or {}).get("requestedUserInfoClaims") or []
    consented_resources = (consent or {}).get("resources") or []
    # Re-prompt when a scope, a claims.userinfo name (e3125e872) or a resource (b4b086722) is
    # not covered by the stored consent.
    if (
        not consent
        or not all(s in (consent.get("scopes") or []) for s in requested_scopes)
        or not all(c in consented_claims for c in requested_user_info_claims)
        or not all(r in consented_resources for r in requested_resources)
    ):
        if prompt_none:
            return _redirect_prompt_none_error(
                ctx, opts, query, "consent_required", "End-User consent is required"
            )
        return _redirect_with_prompt_code(
            ctx, opts, query, "consent", session_id=session["session"]["id"]
        )

    return await redirect_with_authorization_code(
        ctx,
        opts,
        query=query,
        client_id=client["clientId"],
        user_id=session["user"]["id"],
        session_id=session["session"]["id"],
        auth_time=auth_time,
        reference_id=reference_id,
        resource=requested_resources,
    )


def _created_at(session: dict[str, Any]) -> datetime:
    return normalize_timestamp_value(session.get("createdAt")) or utcnow()


_PORT_DIGITS = re.compile(r"^\d*$")


def _strip_loopback_redirect_port(uri: str) -> str | None:
    """TS ``stripLoopbackRedirectPort`` (authorize.ts:250, 4d09d5022): an ``http`` loopback
    URI (IP literal or ``localhost``) with its port removed, everything else kept verbatim;
    ``None`` when the URI is not an http loopback redirect."""
    try:
        parsed = urlsplit(uri)
        host = parsed.hostname or ""
    except ValueError:
        return None
    if parsed.scheme != "http" or not (is_loopback_ip(host) or host == "localhost"):
        return None
    separator = uri.find("://")
    if separator < 0:
        return None
    start = separator + 3
    end_match = re.search(r"[/?#]", uri[start:])
    end = start + end_match.start() if end_match else len(uri)
    authority = uri[start:end]
    if authority.startswith("["):
        closing = authority.find("]")
        if closing < 0:
            return None
        if authority[closing + 1 : closing + 2] != ":":
            return uri
        port_start = closing + 1
    else:
        port_start = authority.rfind(":")
        if port_start < 0:
            return uri
    if not _PORT_DIGITS.match(authority[port_start + 1 :]):
        return None
    return uri[: start + port_start] + uri[end:]


def _match_redirect_uri(
    registered_uris: list[str], requested: str | None, *, is_web_client: bool = False
) -> bool:
    """TS ``findRegisteredRedirectUri`` (authorize.ts:306): an exact match, or an http loopback
    redirect that differs from a registered one only by its port (RFC 8252 §7.3, RFC 9700
    §4.1.3). Web clients, on loopback only through ``allow_insecure_redirect_uri``, must match
    exactly (a3f50d064). A requested URI with a fragment or userinfo never matches."""
    if not requested:
        return False
    try:
        parsed = urlsplit(requested)
        has_userinfo = bool(parsed.username or parsed.password)
    except ValueError:
        return False
    if not parsed.scheme or "#" in requested or has_userinfo:
        return False
    without_port = None if is_web_client else _strip_loopback_redirect_port(requested)
    for registered in registered_uris:
        if registered == requested:
            return True
        if without_port and _strip_loopback_redirect_port(registered) == without_port:
            return True
    return False
