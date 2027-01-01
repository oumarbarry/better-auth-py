"""Discovery metadata — RFC 8414 authorization-server + OIDC discovery documents.

Port of TS ``packages/oauth-provider/src/metadata.ts`` and ``authorize.ts``
(``validateIssuerUrl``) at v1.7.6. TS ``ctx.context.baseURL`` maps to
``auth.base_url + auth.base_path``.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

from ...types import AuthResponse
from .claims import LEVEL_0_ACR, get_supported_claims
from .dpop import DPOP_SIGNING_ALGORITHMS
from .utils import (
    PRIVATE_KEY_JWT_SIGNING_ALGORITHMS,
    get_jwt_plugin,
    get_supported_grant_types,
)

if TYPE_CHECKING:
    from ...auth import BetterAuth

logger = logging.getLogger("better_auth")

#: TS METADATA_CACHE_CONTROL.
METADATA_CACHE_CONTROL = "public, max-age=15, stale-while-revalidate=15, stale-if-error=86400"


def validate_issuer_url(issuer: str) -> str:
    """Strip query/fragment/trailing slash, preserve path, TS ``validateIssuerUrl``. The scheme
    is kept as configured: the issuer must match the ``iss`` of issued tokens (RFC 9207 §2.4,
    a3f50d064). Returns the input unchanged if it is not a parseable absolute URL."""
    parts = urlsplit(issuer)
    if not parts.scheme or not parts.netloc:
        return issuer
    rebuilt = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    return rebuilt.rstrip("/")


def _base_url(auth: BetterAuth) -> str:
    return f"{auth.base_url}{auth.base_path}"


def _apply_metadata_extensions(
    auth: BetterAuth, opts: Any, kind: str, document: dict[str, Any]
) -> None:
    """TS ``applyOAuthProviderMetadataExtensions`` (extensions.ts:381): companion plugins add
    keys first-wins, never overriding what the provider already wrote. A key two extensions
    contribute keeps the first value and logs a warning (be0d01c8c)."""
    base = set(document)
    for contribute in getattr(opts, "extension_metadata", None) or []:
        for key, value in contribute(auth).items():
            if key not in document:
                document[key] = value
            elif key not in base:
                logger.warning(
                    "oauth-provider: two extensions contributed the discovery metadata key "
                    f'"{key}" to {kind}; keeping the first-registered value.'
                )


def _configured_issuer(auth: BetterAuth, opts: Any) -> str:
    """TS ``getConfiguredIssuer``: the jwt plugin issuer, else the base URL, as configured."""
    jwt_plugin = None if getattr(opts, "disable_jwt_plugin", False) else get_jwt_plugin(auth)
    return (getattr(jwt_plugin, "issuer", None) if jwt_plugin else None) or _base_url(auth)


def _issuer(auth: BetterAuth, opts: Any) -> str:
    return validate_issuer_url(_configured_issuer(auth, opts))


def accepted_issuers(auth: BetterAuth, opts: Any) -> list[str]:
    """TS ``getAcceptedIssuers`` (0c6305e21): the published issuer and, when it differs, the
    configured value this server's own tokens carry (a trailing slash, for example)."""
    configured = _configured_issuer(auth, opts)
    issuer = validate_issuer_url(configured)
    return [issuer] if configured == issuer else [issuer, configured]


def build_auth_server_metadata(auth: BetterAuth, opts: Any) -> dict[str, Any]:
    """RFC 8414 authorization-server metadata, extension keys included."""
    document = _auth_server_document(auth, opts)
    _apply_metadata_extensions(auth, opts, "oauth-authorization-server", document)
    return document


def _advertised_auth_methods(opts: Any) -> list[str] | None:
    return (getattr(opts, "advertised_metadata", None) or {}).get(
        "token_endpoint_auth_methods_supported"
    )


def _auth_server_document(auth: BetterAuth, opts: Any) -> dict[str, Any]:
    """TS ``authServerMetadata`` with the OIDC-plugin overrides applied
    (scopes/DCR/public-client/grants/jwt-disabled), before extensions."""
    base = _base_url(auth)
    jwt_disabled = bool(getattr(opts, "disable_jwt_plugin", False))
    jwt_plugin = None if jwt_disabled else get_jwt_plugin(auth)

    advertised = getattr(opts, "advertised_metadata", None) or {}
    scopes_supported = advertised.get("scopes_supported") or getattr(opts, "scopes", None)
    grant_types = get_supported_grant_types(opts)
    dcr = bool(getattr(opts, "allow_dynamic_client_registration", False))
    public_client = bool(getattr(opts, "allow_unauthenticated_client_registration", False))

    if jwt_disabled:
        jwks_uri = None
    else:
        jwks_path = getattr(jwt_plugin, "jwks_path", "/jwks")
        jwks_uri = getattr(jwt_plugin, "remote_url", None) or f"{base}{jwks_path}"

    response_types_supported = [] if "authorization_code" not in grant_types else ["code"]
    endpoint_auth_methods = ["client_secret_basic", "client_secret_post", "private_key_jwt"]
    # TS metadata.ts:130 (dd04a8838): advertised_metadata overrides the derived list, and
    # revocation lists "none" exactly when the token endpoint does (dc7e2c3a6).
    token_endpoint_auth_methods = _advertised_auth_methods(opts) or [
        *(["none"] if public_client else []),
        *endpoint_auth_methods,
    ]
    none_first = ["none"] if "none" in token_endpoint_auth_methods else []
    signing_algs = list(PRIVATE_KEY_JWT_SIGNING_ALGORITHMS)
    metadata: dict[str, Any] = {
        "scopes_supported": scopes_supported,
        "issuer": _issuer(auth, opts),
        "authorization_endpoint": f"{base}/oauth2/authorize",
        "token_endpoint": f"{base}/oauth2/token",
        "jwks_uri": jwks_uri,
        "registration_endpoint": f"{base}/oauth2/register" if dcr else None,
        "introspection_endpoint": f"{base}/oauth2/introspect",
        "revocation_endpoint": f"{base}/oauth2/revoke",
        "response_types_supported": response_types_supported,
        "response_modes_supported": ["query"],
        "grant_types_supported": grant_types,
        # private_key_jwt on every client-authenticated endpoint (TS metadata.ts:68, aebf66d8e).
        "token_endpoint_auth_methods_supported": token_endpoint_auth_methods,
        "token_endpoint_auth_signing_alg_values_supported": signing_algs,
        "introspection_endpoint_auth_methods_supported": endpoint_auth_methods,
        "introspection_endpoint_auth_signing_alg_values_supported": signing_algs,
        "revocation_endpoint_auth_methods_supported": [*none_first, *endpoint_auth_methods],
        "revocation_endpoint_auth_signing_alg_values_supported": signing_algs,
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": True,
        # RFC 9449 (TS metadata.ts:100, aedcb974f).
        "dpop_signing_alg_values_supported": list(
            (getattr(opts, "dpop", None) or {}).get("signingAlgorithms") or DPOP_SIGNING_ALGORITHMS
        ),
        # Logout Tokens are verified on the jwt plugin's JWKS (metadata.ts:40-42,103-104).
        "backchannel_logout_supported": not jwt_disabled,
        "backchannel_logout_session_supported": not jwt_disabled,
    }
    return {k: v for k, v in metadata.items() if v is not None}


def build_oidc_server_metadata(auth: BetterAuth, opts: Any) -> dict[str, Any]:
    """OIDC discovery metadata — TS ``oidcServerMetadata`` (extends the auth-server doc)."""
    base = _base_url(auth)
    jwt_disabled = bool(getattr(opts, "disable_jwt_plugin", False))
    jwt_plugin = None if jwt_disabled else get_jwt_plugin(auth)

    key_pair_alg = (getattr(jwt_plugin, "key_pair_config", None) or {}).get("alg")
    if key_pair_alg:
        id_token_algs = [key_pair_alg]
    elif jwt_disabled:
        id_token_algs = ["HS256"]
    else:
        id_token_algs = ["EdDSA"]

    metadata = _auth_server_document(auth, opts)
    metadata.update(
        {
            "claims_supported": get_supported_claims(opts),
            # TS metadata.ts:171-199 (e3125e872, a966815b1, 267229bd2).
            "claims_parameter_supported": True,
            "userinfo_endpoint": f"{base}/oauth2/userinfo",
            "subject_types_supported": ["public", "pairwise"]
            if getattr(opts, "pairwise_secret", None)
            else ["public"],
            "acr_values_supported": [LEVEL_0_ACR],
            "id_token_signing_alg_values_supported": id_token_algs,
            "end_session_endpoint": f"{base}/oauth2/end-session",
            "request_parameter_supported": False,
            "request_uri_parameter_supported": False,
            "prompt_values_supported": ["login", "consent", "create", "select_account", "none"],
        }
    )
    _apply_metadata_extensions(auth, opts, "openid-configuration", metadata)
    return metadata


def metadata_response(body: Any, *, head: bool = False) -> AuthResponse:
    """Wrap a metadata document with the discovery cache headers — TS ``metadataResponse``.
    ``head`` returns an empty body (HEAD)."""
    return AuthResponse(
        status=200,
        body=None if head else body,
        headers=[
            ("Cache-Control", METADATA_CACHE_CONTROL),
            ("Content-Type", "application/json"),
        ],
    )
