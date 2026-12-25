"""jwt — issue EdDSA-signed JWTs for the session and publish a JWKS for verification.

Port of TS ``packages/better-auth/src/plugins/jwt/`` (index.ts + utils.ts + adapter.ts
+ sign.ts + verify.ts + schema.ts). Verified at v1.6.23.

Storage fidelity is the prime directive: a ``jwks`` row written here must be readable
by a TS app sharing the DB and vice-versa. The columns are exactly TS ``schema.ts``
(``publicKey``, ``privateKey``, ``createdAt``, ``expiresAt`` + the ``id`` PK); the
``privateKey`` codec is ``crypto.encode/decode_jwk_private_key`` (already TS-verified).
TS also has nullable ``alg``/``crv`` columns, which this port does not write. The algorithm of
a key is read from the key itself, as TS v1.7.30 ``getKeyAlg`` does for rows without ``alg``.

The whole TS ``JWKOptions`` union is supported (``types.ts:176-196``): EdDSA/Ed25519 (the
default), ES256 (P-256), ES512 (P-521), PS256 and RS256 (``modulusLength`` default 2048).
Exported JWKs carry exactly jose's ``exportJWK`` member sets so a row minted here imports
with jose and vice-versa.
"""

from __future__ import annotations

import inspect
import json
import logging
import math
import re
import time
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any, ClassVar

import jwt as pyjwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from ..cookie_cache import (
    SESSION_COOKIE_JWT_AUDIENCE,
    SESSION_COOKIE_JWT_ISSUER,
    SESSION_COOKIE_JWT_TYPE,
    parse_session_cookie_jwt_payload,
)
from ..crypto import (
    b64url_decode_nopad,
    decode_jwk_private_key,
    encode_jwk_private_key,
    generate_ed25519_jwk_pair,
)
from ..plugins import HookSet, Plugin, PluginHook, add_expose_headers
from ..schema import Field, Schema
from ..session import utcnow
from ..types import APIError, AuthResponse, Ctx, dump_json

if TYPE_CHECKING:
    from ..auth import BetterAuth

logger = logging.getLogger("better_auth")

_DEFAULT_KEY_PAIR_CONFIG: dict[str, Any] = {"alg": "EdDSA", "crv": "Ed25519"}
#: TS ``JWKOptions`` types the curve into the alg — no ``crv`` config (types.ts:181-188).
_EC_CURVES: dict[str, type[ec.EllipticCurve]] = {"ES256": ec.SECP256R1, "ES512": ec.SECP521R1}
_RSA_ALGS = ("PS256", "RS256")
_DEFAULT_GRACE_PERIOD = 60 * 60 * 24 * 30  # 30 days (TS DEFAULT_GRACE_PERIOD)

_CURVE_ALGS = {"Ed25519": "EdDSA", "P-256": "ES256", "P-521": "ES512"}

#: TS ``schema.ts`` — the jwks table (``date`` -> port ``datetime``).
#: ponytail: without TS's nullable ``alg``/``crv`` columns, an RSA key of another algorithm
#: than the configured one (RS256 or PS256) cannot be told apart. Add them with a migration.
_SCHEMA: Schema = {
    "jwks": {
        "id": Field("string", required=True, unique=True),
        "publicKey": Field("string", required=True),
        "privateKey": Field("string", required=True),
        "createdAt": Field("datetime", required=True),
        "expiresAt": Field("datetime", required=False),
    },
}

# TS utils/time `sec` unit table (jose-style time spans).
_TIME_UNITS = {
    "s": 1, "sec": 1, "secs": 1, "second": 1, "seconds": 1,
    "m": 60, "min": 60, "mins": 60, "minute": 60, "minutes": 60,
    "h": 3600, "hr": 3600, "hrs": 3600, "hour": 3600, "hours": 3600,
    "d": 86400, "day": 86400, "days": 86400,
    "w": 604800, "week": 604800, "weeks": 604800,
    "y": 31557600, "yr": 31557600, "yrs": 31557600, "year": 31557600, "years": 31557600,
}  # fmt: skip
_TIME_RE = re.compile(
    r"^(?P<sign>[+-])? ?(?P<num>\d+(?:\.\d+)?) ?(?P<unit>[a-z]+)(?: (?P<suffix>ago|from now))?$",
    re.IGNORECASE,
)

_DECRYPT_ERROR = (
    "Failed to decrypt private key. Make sure the secret currently in use is the same as "
    "the one used to encrypt the private key. If you are using a different secret, either "
    "clean up your JWKS or disable private key encryption."
)


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def _sec(span: str) -> int:
    """Parse a jose/vercel-``ms`` time span (``"15m"``, ``"1 hour"``, ``"-1h"``,
    ``"1h ago"``) to seconds. ponytail: minimal parser covering TS ``sec``'s unit set;
    months are unsupported there too."""
    match = _TIME_RE.match(span.strip())
    if match is None:
        raise TypeError(f"Invalid time period format: {span!r}")
    unit = match.group("unit").lower()
    if unit not in _TIME_UNITS:
        raise TypeError(f"Invalid time period unit: {unit!r}")
    value = float(match.group("num")) * _TIME_UNITS[unit]
    if match.group("sign") == "-" or match.group("suffix") == "ago":
        value = -value
    return round(value)


def to_exp_jwt(expiration_time: int | float | datetime | str, iat: int) -> int | float:
    """TS ``toExpJWT`` — resolve ``options.jwt.expirationTime`` to a JWT ``exp`` (seconds):
    a number passes through, a ``datetime`` floors to epoch seconds, a time-span string is
    added to ``iat``."""
    if isinstance(expiration_time, bool):  # bool is an int subclass; reject explicitly
        raise TypeError("expirationTime must be a number, datetime, or time-span string")
    if isinstance(expiration_time, (int, float)):
        return expiration_time
    if isinstance(expiration_time, datetime):
        return math.floor(expiration_time.timestamp())
    return iat + _sec(expiration_time)


def _export_jwk(algorithm: Any, key: Any) -> dict[str, str]:
    """pyjwt's JWK export minus ``key_ops``, which jose's ``exportJWK`` does not emit."""
    jwk: dict[str, str] = algorithm.to_jwk(key, as_dict=True)
    jwk.pop("key_ops", None)
    return jwk


def generate_exported_key_pair(
    key_pair_config: dict[str, Any] | None = None,
) -> tuple[dict[str, str], dict[str, str], str]:
    """TS ``generateExportedKeyPair`` — a fresh key pair as ``(public_jwk, private_jwk, alg)``,
    with jose's ``generateKeyPair`` semantics per alg (ES256 -> P-256, ES512 -> P-521, RSA
    ``modulusLength`` default 2048 / public exponent 65537)."""
    cfg = key_pair_config or _DEFAULT_KEY_PAIR_CONFIG
    alg = cfg.get("alg", "EdDSA")
    if alg == "EdDSA":
        public_jwk, private_jwk = generate_ed25519_jwk_pair()
        return public_jwk, private_jwk, alg
    if alg in _EC_CURVES:
        ec_key = ec.generate_private_key(_EC_CURVES[alg]())
        return _export_jwk(ECAlgorithm, ec_key.public_key()), _export_jwk(ECAlgorithm, ec_key), alg
    if alg in _RSA_ALGS:
        rsa_key = rsa.generate_private_key(65537, cfg.get("modulusLength") or 2048)
        return (
            _export_jwk(RSAAlgorithm, rsa_key.public_key()),
            _export_jwk(RSAAlgorithm, rsa_key),
            alg,
        )
    raise NotImplementedError(f"jwt plugin: unsupported keyPairConfig.alg {alg!r}")


def key_from_jwk(jwk: dict[str, Any]) -> Any:
    """Decode a JWK (public or private) to the key object pyjwt signs/verifies with."""
    kty = jwk.get("kty")
    if kty == "OKP":  # Ed25519 — kept on the original, cross-runtime-verified byte path
        if "d" in jwk:
            return Ed25519PrivateKey.from_private_bytes(b64url_decode_nopad(jwk["d"]))
        return Ed25519PublicKey.from_public_bytes(b64url_decode_nopad(jwk["x"]))
    if kty == "EC":
        return ECAlgorithm.from_jwk(jwk)
    if kty == "RSA":
        return RSAAlgorithm.from_jwk(jwk)
    raise ValueError(f"unsupported JWK kty: {kty!r}")


_REMOTE_SIGN_ERROR = (
    "`jwt({ sessionCookieCache: true })` requires locally managed JWT plugin keys and does"
    " not support `jwt.sign`."
)


class _CookieCacheSigner:
    """plugins/jwt/cookie-cache.ts: session cookie caches as JWTs over the JWKS keys."""

    def __init__(self, plugin: JWTPlugin) -> None:
        self.plugin = plugin

    def _issuer(self, auth: BetterAuth) -> str:
        # cookie-cache.ts:19-24: the configured string base URL, else the request's
        # resolved base URL (base path included), else a fixed issuer
        if auth._dynamic_base_url is None:
            return auth._base_url or SESSION_COOKIE_JWT_ISSUER
        return f"{auth.base_url}{auth.base_path}" or SESSION_COOKIE_JWT_ISSUER

    async def sign(self, auth: BetterAuth, payload: dict[str, Any], expires_in: int) -> str:
        plugin = self.plugin
        key = await plugin._get_latest_or_new_key()
        now = math.floor(time.time())
        claims = {
            **payload,
            "sid": payload["session"]["token"],
            "iat": now,
            "exp": now + expires_in,
            "iss": self._issuer(auth),
            "aud": SESSION_COOKIE_JWT_AUDIENCE,
            "sub": payload["user"]["id"],
        }
        return pyjwt.encode(
            claims,
            key_from_jwk(plugin._decode_private(key)),
            algorithm=plugin._key_alg(key),
            headers={"kid": key["id"], "typ": SESSION_COOKIE_JWT_TYPE},
        )

    async def verify(self, auth: BetterAuth, token: str) -> tuple[dict[str, Any], float] | None:
        plugin = self.plugin
        try:
            header = pyjwt.get_unverified_header(token)
            kid = header.get("kid")
            if header.get("typ") != SESSION_COOKIE_JWT_TYPE or not kid:
                return None
            key = next((k for k in await plugin._get_all_keys() if k["id"] == kid), None)
            if key is None:
                return None
            alg = plugin._key_alg(key)
            claims = pyjwt.decode(
                token,
                key_from_jwk(json.loads(key["publicKey"])),
                algorithms=[alg],
                audience=SESSION_COOKIE_JWT_AUDIENCE,
                issuer=self._issuer(auth),
                leeway=15,
            )
        except Exception:
            logger.debug("Cookie-cache JWT verification failed", exc_info=True)
            return None
        payload = parse_session_cookie_jwt_payload(claims)
        if payload is None:
            return None
        exp = claims.get("exp")
        return payload, exp * 1000 if exp else time.time() * 1000


class JWTPlugin(Plugin):
    """Port of TS ``jwt(options)``. Flat snake_case kwargs mirror the TS ``jwks``/``jwt``
    option groups with identical defaults."""

    id = "jwt"
    schema: ClassVar[Schema] = _SCHEMA

    def __init__(
        self,
        *,
        # jwks group
        remote_url: str | None = None,
        key_pair_config: dict[str, Any] | None = None,
        disable_private_key_encryption: bool = False,
        rotation_interval: int | None = None,
        grace_period: int = _DEFAULT_GRACE_PERIOD,
        jwks_path: str = "/jwks",
        # jwt group
        issuer: str | None = None,
        audience: str | list[str] | None = None,
        expiration_time: int | float | datetime | str = "15m",
        define_payload: Any = None,
        get_subject: Any = None,
        sign: Any = None,
        # top-level
        disable_setting_jwt_header: bool = False,
        session_cookie_cache: bool = False,
    ) -> None:
        # TS init guards (index.ts:42-67).
        if sign is not None and remote_url is None:
            raise ValueError("options.jwks.remoteUrl must be set when using options.jwt.sign")
        if remote_url is not None and not (key_pair_config and key_pair_config.get("alg")):
            raise ValueError(
                "options.jwks.keyPairConfig.alg must be specified when using the oidc plugin "
                "with options.jwks.remoteUrl"
            )
        if (
            not isinstance(jwks_path, str)
            or len(jwks_path) == 0
            or not jwks_path.startswith("/")
            or ".." in jwks_path
        ):
            raise ValueError(
                "options.jwks.jwksPath must be a non-empty string starting with '/' and not "
                "contain '..'"
            )

        self.remote_url = remote_url
        self.key_pair_config = key_pair_config  # None -> EdDSA default applied at key gen
        self.disable_private_key_encryption = disable_private_key_encryption
        self.rotation_interval = rotation_interval
        self.grace_period = grace_period
        self.jwks_path = jwks_path
        self.issuer = issuer
        self.audience = audience
        self.expiration_time = expiration_time
        self.define_payload = define_payload
        self.get_subject = get_subject
        self.sign = sign
        self.disable_setting_jwt_header = disable_setting_jwt_header
        #: sign ``jwt``-strategy session cookie caches with this plugin's keys
        #: (TS ``sessionCookieCache``, types.ts:7-15)
        self.session_cookie_cache = session_cookie_cache
        self._auth: BetterAuth | None = None

    @property
    def auth(self) -> BetterAuth:
        assert self._auth is not None, "plugin.init() has not run yet"
        return self._auth

    # --- lifecycle --------------------------------------------------------------------

    def init(self, auth: BetterAuth) -> None:
        self._auth = auth
        if not self.session_cookie_cache:
            return
        # index.ts:74-106
        cache = auth.session_options.cookie_cache
        if cache.strategy != "jwt":
            raise ValueError(
                "`jwt({ sessionCookieCache: true })` requires"
                ' `session.cookieCache.strategy = "jwt"`.'
            )
        if self.sign is not None:
            raise ValueError(_REMOTE_SIGN_ERROR)
        max_age = cache.max_age or 60 * 5
        if max_age > self.grace_period:
            logger.warning(
                "[better-auth] `session.cookieCache.maxAge` (%ss) exceeds the JWT plugin JWKS"
                " grace period (%ss). Rotated keys may stop verifying cookie-cache JWTs before"
                " the cookie expires.",
                max_age,
                self.grace_period,
            )
        auth.cookie_cache_signer = _CookieCacheSigner(self)

    def routes(self) -> list[tuple[str, str, Any]]:
        return [
            ("GET", self.jwks_path, self._route_jwks),
            ("GET", "/token", self._route_token),
        ]

    def hooks(self) -> HookSet:
        return HookSet(
            after=[PluginHook(matcher=self._is_get_session, handler=self._after_get_session)]
        )

    # --- key config helpers -----------------------------------------------------------

    def _alg(self) -> str:
        cfg = self.key_pair_config or {}
        return cfg.get("alg") or "EdDSA"

    def _key_alg(self, key: dict[str, Any]) -> str:
        """TS v1.7.30 ``getKeyAlg`` (adapter.ts:33): a stored key keeps its own algorithm
        when ``key_pair_config`` changes. An RSA key does not name one."""
        if key.get("alg"):
            return key["alg"]
        public_jwk = json.loads(key["publicKey"])
        alg = _CURVE_ALGS.get(public_jwk.get("crv", ""))
        if alg is None and public_jwk.get("kty") == "RSA" and self._alg() not in _RSA_ALGS:
            return "RS256"
        return alg or self._alg()

    async def _signing_alg(self) -> str:
        """The algorithm the next token without a pinned key is signed with."""
        if self.sign is not None:
            return self._alg()
        return self._key_alg(await self._get_latest_or_new_key())

    # --- jwks adapter (default DB-backed; TS adapter.ts) ------------------------------

    async def _get_all_keys(self) -> list[dict[str, Any]]:
        return await self.auth.adapter.find_many("jwks")

    async def _get_latest_or_new_key(self, *, pinned: bool = False) -> dict[str, Any]:
        """TS v1.7.30 ``resolveSigningKey`` (sign.ts:104): the newest live key of the
        configured algorithm, else the newest live key, else a fresh one. ``pinned`` asks for
        the configured algorithm and never settles for another."""
        now = utcnow()
        keys = sorted(await self._get_all_keys(), key=lambda k: k["createdAt"], reverse=True)
        live = [k for k in keys if not k.get("expiresAt") or k["expiresAt"] > now]
        primary = next((k for k in live if self._key_alg(k) == self._alg()), None)
        if primary is None and live and not pinned:
            return live[0]
        return primary or await self._create_jwk()

    async def _create_jwk(self) -> dict[str, Any]:
        """TS ``createJwk`` — persist a new key. Writes only the TS ``schema.ts`` columns."""
        public_jwk, private_jwk, _alg = generate_exported_key_pair(self.key_pair_config)
        data: dict[str, Any] = {
            "publicKey": json.dumps(public_jwk),
            "privateKey": self._encode_private(private_jwk),
            "createdAt": utcnow(),
        }
        if self.rotation_interval is not None:
            data["expiresAt"] = utcnow() + timedelta(seconds=self.rotation_interval)
        return await self.auth.adapter.create("jwks", data)

    def _encode_private(self, private_jwk: dict[str, str]) -> str:
        if self.disable_private_key_encryption:
            return json.dumps(private_jwk)
        return encode_jwk_private_key(self.auth.secret_config, private_jwk)

    def _decode_private(self, key: dict[str, Any]) -> dict[str, str]:
        stored = key["privateKey"]
        if self.disable_private_key_encryption:
            return json.loads(stored)
        try:
            return decode_jwk_private_key(self.auth.secret_config, stored)
        except Exception as exc:  # nacl CryptoError / ValueError -> TS BetterAuthError message
            raise ValueError(_DECRYPT_ERROR) from exc

    # --- signing (TS sign.ts) ---------------------------------------------------------

    async def _sign(
        self,
        payload: dict[str, Any],
        *,
        issuer: str | list[str] | None,
        audience: str | list[str] | None,
        expiration_time: Any,
        sign_fn: Any,
        header: dict[str, Any] | None = None,
        signing_key_id: str | None = None,
        signing_algorithm: str | None = None,
    ) -> str:
        now_seconds = math.floor(time.time())
        iat = payload.get("iat")
        exp = payload.get("exp")
        if exp is None:
            exp = to_exp_jwt(
                expiration_time if expiration_time is not None else "15m",
                iat if iat is not None else now_seconds,
            )
        base_origin = self.auth.base_url
        iss = payload.get("iss")
        iss = iss if iss is not None else (issuer if issuer is not None else base_origin)
        aud = payload.get("aud")
        aud = aud if aud is not None else (audience if audience is not None else base_origin)

        # Custom/remote signing: the user function owns all headers (TS jwt.sign).
        # ponytail: ``header`` (e.g. ``typ``) is not forwarded to ``sign_fn``; TS passes it as a
        # second argument, add that when a caller needs it.
        if sign_fn is not None:
            full = {**payload, "iat": iat, "exp": exp, "iss": iss, "aud": aud}
            if payload.get("nbf") is not None:
                full["nbf"] = payload["nbf"]
            return await _maybe_await(sign_fn(full))

        if signing_key_id is not None:
            # TS resolveSigningKey (sign.ts:115): a pinned kid must exist, never auto-minted.
            key = next((k for k in await self._get_all_keys() if k["id"] == signing_key_id), None)
            if key is None:
                raise ValueError(
                    f'signJWT: signingKeyId "{signing_key_id}" not found in JWKS. The key must '
                    "be provisioned before it can be referenced."
                )
        else:
            key = await self._get_latest_or_new_key(pinned=signing_algorithm is not None)
        priv = key_from_jwk(self._decode_private(key))

        # jose sets exp/iss/aud unconditionally; iat/sub/nbf/jti stay as provided in payload.
        claims = dict(payload)
        claims["exp"] = exp
        claims["iss"] = iss
        claims["aud"] = aud
        claims = json.loads(dump_json(claims))  # JSON-safe (dates -> ISO, like TS JSON.stringify)
        # Caller header first so the resolved alg/kid always win (TS sign.ts:337).
        headers = {**(header or {}), "kid": key["id"]}
        return pyjwt.encode(claims, priv, algorithm=self._key_alg(key), headers=headers)

    async def _get_jwt_token(self, session: dict[str, Any]) -> str:
        """TS ``getJwtToken`` — payload from ``definePayload`` (default ``session.user``),
        ``sub`` from ``getSubject`` (default ``session.user.id``), signed with the newest key."""
        if self.define_payload is not None:
            base = await _maybe_await(self.define_payload(session))
        else:
            base = self.auth.parse_user_output(session["user"])
        sub = None
        if self.get_subject is not None:
            sub = await _maybe_await(self.get_subject(session))
        if sub is None:
            sub = session["user"]["id"]
        payload = {"iat": math.floor(time.time()), **base, "sub": sub}
        return await self._sign(
            payload,
            issuer=self.issuer,
            audience=self.audience,
            expiration_time=self.expiration_time,
            sign_fn=self.sign,
        )

    # --- JWKS response (TS getJwks) ---------------------------------------------------

    async def _jwks_body(self) -> dict[str, list[dict[str, Any]]]:
        keys = await self._get_all_keys()
        if not keys:
            await self._create_jwk()
            keys = await self._get_all_keys()

        now = utcnow()
        grace = timedelta(seconds=self.grace_period)

        out: list[dict[str, Any]] = []
        for key in keys:
            expires_at = key.get("expiresAt")
            if expires_at is not None and expires_at + grace <= now:
                continue  # past grace window (TS: keep while expiresAt + grace > now)
            public_jwk = json.loads(key["publicKey"])
            # TS order: alg, crv, then the rest of the public key, then kid
            crv = {"crv": public_jwk["crv"]} if "crv" in public_jwk else {}
            out.append({"alg": self._key_alg(key), **crv, **public_jwk, "kid": key["id"]})
        return {"keys": out}

    # --- endpoints --------------------------------------------------------------------

    async def _route_jwks(self, ctx: Ctx) -> AuthResponse:
        if self.remote_url:  # remote-url strategy disables the local endpoint (TS: 404)
            raise APIError(404, "NOT_FOUND", "Not Found")
        return AuthResponse(body=await self._jwks_body())

    async def _route_token(self, ctx: Ctx) -> AuthResponse:
        session = await ctx.require_session()  # TS sessionMiddleware -> 401 when unauthenticated
        return AuthResponse(body={"token": await self._get_jwt_token(session)})

    # --- set-auth-jwt after-hook (TS hooks.after on /get-session) ---------------------

    def _is_get_session(self, ctx: Ctx) -> bool:
        return ctx.request.path == "/get-session"

    async def _after_get_session(self, ctx: Ctx) -> None:
        if self.disable_setting_jwt_header:
            return None
        response = ctx.response
        if not isinstance(response, AuthResponse):
            return None
        # /get-session body IS the resolved {session, user} (TS ctx.context.session), or None.
        session = response.body
        if not (isinstance(session, dict) and session.get("session")):
            return None
        token = await self._get_jwt_token(session)
        response.headers.append(("set-auth-jwt", token))
        add_expose_headers(response, "set-auth-jwt")
        return None

    # --- server-only helpers (W3 convention: not HTTP-mounted, callable directly) -----

    async def sign_jwt(
        self,
        *,
        payload: dict[str, Any],
        override_options: dict[str, Any] | None = None,
        header: dict[str, Any] | None = None,
        signing_key_id: str | None = None,
        signing_algorithm: str | None = None,
    ) -> str:
        """TS server-only ``signJWT``: sign ``payload`` with the newest key, or the key whose id
        is ``signing_key_id``. ``signing_algorithm`` requires a key of that algorithm: only the
        configured one can be asked for. ``override_options`` may override
        ``issuer``/``audience``/``expiration_time``/``sign`` for this call."""
        if signing_algorithm is not None and signing_algorithm != self._alg():
            raise ValueError(f'signJWT: no key with alg "{signing_algorithm}" can be minted')
        o = override_options or {}
        return await self._sign(
            dict(payload),
            issuer=o.get("issuer", self.issuer),
            audience=o.get("audience", self.audience),
            expiration_time=o.get("expiration_time", self.expiration_time),
            sign_fn=o.get("sign", self.sign),
            header=header,
            signing_key_id=signing_key_id,
            signing_algorithm=signing_algorithm,
        )

    async def verify_jwt(self, token: str, issuer: str | None = None) -> dict[str, Any] | None:
        """TS server-only ``verifyJWT`` — verify against the JWKS public keys by ``kid``.
        Returns the payload (requires ``sub``/``aud``) or ``None`` on any failure."""
        try:
            kid = pyjwt.get_unverified_header(token).get("kid")
        except Exception:
            return None
        if not kid:
            return None
        key = next((k for k in await self._get_all_keys() if k["id"] == kid), None)
        if key is None:
            return None
        pub = key_from_jwk(json.loads(key["publicKey"]))
        base_origin = self.auth.base_url
        want_iss = issuer if issuer is not None else (self.issuer or base_origin)
        want_aud = self.audience if self.audience is not None else base_origin
        try:
            payload = pyjwt.decode(
                token, pub, algorithms=[self._key_alg(key)], issuer=want_iss, audience=want_aud
            )
        except Exception:
            return None
        if not payload.get("sub") or not payload.get("aud"):
            return None
        return payload
