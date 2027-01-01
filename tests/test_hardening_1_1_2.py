"""Security fixes of 1.1.2: holes better-auth found after 1.7.30, plus our own."""

from contextlib import aclosing
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlsplit

from better_auth.adapters.base import Where
from better_auth.config import AccountOptions
from better_auth.crypto import sign_value, symmetric_decrypt, symmetric_encrypt
from better_auth.oauth.providers import OAuthUserInfo
from conftest import SECRET, SIGNUP, make_client, sign_up
from test_oauth_machinery import VERIFIED, _CtxProvider, _make_account, gh_auth

ENCRYPTED = AccountOptions(encrypt_oauth_tokens=True)


# --- ID tokens are encrypted with encrypt_oauth_tokens ----------------------------------


async def test_callback_stores_the_id_token_encrypted():
    auth = gh_auth(
        VERIFIED, account=ENCRYPTED, token_response={"access_token": "a", "id_token": "id-1"}
    )
    async with make_client(auth) as client:
        start = await client.post("/api/auth/sign-in/social", json={"provider": "github"})
        state = parse_qs(urlsplit(start.json()["url"]).query)["state"][0]
        await client.get(f"/api/auth/callback/github?code=abc&state={state}")
    account = await auth.adapter.find_one("account", [Where("providerId", "github")])
    assert account["idToken"] != "id-1"
    assert symmetric_decrypt(SECRET, account["idToken"]) == "id-1"


async def test_refresh_encrypts_a_new_id_token_and_returns_it_in_clear():
    auth = gh_auth(
        VERIFIED,
        account=ENCRYPTED,
        refresh_response={"access_token": "fresh", "id_token": "id-2"},
    )
    async with make_client(auth) as client:
        signup = await sign_up(client)
        await _make_account(auth, signup["user"]["id"], refreshToken=symmetric_encrypt(SECRET, "r"))
        r = await client.post("/api/auth/refresh-token", json={"accountId": "acc1"})
    assert r.json()["idToken"] == "id-2"
    account = await auth.adapter.find_one("account", [Where("id", "acc1")])
    assert symmetric_decrypt(SECRET, account["idToken"]) == "id-2"


async def test_refresh_without_a_new_id_token_returns_the_stored_one_in_clear():
    auth = gh_auth(VERIFIED, account=ENCRYPTED, refresh_response={"access_token": "fresh"})
    async with make_client(auth) as client:
        signup = await sign_up(client)
        await _make_account(
            auth,
            signup["user"]["id"],
            refreshToken=symmetric_encrypt(SECRET, "r"),
            idToken=symmetric_encrypt(SECRET, "id-old"),
        )
        r = await client.post("/api/auth/refresh-token", json={"accountId": "acc1"})
    assert r.json()["idToken"] == "id-old"
    account = await auth.adapter.find_one("account", [Where("id", "acc1")])
    assert symmetric_decrypt(SECRET, account["idToken"]) == "id-old"


async def test_sign_out_hands_the_provider_the_id_token_in_clear():
    from conftest import make_auth
    from test_email_password import _LogoutProvider

    _LogoutProvider.calls = []
    auth = make_auth(
        social_providers={"github": _LogoutProvider(client_id="c", client_secret="s")},
        account=ENCRYPTED,
    )
    async with make_client(auth) as client:
        signup = await sign_up(client)
        await _make_account(
            auth, signup["user"]["id"], idToken=symmetric_encrypt(SECRET, "id-hint")
        )
        await client.post("/api/auth/sign-out", json={})
    assert _LogoutProvider.calls[0]["id_token"] == "id-hint"


# --- values signed or encrypted before a secret rotation keep working -------------------

OLD = "old-secret-0123456789-0123456789-abcd"
NEW = "new-secret-0123456789-0123456789-abcd"


def _rotated(adapter, **kwargs):
    """The same database after a rotation done as the docs say: ``secret`` is the new
    value and the old one stays in ``secrets``."""
    from conftest import make_auth

    return make_auth(secret=NEW, secrets=[(2, NEW), (1, OLD)], adapter=adapter, **kwargs)


async def test_session_cookie_signed_before_a_rotation_still_signs_in():
    from conftest import make_auth

    before = make_auth(secret=OLD)
    async with make_client(before) as client:
        await sign_up(client)
        cookies = dict(client.cookies)
    after = _rotated(before.adapter)
    async with make_client(after) as client:
        client.cookies.update(cookies)
        session = (await client.get("/api/auth/get-session")).json()
    assert session is not None and session["user"]["email"]


async def test_cookie_cache_signed_before_a_rotation_is_accepted():
    from better_auth.config import CookieCache, SessionOptions
    from better_auth.cookie_cache import decode_cookie_cache
    from conftest import make_auth

    options = SessionOptions(cookie_cache=CookieCache(enabled=True))
    before = make_auth(secret=OLD, session=options)
    async with make_client(before) as client:
        await sign_up(client)
        cache = client.cookies["better-auth.session_data"]
    after = _rotated(before.adapter, session=options)
    assert await decode_cookie_cache(after, cache) is not None


async def test_two_factor_secret_encrypted_before_a_rotation_still_verifies():
    from better_auth.crypto import generate_totp
    from better_auth.plugins_ext.two_factor import TwoFactorPlugin
    from conftest import SIGNUP, make_auth

    before = make_auth(secret=OLD, plugins=[TwoFactorPlugin(allow_unverified_email=True)])
    async with make_client(before) as client:
        signup = await sign_up(client)
        enabled = await client.post(
            "/api/auth/two-factor/enable", json={"password": SIGNUP["password"]}
        )
        assert enabled.status_code == 200, enabled.text
        cookies = dict(client.cookies)
    row = await before.adapter.find_one("twoFactor", [Where("userId", signup["user"]["id"])])
    assert row is not None
    code = generate_totp(symmetric_decrypt(OLD, row["secret"]))
    after = _rotated(before.adapter, plugins=[TwoFactorPlugin(allow_unverified_email=True)])
    async with make_client(after) as client:
        client.cookies.update(cookies)
        verified = await client.post("/api/auth/two-factor/verify-totp", json={"code": code})
    assert verified.status_code == 200, verified.text


async def test_email_verification_link_signed_before_a_rotation_still_verifies():
    from better_auth.crypto import sign_email_verification_token
    from conftest import make_auth

    before = make_auth(secret=OLD)
    async with make_client(before) as client:
        signup = await sign_up(client)
    token = sign_email_verification_token(OLD, signup["user"]["email"])
    after = _rotated(before.adapter)
    async with make_client(after) as client:
        r = await client.get(f"/api/auth/verify-email?token={token}")
    assert r.status_code in (200, 302), r.text
    user = await after.adapter.find_one("user", [Where("id", signup["user"]["id"])])
    assert user["emailVerified"] is True


# --- wildcard origin patterns match in linear time --------------------------------------


def test_a_wildcard_heavy_pattern_does_not_backtrack():
    import time

    from better_auth.origin import matches_origin_pattern

    pattern = "https://" + "*a" * 20 + "b.com"
    url = "https://" + "a" * 40 + ".com"
    started = time.perf_counter()
    assert not matches_origin_pattern(url, pattern)
    assert time.perf_counter() - started < 0.5


def test_wildcard_semantics_are_kept():
    from better_auth.origin import matches_origin_pattern

    assert matches_origin_pattern("https://a.example.com", "https://*.example.com")
    assert not matches_origin_pattern("https://a/b.example.com", "*.example.com")
    assert matches_origin_pattern("https://ab.example.com", "https://a?.example.com")
    assert not matches_origin_pattern("https://abc.example.com", "https://a?.example.com")
    assert matches_origin_pattern("myapp://x/y", "myapp://**")


# --- sensitive routes check the session in the store ------------------------------------


def _provenance_auth():
    from better_auth.config import CookieCache, SessionOptions
    from better_auth.plugins_ext.api_key import ApiKeyPlugin
    from better_auth.plugins_ext.jwt import JWTPlugin
    from better_auth.plugins_ext.organization import OrganizationPlugin
    from conftest import make_auth

    return make_auth(
        session=SessionOptions(cookie_cache=CookieCache(enabled=True, max_age=300)),
        plugins=[
            JWTPlugin(),
            OrganizationPlugin(),
            ApiKeyPlugin({"enable_session_for_api_keys": True}),
        ],
    )


def _cookie_names(response):
    return {h.split("=", 1)[0] for h in response.headers.get_list("set-cookie")}


async def test_a_revoked_session_cannot_act_on_its_cookie_cache_alone():
    auth = _provenance_auth()
    async with make_client(auth) as client:
        signup = await sign_up(client)
        org = (
            await client.post("/api/auth/organization/create", json={"name": "A", "slug": "a"})
        ).json()
        key = (await client.post("/api/auth/api-key/create", json={"name": "k"})).json()
        await auth.adapter.delete_many("session", [Where("userId", signup["user"]["id"])])

        cached = await client.get("/api/auth/get-session")
        assert "set-auth-jwt" not in cached.headers
        assert (await client.get("/api/auth/token")).status_code == 401
        assert (await client.get("/api/auth/list-sessions")).status_code == 401
        renamed = await client.post("/api/auth/update-user", json={"name": "x"})
        assert renamed.status_code == 401
        assert not _cookie_names(renamed) & {
            "better-auth.session_token",
            "better-auth.session_data",
        }
        assert (await client.post("/api/auth/update-session", json={})).status_code == 401
        invite = await client.post(
            "/api/auth/organization/invite-member",
            json={"organizationId": org["id"], "email": "x@y.co", "role": "member"},
        )
        assert invite.status_code == 401
        deleted = await client.post("/api/auth/api-key/delete", json={"keyId": key["id"]})
        assert deleted.status_code == 401
    user = await auth.adapter.find_one("user", [Where("id", signup["user"]["id"])])
    assert user["name"] != "x"


async def test_an_api_key_session_cannot_reach_session_credentials():
    auth = _provenance_auth()
    async with make_client(auth) as client:
        await sign_up(client)
        org = (
            await client.post("/api/auth/organization/create", json={"name": "A", "slug": "a"})
        ).json()
        key = (await client.post("/api/auth/api-key/create", json={"name": "k"})).json()
        other = (await client.post("/api/auth/api-key/create", json={"name": "o"})).json()
    headers = {"x-api-key": key["key"]}
    async with make_client(auth) as client:
        assert (await client.get("/api/auth/list-sessions", headers=headers)).status_code == 401
        invite = await client.post(
            "/api/auth/organization/invite-member",
            headers=headers,
            json={"organizationId": org["id"], "email": "x@y.co", "role": "member"},
        )
        assert invite.status_code == 401
        deleted = await client.post(
            "/api/auth/api-key/delete", headers=headers, json={"keyId": other["id"]}
        )
        assert deleted.status_code == 401
        # Allowed, but a key checked on every request gets no session cookies.
        renamed = await client.post("/api/auth/update-user", headers=headers, json={"name": "y"})
        assert renamed.status_code == 200, renamed.text
        assert not _cookie_names(renamed) & {
            "better-auth.session_token",
            "better-auth.session_data",
        }


# --- a bearer token never silently replaces a live cookie session -----------------------


async def test_a_live_cookie_and_a_different_live_bearer_conflict():
    from better_auth.plugins_ext.bearer import BearerPlugin
    from conftest import make_auth

    seen: list[str | None] = []

    async def before(ctx):
        session = await ctx.get_session()
        seen.append(session and session["user"]["email"])

    auth = make_auth(plugins=[BearerPlugin()], hooks={"before": before})
    async with make_client(auth) as other:
        bearer = (await sign_up(other, email="b@example.com"))["token"]
    async with make_client(auth) as client:
        await sign_up(client)
        r = await client.post(
            "/api/auth/revoke-sessions", headers={"authorization": f"Bearer {bearer}"}, json={}
        )
        assert r.status_code == 400, r.text
        assert r.json()["code"] == "CONFLICTING_SESSION_CREDENTIALS"
    async with make_client(auth) as other:
        session = await other.get(
            "/api/auth/get-session", headers={"authorization": f"Bearer {bearer}"}
        )
        assert session.json()["user"]["email"] == "b@example.com"


async def test_a_bearer_is_resolved_before_user_hooks_run():
    from better_auth.plugins_ext.bearer import BearerPlugin
    from conftest import make_auth

    seen: list[str | None] = []

    async def before(ctx):
        session = await ctx.get_session()
        seen.append(session and session["user"]["email"])

    auth = make_auth(plugins=[BearerPlugin()], hooks={"before": before})
    async with make_client(auth) as client:
        bearer = (await sign_up(client, email="b@example.com"))["token"]
    async with make_client(auth) as client:
        mine = await sign_up(client)  # this cookie's session is then revoked
        await auth.adapter.delete_many("session", [Where("userId", mine["user"]["id"])])
        r = await client.get("/api/auth/get-session", headers={"authorization": f"Bearer {bearer}"})
    assert r.json()["user"]["email"] == "b@example.com"
    assert seen[-1] == "b@example.com"


async def test_a_live_cookie_survives_a_revoked_bearer():
    from better_auth.plugins_ext.bearer import BearerPlugin
    from conftest import make_auth

    auth = make_auth(plugins=[BearerPlugin()])
    async with make_client(auth) as other:
        bearer = (await sign_up(other, email="b@example.com"))["token"]
    await auth.adapter.delete_many("session", [Where("token", bearer)])
    async with make_client(auth) as client:
        await sign_up(client)
        r = await client.get("/api/auth/get-session", headers={"authorization": f"Bearer {bearer}"})
    assert r.json()["user"]["email"] != "b@example.com"


async def test_the_same_session_in_cookie_and_bearer_is_fine():
    from better_auth.plugins_ext.bearer import BearerPlugin
    from conftest import make_auth

    auth = make_auth(plugins=[BearerPlugin()])
    async with make_client(auth) as client:
        token = (await sign_up(client))["token"]
        r = await client.get("/api/auth/get-session", headers={"authorization": f"Bearer {token}"})
    assert r.json()["session"]["token"] == token


# --- require_signature also holds on application routes ---------------------------------


async def test_require_signature_refuses_a_raw_bearer_on_app_routes():
    from httpx import ASGITransport, AsyncClient

    from better_auth.plugins_ext.bearer import BearerPlugin
    from conftest import make_app, make_auth

    auth = make_auth(plugins=[BearerPlugin(require_signature=True)])
    transport = ASGITransport(app=make_app(auth))
    async with AsyncClient(
        transport=transport, base_url="http://testserver", headers={"origin": "http://testserver"}
    ) as client:
        raw = (await sign_up(client))["token"]
        client.cookies.clear()
        headers = {"authorization": f"Bearer {raw}"}
        assert (await client.get("/protected", headers=headers)).status_code == 401
        assert (await client.get("/maybe", headers=headers)).json() == {"authenticated": False}
        signed = {"authorization": f"Bearer {sign_value(SECRET, raw)}"}
        assert (await client.get("/protected", headers=signed)).status_code == 200


# --- an ID token minted for another client is refused (azp) -----------------------------


async def _verify_with_azp(aud, azp):
    import time

    import httpx

    from better_auth.oauth.verify import verify_id_token
    from test_oauth_machinery import _rsa_jwks_and_signer

    jwks, sign = _rsa_jwks_and_signer()
    now = int(time.time())
    claims = {"iss": "https://idp", "aud": aud, "sub": "u1", "iat": now, "exp": now + 600}
    if azp is not None:
        claims["azp"] = azp
    http = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=jwks))
    )
    return await verify_id_token(
        http,
        sign(claims),
        jwks_uri=f"https://idp/{now}/{azp}/jwks",
        audience=["ours", "configured"],
        issuers=["https://idp"],
    )


async def test_id_token_azp_is_checked_when_it_has_several_audiences():
    # the TS 04b856ac4 matrix (verify-id-token.test.ts)
    assert await _verify_with_azp(["ours", "other"], "foreign") is None
    assert await _verify_with_azp(["ours", "other"], None) is None
    assert await _verify_with_azp(["ours", "other"], "configured") is not None
    assert await _verify_with_azp(["ours"], "mobile") is not None
    assert await _verify_with_azp("ours", "mobile") is not None


# --- tokens sent beside an ID token are not stored unproven -----------------------------


async def test_id_token_linking_does_not_store_the_client_refresh_token():
    auth = make_auth_with(_CtxProvider(client_id="cid", client_secret="s"))
    async with make_client(auth) as client:
        await sign_up(client)
        r = await client.post(
            "/api/auth/link-social",
            json={
                "provider": "ctxp",
                "idToken": {"token": "tok", "accessToken": "at", "refreshToken": "forged"},
            },
        )
        assert r.status_code == 200, r.text
    account = await auth.adapter.find_one("account", [Where("providerId", "ctxp")])
    assert account["refreshToken"] is None
    assert account["accessToken"] is None  # the provider never checked it


@dataclass
class _IdTokenOnlyProvider(_CtxProvider):
    """Its profile comes from the ID token alone (TS ``getUserInfoFromIdToken``), so an
    access token sent beside it proves nothing."""

    async def id_token_user_info(self, tokens, http):
        return OAuthUserInfo(id="cx-1", email=SIGNUP["email"], name="", email_verified=True)


async def test_id_token_sign_in_drops_an_unproven_access_token():
    auth = make_auth_with(_IdTokenOnlyProvider(client_id="cid", client_secret="s"))
    async with make_client(auth) as client:
        r = await client.post(
            "/api/auth/sign-in/social",
            json={"provider": "ctxp", "idToken": {"token": "tok", "accessToken": "forged"}},
        )
        assert r.status_code == 200, r.text
        await client.post(
            "/api/auth/link-social",
            json={"provider": "ctxp", "idToken": {"token": "tok", "accessToken": "forged"}},
        )
    account = await auth.adapter.find_one("account", [Where("providerId", "ctxp")])
    assert account["accessToken"] is None


def make_auth_with(provider):
    from conftest import make_auth

    return make_auth(social_providers={provider.provider_id: provider})


# --- a refreshed ID token must describe the same account --------------------------------


def _jwt(**claims):
    import jwt

    return jwt.encode(claims, "k" * 32, algorithm="HS256")


async def test_a_refreshed_id_token_for_another_subject_is_refused():
    stored = _jwt(sub="4242", iss="https://idp")
    for path, code in (
        ("/api/auth/refresh-token", "FAILED_TO_REFRESH_ACCESS_TOKEN"),
        ("/api/auth/get-access-token", "FAILED_TO_GET_ACCESS_TOKEN"),
    ):
        auth = gh_auth(
            VERIFIED,
            refresh_response={
                "access_token": "fresh",
                "id_token": _jwt(sub="9", iss="https://idp"),
            },
        )
        async with make_client(auth) as client:
            signup = await sign_up(client)
            await _make_account(auth, signup["user"]["id"], idToken=stored)
            r = await client.post(path, json={"accountId": "acc1"})
        assert r.status_code == 400 and r.json()["code"] == code, r.text
        account = await auth.adapter.find_one("account", [Where("id", "acc1")])
        assert account["idToken"] == stored and account["accessToken"] == "old_access"


async def test_a_refreshed_id_token_for_the_same_subject_is_kept():
    fresh = _jwt(sub="4242", iss="https://idp", n=2)
    auth = gh_auth(VERIFIED, refresh_response={"access_token": "fresh", "id_token": fresh})
    async with make_client(auth) as client:
        signup = await sign_up(client)
        await _make_account(auth, signup["user"]["id"], idToken=_jwt(sub="4242", iss="https://idp"))
        r = await client.post("/api/auth/refresh-token", json={"accountId": "acc1"})
    assert r.status_code == 200, r.text
    account = await auth.adapter.find_one("account", [Where("id", "acc1")])
    assert account["idToken"] == fresh


# --- account keys match exactly, whatever the database collation -----------------------


def _case_insensitive_accounts():
    from better_auth.adapters.memory import MemoryAdapter

    class Collating(MemoryAdapter):
        """A case-insensitive collation (MySQL's default) on ``account.accountId``."""

        async def find_many(self, model, where=None, *, limit=None, **kwargs):
            if model != "account" or not where:
                return await super().find_many(model, where, limit=limit, **kwargs)
            rows = await super().find_many(model, None, limit=10_000)
            wanted = {w.field: str(w.value).lower() for w in where}
            matched = [
                r for r in rows if all(str(r.get(f)).lower() == v for f, v in wanted.items())
            ]
            return matched[: limit or 100]

    return Collating()


async def test_an_account_key_differing_only_in_case_is_another_account():
    from conftest import make_auth

    auth = make_auth(adapter=_case_insensitive_accounts())
    async with make_client(auth) as client:
        signup = await sign_up(client)
    await _make_account(auth, signup["user"]["id"], id="a1", accountId="victim")
    found = await auth.internal.find_account_by_key("github", "victim")
    assert found is not None and found["id"] == "a1"
    assert await auth.internal.find_account_by_key("github", "VICTIM") is None
    assert await auth.internal.find_account_owner_by_key("github", "VICTIM") is None
    # a real second account whose key differs only in case is no duplicate either
    await _make_account(auth, signup["user"]["id"], id="a2", accountId="VICTIM")
    found = await auth.internal.find_account_by_key("github", "VICTIM")
    assert found is not None and found["id"] == "a2"


# --- a link revoked while the callback runs writes nothing ------------------------------


async def test_a_link_revoked_mid_callback_writes_no_account():
    from better_auth.config import AccountLinking, UserOptions

    async def revoke_while_validating(data, ctx):
        if data["source"].get("action") == "link-account":
            await ctx.auth.adapter.delete_many("session", [])

    auth = gh_auth(
        VERIFIED,
        account=AccountOptions(account_linking=AccountLinking()),
        user=UserOptions(validate_user_info=revoke_while_validating),
    )
    async with make_client(auth) as client:
        await sign_up(client)
        started = await client.post("/api/auth/link-social", json={"provider": "github"})
        state = parse_qs(urlsplit(started.json()["url"]).query)["state"][0]
        done = await client.get(f"/api/auth/callback/github?code=abc&state={state}")
    assert "error=unable_to_link_account" in done.headers["location"]
    assert await auth.adapter.find_many("account", [Where("providerId", "github")]) == []


# --- only origins written in the configuration open SSO fetches to private hosts --------


async def _register_private_token_endpoint(trusted_origins):
    from better_auth.plugins_ext.sso import SSOPlugin
    from conftest import make_auth

    auth = make_auth(plugins=[SSOPlugin()], trusted_origins=trusted_origins)
    async with make_client(auth) as client:
        await sign_up(client)
        return await client.post(
            "/api/auth/sso/register",
            json={
                "providerId": "internal",
                "issuer": "http://127.0.0.1",
                "domain": "example.com",
                "oidcConfig": {
                    "clientId": "c",
                    "clientSecret": "s",
                    "tokenEndpoint": "http://127.0.0.1/token",
                    "skipDiscovery": True,
                },
            },
        )


async def test_a_request_resolved_origin_does_not_open_a_private_host():
    r = await _register_private_token_endpoint(lambda request: ["http://127.0.0.1"])
    assert r.status_code == 400 and r.json()["code"] == "discovery_private_host", r.text


async def test_a_wildcard_origin_does_not_open_a_private_host():
    r = await _register_private_token_endpoint(["http://127.0.0.*"])
    assert r.status_code == 400 and r.json()["code"] == "discovery_private_host", r.text


async def test_an_exact_configured_origin_still_opens_a_private_host():
    r = await _register_private_token_endpoint(["http://127.0.0.1"])
    assert r.status_code == 200, r.text


async def test_a_wildcard_origin_keeps_the_dns_check():
    import pytest

    from better_auth.plugins_ext.sso.discovery import DiscoveryError, assert_oidc_endpoint_allowed
    from conftest import make_auth

    auth = make_auth(trusted_origins=["https://*.corp.example"])
    with pytest.raises(DiscoveryError):
        await assert_oidc_endpoint_allowed(
            "tokenEndpoint",
            "https://idp.corp.example/token",
            auth.is_configured_origin,
            lambda _host: ["10.0.0.5"],
        )
    exact = make_auth(trusted_origins=["https://idp.corp.example"])
    await assert_oidc_endpoint_allowed(
        "tokenEndpoint",
        "https://idp.corp.example/token",
        exact.is_configured_origin,
        lambda _host: ["10.0.0.5"],
    )


# --- a malformed role permission is refused, not stored ---------------------------------


async def test_a_role_permission_must_map_resources_to_action_lists():
    from better_auth.access_control import ORG_DEFAULT_STATEMENTS, create_access_control
    from better_auth.plugins_ext.organization import OrganizationPlugin
    from conftest import make_auth

    plugin = OrganizationPlugin(
        ac=create_access_control(ORG_DEFAULT_STATEMENTS), dynamic_access_control={"enabled": True}
    )
    auth = make_auth(plugins=[plugin])
    async with make_client(auth) as client:
        await sign_up(client)
        org = (
            await client.post("/api/auth/organization/create", json={"name": "A", "slug": "a"})
        ).json()
        base = {"organizationId": org["id"]}
        for bad in ({"member": ""}, {"member": [1]}, {"member": None}):
            r = await client.post(
                "/api/auth/organization/create-role", json={**base, "role": "x", "permission": bad}
            )
            assert r.status_code == 400, r.text
        ok = await client.post(
            "/api/auth/organization/create-role",
            json={**base, "role": "x", "permission": {"member": ["create"]}},
        )
        assert ok.status_code == 200, ok.text
        bad = await client.post(
            "/api/auth/organization/update-role",
            json={**base, "roleName": "x", "data": {"permission": {"member": "create"}}},
        )
        assert bad.status_code == 400, bad.text
        deleted = await client.post(
            "/api/auth/organization/delete-role", json={**base, "roleName": "x"}
        )
        assert deleted.status_code == 200, deleted.text


# --- malformed permission and password bodies are 400s, not 500s ------------------------


async def test_has_permission_refuses_a_malformed_permission():
    from better_auth.plugins_ext.admin import AdminPlugin
    from better_auth.plugins_ext.organization import OrganizationPlugin
    from conftest import make_auth

    auth = make_auth(plugins=[AdminPlugin(), OrganizationPlugin()])
    async with make_client(auth) as client:
        await sign_up(client)
        org = (
            await client.post("/api/auth/organization/create", json={"name": "A", "slug": "a"})
        ).json()
        for bad in ("user", ["user"], {"user": "list"}, {"user": [1]}):
            for key in ("permission", "permissions"):
                admin = await client.post("/api/auth/admin/has-permission", json={key: bad})
                assert admin.status_code == 400, (key, bad, admin.text)
                member = await client.post(
                    "/api/auth/organization/has-permission",
                    json={"organizationId": org["id"], key: bad},
                )
                assert member.status_code == 400, (key, bad, member.text)
        good = await client.post(
            "/api/auth/admin/has-permission", json={"permissions": {"user": ["list"]}}
        )
        assert good.status_code == 200, good.text


async def test_two_factor_refuses_a_password_that_is_not_a_string():
    from better_auth.plugins_ext.two_factor import TwoFactorPlugin
    from conftest import make_auth

    auth = make_auth(plugins=[TwoFactorPlugin(allow_unverified_email=True)])
    async with make_client(auth) as client:
        await sign_up(client)
        for path in ("/api/auth/two-factor/enable", "/api/auth/two-factor/disable"):
            for bad in (["x"], {"a": 1}, 12345678):
                r = await client.post(path, json={"password": bad})
                assert r.status_code == 400, (path, bad, r.text)


# --- a backup code without a session still burns the 2FA challenge ----------------------


async def test_backup_code_with_disable_session_consumes_the_challenge():
    import json

    from better_auth.crypto import generate_totp
    from better_auth.plugins_ext.two_factor import TwoFactorPlugin
    from conftest import make_auth

    box = {}
    plugin = TwoFactorPlugin(
        otp_options={"send_otp": lambda d, c=None: box.update(otp=d["otp"])},
        allow_unverified_email=True,
    )
    auth = make_auth(plugins=[plugin])
    async with make_client(auth) as client:
        uid = (await sign_up(client))["user"]["id"]
        await client.post("/api/auth/two-factor/enable", json={"password": SIGNUP["password"]})
        row = await auth.adapter.find_one("twoFactor", [Where("userId", uid)])
        assert row is not None
        totp = generate_totp(symmetric_decrypt(SECRET, row["secret"]))
        await client.post("/api/auth/two-factor/verify-totp", json={"code": totp})
        codes = json.loads(symmetric_decrypt(SECRET, row["backupCodes"]))
        await client.post("/api/auth/sign-out", json={})
        await client.post(
            "/api/auth/sign-in/email",
            json={"email": SIGNUP["email"], "password": SIGNUP["password"]},
        )
        challenge = client.cookies["better-auth.two_factor"]
        r = await client.post(
            "/api/auth/two-factor/verify-backup-code",
            json={"code": codes[0], "disableSession": True},
        )
        assert r.status_code == 200, r.text
        assert "better-auth.two_factor" not in client.cookies
        # The same challenge cookie, replayed, opens nothing.
        client.cookies.set("better-auth.two_factor", challenge)
        sent = await client.post("/api/auth/two-factor/send-otp", json={})
        assert sent.status_code == 401, sent.text


# --- a database hook veto is honoured, never reported as a success ----------------------

NO_ACCOUNT = {"account": {"create": {"before": lambda data, ctx=None: False}}}


def _no_name_updates(data, ctx=None):
    return False if "name" in data or "email" in data or "emailVerified" in data else None


NO_USER_UPDATE = {"user": {"update": {"before": _no_name_updates}}}


async def test_sign_up_with_a_vetoed_account_leaves_no_user_and_no_session():
    from conftest import make_auth

    auth = make_auth(database_hooks=NO_ACCOUNT)
    async with make_client(auth) as client:
        r = await client.post("/api/auth/sign-up/email", json=SIGNUP)
        assert r.status_code == 400 and r.json()["code"] == "FAILED_TO_CREATE_USER", r.text
        assert "better-auth.session_token" not in client.cookies
    assert await auth.adapter.find_many("user") == []


async def test_opaque_sign_up_answers_as_usual_when_a_hook_vetoes():
    from better_auth import EmailAndPassword
    from conftest import make_auth

    opaque = EmailAndPassword(enabled=True, auto_sign_in=False)
    vetoes = (NO_ACCOUNT, {"user": {"create": {"before": lambda data, ctx=None: False}}})
    for hooks in vetoes:
        auth = make_auth(email_and_password=opaque, database_hooks=hooks)
        async with make_client(auth) as client:
            r = await client.post("/api/auth/sign-up/email", json=SIGNUP)
        assert r.status_code == 200 and r.json()["token"] is None, r.text
        assert await auth.adapter.find_many("user") == []


async def test_a_vetoed_update_user_signs_nothing_into_the_cookie_cache():
    from better_auth.config import CookieCache, SessionOptions
    from conftest import make_auth

    session = SessionOptions(cookie_cache=CookieCache(enabled=True))
    auth = make_auth(session=session, database_hooks=NO_USER_UPDATE)
    async with make_client(auth) as client:
        await sign_up(client)
        r = await client.post("/api/auth/update-user", json={"name": "Mallory"})
        assert r.status_code == 400 and r.json()["code"] == "FAILED_TO_UPDATE_USER", r.text
        got = (await client.get("/api/auth/get-session")).json()
    assert got["user"]["name"] == SIGNUP["name"]


async def test_a_vetoed_immediate_change_email_changes_nothing():
    from better_auth import EmailVerification
    from better_auth.config import ChangeEmailOptions, CookieCache, SessionOptions, UserOptions
    from conftest import make_auth

    sent = []

    async def send(user, url, token):
        sent.append(user)

    auth = make_auth(
        session=SessionOptions(cookie_cache=CookieCache(enabled=True)),
        user=UserOptions(
            change_email=ChangeEmailOptions(enabled=True, update_email_without_verification=True)
        ),
        email_verification=EmailVerification(send_verification_email=send),
        database_hooks=NO_USER_UPDATE,
    )
    async with make_client(auth) as client:
        await sign_up(client)
        sent.clear()
        r = await client.post("/api/auth/change-email", json={"newEmail": "eve@example.com"})
        assert r.status_code == 200 and r.json() == {"status": True}, r.text
        got = (await client.get("/api/auth/get-session")).json()
    assert got["user"]["email"] == SIGNUP["email"]
    assert sent == []


async def test_a_vetoed_email_change_link_is_refused():
    from better_auth import EmailVerification
    from better_auth.crypto import sign_email_verification_token
    from conftest import make_auth

    async def send(user, url, token):
        return None

    auth = make_auth(
        email_verification=EmailVerification(send_verification_email=send),
        database_hooks=NO_USER_UPDATE,
    )
    async with make_client(auth) as client:
        uid = (await sign_up(client))["user"]["id"]
        for request_type in ("change-email-verification", None, "plain"):
            extra = {"userId": uid}
            if request_type and request_type != "plain":
                extra["requestType"] = request_type
            token = sign_email_verification_token(
                SECRET,
                SIGNUP["email"],
                update_to=None if request_type == "plain" else "eve@example.com",
                extra_payload=extra,
            )
            r = await client.get(f"/api/auth/verify-email?token={token}")
            assert r.status_code == 400, (request_type, r.text)
    user = await auth.adapter.find_one("user", [Where("id", uid)])
    assert user is not None
    assert user["email"] == SIGNUP["email"] and user["emailVerified"] is False


async def test_vetoed_credential_accounts_are_not_reported_as_passwords_set():
    import pytest

    from better_auth.plugins_ext.admin import AdminPlugin
    from better_auth.types import APIError
    from conftest import make_auth

    blocked = {"on": False}
    hooks = {"account": {"create": {"before": lambda d, c=None: False if blocked["on"] else None}}}
    auth = make_auth(plugins=[AdminPlugin()], database_hooks=hooks)
    async with make_client(auth) as client:
        uid = (await sign_up(client))["user"]["id"]
        await auth.adapter.update("user", [Where("id", uid)], {"role": "admin"})
        await auth.adapter.delete_many("account", [Where("userId", uid)])
        blocked["on"] = True
        r = await client.post("/api/auth/set-password", json={"newPassword": "another-password"})
        assert r.status_code == 400 and r.json()["code"] == "FAILED_TO_UPDATE_USER", r.text
        r = await client.post(
            "/api/auth/admin/set-user-password",
            json={"userId": uid, "newPassword": "another-password"},
        )
        assert r.status_code == 400 and r.json()["code"] == "FAILED_TO_UPDATE_USER", r.text
        r = await client.post(
            "/api/auth/admin/create-user",
            json={"email": "bob@example.com", "name": "Bob", "password": "bob-password-1"},
        )
        assert r.status_code == 500 and r.json()["code"] == "FAILED_TO_CREATE_USER", r.text
        assert await auth.internal.find_user_by_email("bob@example.com") is None
        with pytest.raises(APIError) as caught:
            await auth.internal.reset_credential_password(uid, "hash", True)
        assert caught.value.code == "FAILED_TO_UPDATE_USER"
        # the reset rolled back: the session it would have revoked still works
        assert (await client.get("/api/auth/get-session")).json() is not None
    assert await auth.adapter.find_many("account", [Where("userId", uid)]) == []


async def test_a_vetoed_social_link_is_refused():
    from conftest import make_auth

    blocked = {"on": False}
    hooks = {"account": {"create": {"before": lambda d, c=None: False if blocked["on"] else None}}}
    provider = _CtxProvider(client_id="cid", client_secret="s")
    auth = make_auth(social_providers={"ctxp": provider}, database_hooks=hooks)
    async with make_client(auth) as client:
        await sign_up(client)
        blocked["on"] = True
        r = await client.post(
            "/api/auth/link-social", json={"provider": "ctxp", "idToken": {"token": "tok"}}
        )
        assert r.status_code == 417 and r.json()["code"] == "LINKING_FAILED", r.text


async def test_oauth_sign_up_with_a_vetoed_account_leaves_no_user():
    hooks = {"account": {"create": {"before": lambda d, c=None: False}}}
    auth = gh_auth(VERIFIED, database_hooks=hooks)
    async with make_client(auth) as client:
        start = await client.post("/api/auth/sign-in/social", json={"provider": "github"})
        state = parse_qs(urlsplit(start.json()["url"]).query)["state"][0]
        r = await client.get(f"/api/auth/callback/github?code=abc&state={state}")
        assert "error=" in r.headers.get("location", ""), r.headers
    assert await auth.adapter.find_many("user") == []


async def test_siwe_reports_a_vetoed_user_or_account_as_a_400():
    from better_auth.plugins_ext.siwe import SiwePlugin
    from conftest import make_auth

    nonce = "A1b2C3d4E5f6G7h8J"
    message = (
        "example.com wants you to sign in with your Ethereum account:\n"
        "0x000000000000000000000000000000000000dEaD\n\nSign in.\n\n"
        "URI: https://example.com\nVersion: 1\nChain ID: 1\n"
        f"Nonce: {nonce}\nIssued At: 2024-01-01T00:00:00.000Z"
    )

    async def get_nonce():
        return nonce

    async def verify_message(args):
        return True

    for hooks in (
        {"user": {"create": {"before": lambda d, c=None: False}}},
        {"account": {"create": {"before": lambda d, c=None: False}}},
    ):
        plugin = SiwePlugin(
            domain="example.com", get_nonce=get_nonce, verify_message=verify_message
        )
        auth = make_auth(plugins=[plugin], database_hooks=hooks)
        async with make_client(auth) as client:
            await client.post("/api/auth/siwe/nonce", json={})
            r = await client.post(
                "/api/auth/siwe/verify", json={"message": message, "signature": "sig"}
            )
            assert r.status_code == 400 and r.json()["code"] == "FAILED_TO_CREATE_USER", r.text
        assert await auth.adapter.find_many("user") == []
        assert await auth.adapter.find_many("walletAddress") == []


# --- email OTP ---------------------------------------------------------------------------


async def test_a_reused_otp_consumed_during_the_resend_stays_consumed():
    from better_auth.plugins_ext.email_otp import EmailOTPPlugin
    from better_auth.secondary_storage import MemorySecondaryStorage
    from conftest import make_auth

    class Racy(MemorySecondaryStorage):
        hook = None

        async def set(self, key, value, ttl=None):
            if self.hook and key.startswith("verification:"):
                hook, self.hook = self.hook, None
                await hook()  # a sign-in spends the code between the resend's read and write
            await super().set(key, value, ttl)

    box = {}
    storage = Racy()
    plugin = EmailOTPPlugin(
        send_verification_otp=lambda d, c=None: box.update(otp=d["otp"]), resend_strategy="reuse"
    )
    auth = make_auth(plugins=[plugin], secondary_storage=storage)
    body = {"email": SIGNUP["email"], "type": "sign-in"}
    async with make_client(auth) as client:
        await sign_up(client)
        await client.post("/api/auth/email-otp/send-verification-otp", json=body)
        sign_in = {"email": SIGNUP["email"], "otp": box["otp"]}
        first = {}

        async def spend():
            async with make_client(auth) as other:
                r = await other.post("/api/auth/sign-in/email-otp", json=sign_in)
                first["status"] = r.status_code

        storage.hook = spend
        r = await client.post("/api/auth/email-otp/send-verification-otp", json=body)
        assert r.status_code == 200, r.text
        if storage.hook:  # the resend wrote nothing, so the sign-in comes after it
            storage.hook = None
            await spend()
        assert first["status"] == 200
        replay = await client.post("/api/auth/sign-in/email-otp", json=sign_in)
        assert replay.status_code == 400, replay.text


def _otp_auth(box, **kwargs):
    from better_auth.plugins_ext.email_otp import EmailOTPPlugin
    from conftest import make_auth

    plugin = EmailOTPPlugin(send_verification_otp=lambda d, c=None: box.update(otp=d["otp"]))
    return make_auth(plugins=[plugin], **kwargs)


async def test_otp_password_reset_verifies_the_email_with_the_password():
    from better_auth import EmailAndPassword

    seen = []

    async def on_reset(data, request):
        seen.append(data["user"]["emailVerified"])

    box = {}
    failing = {"on": False}

    def refuse(data, ctx=None):
        if failing["on"] and "emailVerified" in data:
            raise RuntimeError("database down")

    auth = _otp_auth(
        box,
        email_and_password=EmailAndPassword(enabled=True, on_password_reset=on_reset),
        database_hooks={"user": {"update": {"before": refuse}}},
    )
    reset = "/api/auth/email-otp/reset-password"
    async with make_client(auth) as client:
        await sign_up(client)
        body = {"email": SIGNUP["email"]}
        await client.post("/api/auth/email-otp/request-password-reset", json=body)
        r = await client.post(reset, json={**body, "otp": box["otp"], "password": "new-pass-1234"})
        assert r.status_code == 200, r.text
        assert seen == [True]
        await auth.adapter.update(
            "user", [Where("email", SIGNUP["email"])], {"emailVerified": False}
        )
        failing["on"] = True
        await client.post("/api/auth/email-otp/request-password-reset", json=body)
        r = await client.post(reset, json={**body, "otp": box["otp"], "password": "other-pass-99"})
        assert r.status_code == 500, r.text
        # the password was not changed without the verification beside it
        signed = await client.post(
            "/api/auth/sign-in/email", json={**body, "password": "new-pass-1234"}
        )
        assert signed.status_code == 200, signed.text


async def test_otp_verify_email_on_a_verified_account_does_nothing():
    from better_auth import EmailVerification

    box = {}
    calls = []

    async def before(user, request):
        calls.append(user)

    verification = EmailVerification(auto_sign_in_after_verification=True)
    verification.before_email_verification = before  # ty: ignore[unresolved-attribute]
    auth = _otp_auth(box, email_verification=verification)
    async with make_client(auth) as client:
        await sign_up(client)
    await auth.adapter.update("user", [Where("email", SIGNUP["email"])], {"emailVerified": True})
    async with make_client(auth) as client:
        body = {"email": SIGNUP["email"], "type": "email-verification"}
        await client.post("/api/auth/email-otp/send-verification-otp", json=body)
        r = await client.post(
            "/api/auth/email-otp/verify-email", json={"email": SIGNUP["email"], "otp": box["otp"]}
        )
        assert r.status_code == 200, r.text
        assert r.json()["status"] is True and r.json()["token"] is None
        assert r.json()["user"]["email"] == SIGNUP["email"]
        assert "better-auth.session_token" not in client.cookies
    assert calls == []


async def test_otp_reset_of_an_unverified_address_strips_what_came_before():
    box = {}
    auth = _otp_auth(box)
    async with make_client(auth) as squatter:
        uid = (await sign_up(squatter))["user"]["id"]
        await auth.adapter.create(
            "account",
            {"id": "gh1", "userId": uid, "providerId": "github", "accountId": "squatter-gh"},
        )
        await auth.adapter.create(
            "account",
            {"id": "gh2", "userId": "someone-else", "providerId": "github", "accountId": "x"},
        )
        async with make_client(auth) as owner:
            body = {"email": SIGNUP["email"]}
            await owner.post("/api/auth/email-otp/request-password-reset", json=body)
            r = await owner.post(
                "/api/auth/email-otp/reset-password",
                json={**body, "otp": box["otp"], "password": "owner-pass-123"},
            )
            assert r.status_code == 200, r.text
        assert (await squatter.get("/api/auth/get-session")).json() is None
    accounts = await auth.adapter.find_many("account", [Where("userId", uid)])
    assert [a["providerId"] for a in accounts] == ["credential"]
    assert await auth.adapter.find_one("account", [Where("id", "gh2")]) is not None


# --- fields declared returned:false cannot be probed by filters or sorting --------------


async def test_admin_list_users_refuses_hidden_and_unlisted_fields():
    from better_auth.config import UserOptions
    from better_auth.plugins_ext.admin import AdminPlugin
    from better_auth.schema import Field
    from conftest import make_auth

    hidden = {"riskNote": Field("string", returned=False, input=False)}
    auth = make_auth(plugins=[AdminPlugin()], user=UserOptions(additional_fields=hidden))
    async with make_client(auth) as client:
        uid = (await sign_up(client))["user"]["id"]
        await auth.adapter.update(
            "user", [Where("id", uid)], {"role": "admin", "riskNote": "fraud-flag"}
        )
        for query in (
            "filterField=riskNote&filterValue=fraud-flag",
            "sortBy=riskNote",
            "searchField=riskNote&searchValue=fraud",
            "searchField=role&searchValue=adm",
        ):
            r = await client.get(f"/api/auth/admin/list-users?{query}")
            assert r.status_code == 400, (query, r.text)
        ok = await client.get("/api/auth/admin/list-users?searchField=name&searchValue=Ada")
        assert ok.status_code == 200 and ok.json()["total"] == 1, ok.text


async def test_list_members_refuses_hidden_member_fields():
    from better_auth.plugins_ext.organization import OrganizationPlugin
    from better_auth.schema import Field
    from conftest import make_auth

    hidden = {"member": {"salary": Field("string", returned=False, input=False)}}
    auth = make_auth(plugins=[OrganizationPlugin(additional_fields=hidden)])
    async with make_client(auth) as client:
        await sign_up(client)
        org = (
            await client.post("/api/auth/organization/create", json={"name": "A", "slug": "a"})
        ).json()
        base = f"/api/auth/organization/list-members?organizationId={org['id']}"
        for query in ("&filterField=salary&filterValue=1", "&sortBy=salary"):
            r = await client.get(base + query)
            assert r.status_code == 400 and r.json()["code"] == "FIELD_NOT_ALLOWED", r.text
        assert (await client.get(base + "&sortBy=role")).status_code == 200


# --- an email proof strips every way in the account had before -------------------------


def _strip_auth(**kwargs):
    from better_auth.plugins_ext.api_key import ApiKeyPlugin
    from better_auth.plugins_ext.device_authorization import DeviceAuthorizationPlugin
    from better_auth.plugins_ext.oauth_provider import OAuthProviderPlugin
    from better_auth.plugins_ext.passkey import PasskeyPlugin
    from better_auth.plugins_ext.phone_number import PhoneNumberPlugin
    from better_auth.plugins_ext.siwe import SiwePlugin
    from better_auth.plugins_ext.two_factor import TwoFactorPlugin
    from conftest import make_auth

    async def nonce():
        return "n" * 17

    async def verify(args):
        return True

    plugins = [
        ApiKeyPlugin(),
        PasskeyPlugin(),
        SiwePlugin(domain="example.com", get_nonce=nonce, verify_message=verify),
        TwoFactorPlugin(),
        PhoneNumberPlugin(send_otp=lambda data, ctx=None: None),
        OAuthProviderPlugin(disable_jwt_plugin=True),
        DeviceAuthorizationPlugin(),
    ]
    return make_auth(plugins=plugins, **kwargs)


async def _plant_squatter_access(auth, uid, accounts=1):
    for i in range(accounts):
        await auth.adapter.create(
            "account",
            {"id": f"gh{i}", "userId": uid, "providerId": "github", "accountId": f"sq-{i}"},
        )
    await auth.adapter.create("passkey", {"id": "pk", "userId": uid, "publicKey": "k"})
    await auth.adapter.create("walletAddress", {"id": "w", "userId": uid, "address": "0x1"})
    await auth.adapter.create("apikey", {"id": "ak", "referenceId": uid, "key": "h"})
    await auth.adapter.create("twoFactor", {"id": "tf", "userId": uid, "secret": "s"})
    for model in ("oauthAccessToken", "oauthRefreshToken", "oauthConsent", "deviceCode"):
        await auth.adapter.create(model, {"id": f"{model}-1", "userId": uid})
    await auth.adapter.update(
        "user",
        [Where("id", uid)],
        {"twoFactorEnabled": True, "phoneNumber": "+15550100", "phoneNumberVerified": True},
    )


async def _assert_only_credential_left(auth, uid, *, credential=True):
    accounts = await auth.adapter.find_many("account", [Where("userId", uid)], limit=1000)
    assert [a["providerId"] for a in accounts] == (["credential"] if credential else [])
    stripped = ("passkey", "walletAddress", "apikey", "oauthAccessToken", "oauthRefreshToken")
    for model in (*stripped, "oauthConsent", "deviceCode"):
        assert await auth.adapter.find_many(model) == [], model
    user = await auth.adapter.find_one("user", [Where("id", uid)])
    assert user is not None
    assert user["emailVerified"] is True and user["phoneNumber"] is None
    # since 1.2 (maintainer decision 29/12) a second factor set before the proof goes too:
    # it was set up by whoever held the account before the owner proved the inbox
    assert user["twoFactorEnabled"] is False
    assert await auth.adapter.find_one("twoFactor", [Where("userId", uid)]) is None


async def test_promoting_an_unverified_user_strips_every_account_and_plugin_credential():
    auth = _strip_auth()
    async with make_client(auth) as client:
        uid = (await sign_up(client))["user"]["id"]
        await _plant_squatter_access(auth, uid, accounts=150)
        await auth.internal.revoke_unproven_account_access(uid)
        assert (await client.get("/api/auth/get-session")).json() is None
    await _assert_only_credential_left(auth, uid, credential=False)


async def test_the_email_reset_link_proves_the_address_and_strips_earlier_access():
    from better_auth import EmailAndPassword

    links = []

    async def send_reset(user, url, token):
        links.append(token)

    auth = _strip_auth(
        email_and_password=EmailAndPassword(enabled=True, send_reset_password=send_reset)
    )
    async with make_client(auth) as squatter:
        uid = (await sign_up(squatter))["user"]["id"]
        await _plant_squatter_access(auth, uid)
        async with make_client(auth) as owner:
            await owner.post(
                "/api/auth/request-password-reset",
                json={"email": SIGNUP["email"], "redirectTo": "/"},
            )
            r = await owner.post(
                "/api/auth/reset-password",
                json={"token": links[0], "newPassword": "owner-pass-123"},
            )
            assert r.status_code == 200, r.text
            signed = await owner.post(
                "/api/auth/sign-in/email",
                json={"email": SIGNUP["email"], "password": "owner-pass-123"},
            )
            assert signed.status_code == 200, signed.text
            assert signed.json().get("twoFactorRedirect") is None  # the squatter's 2FA is gone
            by_phone = await owner.post(
                "/api/auth/sign-in/phone-number",
                json={"phoneNumber": "+15550100", "password": "owner-pass-123"},
            )
            assert by_phone.status_code == 401, by_phone.text
        assert (await squatter.get("/api/auth/get-session")).json() is None
    await _assert_only_credential_left(auth, uid)


# --- responses that carry session tokens are never cached ------------------------------


async def test_session_token_responses_are_marked_no_store():
    from better_auth.plugins_ext.admin import AdminPlugin
    from better_auth.plugins_ext.multi_session import MultiSessionPlugin
    from better_auth.plugins_ext.one_time_token import OneTimeTokenPlugin
    from conftest import make_auth

    auth = make_auth(plugins=[AdminPlugin(), OneTimeTokenPlugin(), MultiSessionPlugin()])
    async with make_client(auth) as client:
        uid = (await sign_up(client))["user"]["id"]
        await auth.adapter.update("user", [Where("id", uid)], {"role": "admin"})
        for method, path, body in (
            ("GET", "/list-sessions", None),
            ("GET", "/one-time-token/generate", None),
            ("GET", "/multi-session/list-device-sessions", None),
            ("POST", "/admin/list-user-sessions", {"userId": uid}),
        ):
            r = await client.request(method, "/api/auth" + path, json=body)
            assert r.status_code == 200, (path, r.text)
            assert r.headers.get("cache-control") == "no-store", path
            assert r.headers.get("pragma") == "no-cache", path


# --- sign-in paths the plugins missed ----------------------------------------------------


def test_last_login_method_names_username_and_phone_number_sign_ins():
    from better_auth.plugins_ext.last_login_method import _default_resolve_method

    assert _default_resolve_method("/sign-in/username", {}) == "username"
    assert _default_resolve_method("/sign-in/phone-number", {}) == "phone-number"


async def test_a_siwe_sign_in_links_the_anonymous_user_away():
    from better_auth.plugins_ext.anonymous import AnonymousPlugin
    from better_auth.plugins_ext.siwe import SiwePlugin
    from conftest import make_auth

    nonce = "A1b2C3d4E5f6G7h8J"
    message = (
        "example.com wants you to sign in with your Ethereum account:\n"
        "0x000000000000000000000000000000000000dEaD\n\nSign in.\n\n"
        "URI: https://example.com\nVersion: 1\nChain ID: 1\n"
        f"Nonce: {nonce}\nIssued At: 2024-01-01T00:00:00.000Z"
    )

    async def get_nonce():
        return nonce

    async def verify_message(args):
        return True

    siwe = SiwePlugin(domain="example.com", get_nonce=get_nonce, verify_message=verify_message)
    auth = make_auth(plugins=[AnonymousPlugin(), siwe])
    async with make_client(auth) as client:
        anon = (await client.post("/api/auth/sign-in/anonymous", json={})).json()["user"]["id"]
        await client.post("/api/auth/siwe/nonce", json={})
        r = await client.post("/api/auth/siwe/verify", json={"message": message, "signature": "s"})
        assert r.status_code == 200, r.text
    assert await auth.adapter.find_one("user", [Where("id", anon)]) is None


# --- an organization that is left, lost or gone is active on no session -----------------


async def _org_with_member(auth):
    """Owner (signed in on ``owner``) and Bob (signed in on two clients), both with the
    organization active."""
    owner = make_client(auth)
    bob, bob2 = make_client(auth), make_client(auth)
    await sign_up(owner)
    org = (
        await owner.post("/api/auth/organization/create", json={"name": "A", "slug": "a"})
    ).json()
    bob_id = (await sign_up(bob, email="bob@example.com"))["user"]["id"]
    await bob2.post(
        "/api/auth/sign-in/email", json={"email": "bob@example.com", "password": SIGNUP["password"]}
    )
    await auth.adapter.create(
        "member", {"organizationId": org["id"], "userId": bob_id, "role": "member"}
    )
    for client in (owner, bob, bob2):
        r = await client.post(
            "/api/auth/organization/set-active", json={"organizationId": org["id"]}
        )
        assert r.status_code == 200, r.text
    return org, bob_id, owner, bob, bob2


async def _active_orgs(auth, user_id):
    sessions = await auth.adapter.find_many("session", [Where("userId", user_id)])
    return [s.get("activeOrganizationId") for s in sessions]


async def test_removing_a_member_clears_the_org_on_all_their_sessions():
    from better_auth.plugins_ext.organization import OrganizationPlugin
    from conftest import make_auth

    auth = make_auth(plugins=[OrganizationPlugin()])
    org, bob_id, owner, _bob, _bob2 = await _org_with_member(auth)
    r = await owner.post(
        "/api/auth/organization/remove-member",
        json={"organizationId": org["id"], "memberIdOrEmail": "bob@example.com"},
    )
    assert r.status_code == 200, r.text
    assert await _active_orgs(auth, bob_id) == [None, None]
    owner_user = await auth.internal.find_user_by_email(SIGNUP["email"])
    assert owner_user is not None
    assert await _active_orgs(auth, owner_user["id"]) == [org["id"]]


async def test_leaving_clears_the_org_on_every_own_session():
    from better_auth.plugins_ext.organization import OrganizationPlugin
    from conftest import make_auth

    auth = make_auth(plugins=[OrganizationPlugin()])
    org, bob_id, _owner, bob, _bob2 = await _org_with_member(auth)
    r = await bob.post("/api/auth/organization/leave", json={"organizationId": org["id"]})
    assert r.status_code == 200, r.text
    assert await _active_orgs(auth, bob_id) == [None, None]


async def test_deleting_an_org_clears_it_on_every_member_session():
    from better_auth.plugins_ext.organization import OrganizationPlugin
    from conftest import make_auth

    auth = make_auth(plugins=[OrganizationPlugin()])
    org, bob_id, owner, _bob, _bob2 = await _org_with_member(auth)
    r = await owner.post("/api/auth/organization/delete", json={"organizationId": org["id"]})
    assert r.status_code == 200, r.text
    assert await _active_orgs(auth, bob_id) == [None, None]
    assert all(
        s.get("activeOrganizationId") is None for s in await auth.adapter.find_many("session")
    )


async def test_reading_an_org_one_is_not_in_leaves_the_active_org_alone():
    from better_auth.plugins_ext.organization import OrganizationPlugin
    from conftest import make_auth

    auth = make_auth(plugins=[OrganizationPlugin()])
    async with make_client(auth) as client, make_client(auth) as other:
        await sign_up(client)
        mine = (
            await client.post("/api/auth/organization/create", json={"name": "A", "slug": "a"})
        ).json()
        await sign_up(other, email="eve@example.com")
        theirs = (
            await other.post("/api/auth/organization/create", json={"name": "B", "slug": "b"})
        ).json()
        for path in ("get-full-organization", "get-organization"):
            r = await client.get(f"/api/auth/organization/{path}?organizationId={theirs['id']}")
            assert r.status_code == 403, r.text
        session = (await client.get("/api/auth/get-session")).json()
    assert session["session"]["activeOrganizationId"] == mine["id"]


async def test_sso_admission_respects_the_membership_limit_and_hooks():
    from better_auth.plugins_ext.organization import OrganizationPlugin
    from better_auth.plugins_ext.sso import SSOPlugin
    from better_auth.plugins_ext.sso.org_assignment import assign_organization_by_domain
    from better_auth.types import AuthRequest, Ctx
    from conftest import make_auth

    added = []
    sso = SSOPlugin(domain_verification={"enabled": True})
    hooks: dict[str, Any] = {
        "before_add_member": lambda data: {"data": {"role": "admin", "userId": "someone-else"}},
        "after_add_member": lambda data: added.append(data["member"]),
    }
    for limit, expected in ((1, 0), (5, 1)):
        added.clear()
        org_plugin = OrganizationPlugin(membership_limit=limit, organization_hooks=hooks)
        auth = make_auth(plugins=[sso, org_plugin])
        ctx = Ctx(auth=auth, request=AuthRequest(method="GET", path="/callback/github"))
        await auth.adapter.create("organization", {"id": "org-1", "slug": "o", "name": "O"})
        await auth.adapter.create(
            "member", {"organizationId": "org-1", "userId": "existing", "role": "owner"}
        )
        await auth.adapter.create(
            "ssoProvider",
            {
                "providerId": "corp",
                "issuer": "https://idp.example.com",
                "domain": "example.com",
                "organizationId": "org-1",
                "userId": "seed",
                "domainVerified": True,
            },
        )
        user = await auth.adapter.create(
            "user", {"email": "alice@example.com", "name": "Alice", "emailVerified": True}
        )
        await assign_organization_by_domain(ctx, sso, user=user)
        rows = await auth.adapter.find_many("member", [Where("userId", user["id"])])
        assert len(rows) == expected == len(added), limit
        if rows:
            assert rows[0]["role"] == "admin" and rows[0]["organizationId"] == "org-1"


# --- reads that must see every row, not the adapter's default page ----------------------
#
# Without a limit, find_many returns ``default_find_many_limit`` rows (100). A cap of 1
# makes every such read visible with two rows.


def _capped(**kwargs):
    from better_auth import MemoryAdapter
    from better_auth.config import AdvancedDatabase
    from conftest import make_auth

    return make_auth(adapter=MemoryAdapter(AdvancedDatabase(default_find_many_limit=1)), **kwargs)


async def test_list_sessions_returns_every_session():
    auth = _capped()
    async with make_client(auth) as client, make_client(auth) as other:
        uid = (await sign_up(client))["user"]["id"]
        login = {"email": SIGNUP["email"], "password": SIGNUP["password"]}
        await other.post("/api/auth/sign-in/email", json=login)
        assert len((await client.get("/api/auth/list-sessions")).json()) == 2
    assert len(await auth.internal.list_sessions(uid)) == 2


async def test_account_routes_see_an_account_past_the_first_page():
    auth = _capped()
    async with make_client(auth) as client:
        uid = (await sign_up(client))["user"]["id"]
        await _make_account(auth, uid)  # the credential account comes first
        assert len((await client.get("/api/auth/list-accounts")).json()) == 2
        r = await client.post("/api/auth/unlink-account", json={"accountId": "acc1"})
        assert r.status_code == 200, r.text


async def test_refresh_token_finds_an_account_past_the_first_page():
    auth = gh_auth(VERIFIED, adapter=_capped().adapter, refresh_response={"access_token": "f"})
    async with make_client(auth) as client:
        await _make_account(auth, (await sign_up(client))["user"]["id"])
        r = await client.post("/api/auth/refresh-token", json={"accountId": "acc1"})
        assert r.status_code == 200, r.text
        r = await client.post("/api/auth/get-access-token", json={"accountId": "acc1"})
        assert r.status_code == 200, r.text


async def test_legacy_account_routes_see_an_account_past_the_first_page():
    auth = gh_auth(
        VERIFIED,
        adapter=_capped().adapter,
        account=AccountOptions(legacy_account_selection=True),
        refresh_response={"access_token": "f"},
    )
    async with make_client(auth) as client:
        await _make_account(auth, (await sign_up(client))["user"]["id"])
        body = {"providerId": "github"}
        assert (await client.post("/api/auth/refresh-token", json=body)).status_code == 200
        r = await client.get("/api/auth/account-info?accountId=4242&providerId=github")
        assert r.status_code != 400, r.text
        r = await client.post("/api/auth/unlink-account", json=body)
        assert r.status_code == 200, r.text


async def test_sign_out_finds_a_logout_account_past_the_first_page():
    from test_email_password import _LogoutProvider

    _LogoutProvider.calls = []
    auth = _capped(social_providers={"github": _LogoutProvider(client_id="c", client_secret="s")})
    async with make_client(auth) as client:
        await _make_account(auth, (await sign_up(client))["user"]["id"], idToken="id-hint")
        await client.post("/api/auth/sign-out", json={})
    assert _LogoutProvider.calls[0]["id_token"] == "id-hint"


async def test_a_vetoed_update_session_signs_nothing():
    from better_auth.config import CookieCache, SessionOptions
    from better_auth.schema import Field
    from conftest import make_auth

    session = SessionOptions(
        additional_fields={"role": Field("string")}, cookie_cache=CookieCache(enabled=True)
    )
    hooks = {"session": {"update": {"before": lambda data, ctx=None: False}}}
    auth = make_auth(session=session, database_hooks=hooks)
    async with make_client(auth) as client:
        await sign_up(client)
        r = await client.post("/api/auth/update-session", json={"role": "admin"})
        assert r.status_code == 401 and r.json()["code"] == "FAILED_TO_GET_SESSION", r.text
        # TS clears the cookies: the client is signed out, nothing refused was signed
        assert (await client.get("/api/auth/get-session")).json() is None
    stored = await auth.adapter.find_many("session")
    assert all(row.get("role") is None for row in stored)


async def test_jwt_keys_past_the_first_page_sign_verify_and_publish():
    from datetime import timedelta

    from better_auth.plugins_ext.jwt import JWTPlugin
    from better_auth.session import utcnow

    plugin = JWTPlugin(rotation_interval=3600)
    auth = _capped(plugins=[plugin])
    old, new = await plugin._create_jwk(), await plugin._create_jwk()
    past = utcnow() - timedelta(days=1)
    await auth.adapter.update("jwks", [Where("id", old["id"])], {"createdAt": past})
    await auth.adapter.update("jwks", [Where("id", old["id"])], {"expiresAt": past})
    token = await plugin.sign_jwt(payload={"sub": "u", "aud": "http://testserver"})
    assert await auth.adapter.count("jwks") == 2  # no fresh key minted on every signature
    assert await plugin.verify_jwt(token) is not None
    pinned = await plugin.sign_jwt(payload={"sub": "u"}, signing_key_id=new["id"])
    assert pinned
    async with make_client(auth) as client:
        keys = (await client.get("/api/auth/jwks")).json()["keys"]
    assert [k["kid"] for k in keys] == [old["id"], new["id"]]


def _rewrite_role(data, ctx=None):
    return {"data": {"role": "viewer"}} if "role" in data else None


async def test_update_session_signs_what_the_hooks_wrote_not_the_request():
    from better_auth.config import CookieCache, SessionOptions
    from better_auth.cookie_cache import decode_cookie_cache
    from better_auth.schema import Field
    from conftest import make_auth

    session = SessionOptions(
        additional_fields={"role": Field("string")}, cookie_cache=CookieCache(enabled=True)
    )
    hooks = {"session": {"update": {"before": _rewrite_role}}}
    auth = make_auth(session=session, database_hooks=hooks)
    async with make_client(auth) as client:
        await sign_up(client)
        r = await client.post("/api/auth/update-session", json={"role": "admin"})
        assert r.status_code == 200 and r.json()["session"]["role"] == "viewer", r.text
        cache = await decode_cookie_cache(auth, client.cookies["better-auth.session_data"])
    assert cache is not None and cache[0]["session"]["role"] == "viewer"


async def test_an_api_key_update_session_answers_what_the_hooks_wrote():
    from better_auth.config import SessionOptions
    from better_auth.plugins_ext.api_key import ApiKeyPlugin
    from better_auth.schema import Field
    from conftest import make_auth

    auth = make_auth(
        session=SessionOptions(additional_fields={"role": Field("string")}),
        database_hooks={"session": {"update": {"before": _rewrite_role}}},
        plugins=[ApiKeyPlugin({"enable_session_for_api_keys": True})],
    )
    async with make_client(auth) as client:
        await sign_up(client)
        key = (await client.post("/api/auth/api-key/create", json={"name": "k"})).json()
    async with make_client(auth) as client:
        r = await client.post(
            "/api/auth/update-session", headers={"x-api-key": key["key"]}, json={"role": "admin"}
        )
    assert r.status_code == 200 and r.json()["session"]["role"] == "viewer", r.text
    assert not _cookie_names(r)


async def test_passkey_routes_see_every_passkey_of_the_user():
    from datetime import datetime, timezone

    from better_auth.plugins_ext.passkey import PasskeyPlugin

    auth = _capped(plugins=[PasskeyPlugin()])
    async with make_client(auth) as client:
        uid = (await sign_up(client))["user"]["id"]
        for cred in ("AAAA", "BBBB"):
            await auth.adapter.create(
                "passkey",
                {
                    "userId": uid,
                    "credentialID": cred,
                    "publicKey": "pk",
                    "counter": 0,
                    "deviceType": "singleDevice",
                    "backedUp": False,
                    "createdAt": datetime.now(timezone.utc),
                },
            )
        assert len((await client.get("/api/auth/passkey/list-user-passkeys")).json()) == 2
        r = await client.get("/api/auth/passkey/generate-register-options")
        assert len(r.json()["excludeCredentials"]) == 2, r.text
        r = await client.get("/api/auth/passkey/generate-authenticate-options")
        assert len(r.json()["allowCredentials"]) == 2, r.text


async def test_admin_set_user_password_finds_a_credential_past_the_first_page():
    from better_auth.plugins_ext.admin import AdminPlugin

    auth = _capped(plugins=[AdminPlugin()])
    async with make_client(auth) as client:
        uid = (await sign_up(client))["user"]["id"]
        await auth.adapter.update("user", [Where("id", uid)], {"role": "admin"})
        bob = await auth.internal.create_user({"email": "bob@example.com", "name": "Bob"})
        await _make_account(auth, bob["id"])
        await auth.internal.create_account(
            {"userId": bob["id"], "providerId": "credential", "accountId": bob["id"]}
        )
        r = await client.post(
            "/api/auth/admin/set-user-password",
            json={"userId": bob["id"], "newPassword": "new-password-123"},
        )
        assert r.status_code == 200, r.text
    credentials = [Where("userId", bob["id"]), Where("providerId", "credential")]
    assert await auth.adapter.count("account", credentials) == 1


async def _capped_org(**plugin_kwargs):
    """A capped auth, the owner's client and two organizations they own."""
    from better_auth.plugins_ext.organization import OrganizationPlugin

    auth = _capped(plugins=[OrganizationPlugin(**plugin_kwargs)])
    client = make_client(auth)
    uid = (await sign_up(client))["user"]["id"]
    orgs = []
    for slug in ("a", "b"):
        r = await client.post("/api/auth/organization/create", json={"name": slug, "slug": slug})
        assert r.status_code == 200, r.text
        orgs.append(r.json())
    return auth, client, uid, orgs


async def _invite(auth, org_id, email, **over):
    from datetime import timedelta

    from better_auth.session import utcnow

    row = {
        "organizationId": org_id,
        "email": email,
        "role": "member",
        "status": "pending",
        "inviterId": "x",
        "expiresAt": utcnow() + timedelta(days=1),
        "createdAt": utcnow(),
    }
    return await auth.adapter.create("invitation", {**row, **over})


async def test_organization_lists_see_every_row():
    from datetime import timedelta

    from better_auth.session import utcnow

    auth, client, _uid, (org, _) = await _capped_org()
    async with aclosing(client):
        assert len((await client.get("/api/auth/organization/list")).json()) == 2
        for email in ("x@example.com", SIGNUP["email"]):
            await _invite(auth, org["id"], email)
        q = f"?organizationId={org['id']}"
        full = (await client.get(f"/api/auth/organization/get-full-organization{q}")).json()
        assert len(full["invitations"]) == 2
        listed = (await client.get(f"/api/auth/organization/list-invitations{q}")).json()
        assert len(listed) == 2
        await _invite(auth, org["id"], SIGNUP["email"])
        mine = (await client.get("/api/auth/organization/list-user-invitations")).json()
        assert len(mine) == 2
        # expired invitations past the first page must not hide the live one
        await auth.adapter.delete_many("invitation", [])
        await _invite(auth, org["id"], "y@example.com", expiresAt=utcnow() - timedelta(days=1))
        await _invite(auth, org["id"], "y@example.com")
        r = await client.post(
            "/api/auth/organization/invite-member",
            json={"organizationId": org["id"], "email": "y@example.com", "role": "member"},
        )
        assert r.json().get("code") == "USER_IS_ALREADY_INVITED_TO_THIS_ORGANIZATION", r.text


async def test_teams_see_every_row():
    auth, client, uid, (org, _) = await _capped_org(teams={"enabled": True})
    async with aclosing(client):
        team_ids = []
        for name in ("t1", "t2"):
            r = await client.post(
                "/api/auth/organization/create-team",
                json={"name": name, "organizationId": org["id"]},
            )
            assert r.status_code == 200, r.text
            team_ids.append(r.json()["id"])
        q = f"?organizationId={org['id']}"
        teams = await auth.adapter.count("team", [Where("organizationId", org["id"])])
        assert teams >= 2
        assert len((await client.get(f"/api/auth/organization/list-teams{q}")).json()) == teams
        full = (await client.get(f"/api/auth/organization/get-full-organization{q}")).json()
        assert len(full["teams"]) == teams
        bob = await auth.internal.create_user({"email": "bob@example.com", "name": "Bob"})
        await auth.adapter.create(
            "member", {"organizationId": org["id"], "userId": bob["id"], "role": "member"}
        )
        for tid in team_ids:
            for user in (uid, bob["id"]):
                await auth.adapter.create("teamMember", {"teamId": tid, "userId": user})
        mine = await auth.adapter.count("teamMember", [Where("userId", uid)])
        assert len((await client.get("/api/auth/organization/list-user-teams")).json()) == mine
        await client.post("/api/auth/organization/set-active-team", json={"teamId": team_ids[1]})
        r = await client.get(f"/api/auth/organization/list-team-members?teamId={team_ids[1]}")
        assert len(r.json()) == 2, r.text
        r = await client.post(
            "/api/auth/organization/remove-member",
            json={"organizationId": org["id"], "memberIdOrEmail": "bob@example.com"},
        )
        assert r.status_code == 200, r.text
    assert await auth.adapter.count("teamMember", [Where("userId", bob["id"])]) == 0


async def test_dynamic_roles_see_every_row():
    import json as _json

    from better_auth.session import utcnow

    auth, client, _uid, (org, _) = await _capped_org(dynamic_access_control={"enabled": True})
    async with aclosing(client):
        for role in ("r1", "r2"):
            await auth.adapter.create(
                "organizationRole",
                {
                    "organizationId": org["id"],
                    "role": role,
                    "permission": _json.dumps({"member": ["create"]}),
                    "createdAt": utcnow(),
                },
            )
        q = f"?organizationId={org['id']}"
        assert len((await client.get(f"/api/auth/organization/list-roles{q}")).json()) == 2
        r = await client.post(
            "/api/auth/organization/invite-member",
            json={"organizationId": org["id"], "email": "z@example.com", "role": "r2"},
        )
        assert r.status_code == 200, r.text
        bob = await auth.internal.create_user({"email": "bob@example.com", "name": "Bob"})
        for user, role in (("someone", "r20"), (bob["id"], "r2")):
            await auth.adapter.create(
                "member", {"organizationId": org["id"], "userId": user, "role": role}
            )
        r = await client.post(
            "/api/auth/organization/delete-role",
            json={"organizationId": org["id"], "roleName": "r2"},
        )
        assert r.json().get("code") == "ROLE_IS_ASSIGNED_TO_MEMBERS", r.text


async def test_accept_invitation_honours_a_membership_limit_of_zero():
    from better_auth.plugins_ext.organization import OrganizationPlugin
    from conftest import make_auth

    auth = make_auth(plugins=[OrganizationPlugin(membership_limit=0)])
    async with make_client(auth) as client:
        await sign_up(client)
        org = (
            await client.post("/api/auth/organization/create", json={"name": "a", "slug": "a"})
        ).json()
        await auth.adapter.update(
            "user", [Where("email", SIGNUP["email"])], {"emailVerified": True}
        )
        inv = await _invite(auth, org["id"], SIGNUP["email"])
        await auth.adapter.delete_many("member", [])
        r = await client.post(
            "/api/auth/organization/accept-invitation", json={"invitationId": inv["id"]}
        )
    assert r.json().get("code") == "ORGANIZATION_MEMBERSHIP_LIMIT_REACHED", r.text


async def test_oauth_provider_reads_see_every_row():
    from better_auth.plugins_ext.jwt import JWTPlugin
    from better_auth.plugins_ext.oauth_provider import OAuthProviderPlugin
    from better_auth.plugins_ext.oauth_provider.logout import prepare_backchannel_logout_plan
    from better_auth.plugins_ext.oauth_provider.resources import (
        _assert_client_linked_to_resources,
        get_resource_custom_claims,
        invalidate_resource_cache,
    )
    from better_auth.session import utcnow
    from better_auth.types import AuthRequest, Ctx

    plugin = OAuthProviderPlugin(login_page="/login", consent_page="/consent")
    auth = _capped(plugins=[JWTPlugin(), plugin])
    async with make_client(auth) as client:
        uid = (await sign_up(client))["user"]["id"]
        for n in ("1", "2"):
            await auth.adapter.create(
                "oauthClient",
                {"clientId": f"c{n}", "userId": uid, "redirectUris": ["https://a.example/cb"]},
            )
            await auth.adapter.create(
                "oauthConsent", {"clientId": f"c{n}", "userId": uid, "scopes": ["openid"]}
            )
            identifier = f"https://api{n}.example.com"
            await auth.adapter.create(
                "oauthResource",
                {"identifier": identifier, "name": n, "customClaims": {f"k{n}": n}},
            )
            await auth.adapter.create(
                "oauthClientResource", {"clientId": "c1", "resourceId": identifier}
            )
            for model in ("oauthAccessToken", "oauthRefreshToken"):
                await auth.adapter.create(
                    model,
                    {
                        "token": f"{model}{n}",
                        "clientId": "c1",
                        "sessionId": "s1",
                        "userId": uid,
                        "scopes": ["openid"],
                        "expiresAt": utcnow(),
                    },
                )
        assert len((await client.get("/api/auth/oauth2/get-clients")).json()) == 2
        assert len((await client.get("/api/auth/oauth2/get-consents")).json()) == 2
        cookie = "; ".join(f"{k}={v}" for k, v in client.cookies.items())
    headers = {"origin": "http://testserver", "cookie": cookie}
    ctx = Ctx(auth=auth, request=AuthRequest(method="GET", path="/x", headers=headers))
    assert len(await plugin.admin_list_oauth_resources(ctx)) == 2
    resources = ["https://api1.example.com", "https://api2.example.com"]
    assert await get_resource_custom_claims(ctx, resources) == {"k1": "1", "k2": "2"}
    await _assert_client_linked_to_resources(ctx, "c1", [{"identifier": r} for r in resources])
    plan = await prepare_backchannel_logout_plan(auth, plugin, "s1", uid)
    assert plan is not None
    assert len(plan["accessTokenIds"]) == len(plan["refreshTokenIds"]) == 2
    invalidate_resource_cache()


def _sso_body(provider_id, domain, **over):
    idp = "https://idp.example.com"
    return {
        "providerId": provider_id,
        "issuer": idp,
        "domain": domain,
        "oidcConfig": {
            "clientId": f"client-{provider_id}",
            "clientSecret": "s3cr3t",
            "authorizationEndpoint": f"{idp}/authorize",
            "tokenEndpoint": f"{idp}/token",
            "jwksEndpoint": f"{idp}/jwks",
            "skipDiscovery": True,
            "scopes": ["openid", "email"],
            "mapping": {"id": "sub", "email": "email", "name": "name"},
        },
        **over,
    }


async def test_sso_provider_reads_see_every_row():
    from better_auth.plugins_ext.sso import SSOPlugin

    auth = _capped(plugins=[SSOPlugin(providers_limit=2)])
    async with make_client(auth) as client:
        await sign_up(client)
        for pid, domain in (("p1", "other.com"), ("p2", "example.com")):
            r = await client.post("/api/auth/sso/register", json=_sso_body(pid, domain))
            assert r.status_code == 200, r.text
        r = await client.post("/api/auth/sso/register", json=_sso_body("p3", "third.com"))
        assert r.status_code == 403, r.text
        assert len((await client.get("/api/auth/sso/providers")).json()["providers"]) == 2
        r = await client.post(
            "/api/auth/sign-in/sso", json={"email": "x@sub.example.com", "callbackURL": "/"}
        )
        assert r.status_code == 200, r.text


async def test_sso_lists_the_providers_of_every_org_the_user_administers():
    from better_auth.plugins_ext.organization import OrganizationPlugin
    from better_auth.plugins_ext.sso import SSOPlugin

    auth = _capped(plugins=[OrganizationPlugin(), SSOPlugin()])
    async with make_client(auth) as client:
        await sign_up(client)
        for slug in ("a", "b"):
            org = (
                await client.post(
                    "/api/auth/organization/create", json={"name": slug, "slug": slug}
                )
            ).json()
            await auth.adapter.create(
                "ssoProvider",
                {
                    "providerId": slug,
                    "issuer": "https://idp.example.com",
                    "domain": f"{slug}.com",
                    "organizationId": org["id"],
                    "userId": "someone-else",
                },
            )
        await auth.adapter.create(
            "ssoProvider",
            {"providerId": "x", "issuer": "https://i", "domain": "x.com", "userId": "other"},
        )
        providers = (await client.get("/api/auth/sso/providers")).json()["providers"]
    assert sorted(p["providerId"] for p in providers) == ["a", "b"]


async def test_list_api_keys_counts_and_pages_over_every_key():
    from better_auth.plugins_ext.api_key import ApiKeyPlugin

    auth = _capped(plugins=[ApiKeyPlugin()])
    async with make_client(auth) as client:
        await sign_up(client)
        ids = []
        for name in ("a", "b"):
            r = await client.post("/api/auth/api-key/create", json={"name": name})
            ids.append(r.json()["id"])
        body = (await client.get("/api/auth/api-key/list")).json()
        assert body["total"] == len(body["apiKeys"]) == 2, body
        body = (await client.get("/api/auth/api-key/list?limit=1&offset=1")).json()
        assert body["total"] == 2 and [k["id"] for k in body["apiKeys"]] == ids[1:], body
