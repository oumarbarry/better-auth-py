"""oauth-provider: upstream changes ported in 1.2.0 (better-auth v1.7.6..v1.7.32).

Each test names the upstream commit it follows.
"""

from __future__ import annotations

from typing import Any

import pytest
from test_oauth_provider_authorize import (
    LOGIN,
    authorize_url,
    loc_of,
    make_client,
    provider_auth,
    seed_client,
)
from test_oauth_provider_clients import RP, admin_ctx, plugin_of, register
from test_oauth_provider_clients import provider_auth as clients_auth
from test_oauth_provider_clients import row as client_row

from better_auth.types import APIError, AuthResponse
from conftest import make_client as make_test_client
from conftest import sign_up

# --- 683ac1ddc validateRedirectUri ---------------------------------------------------


def _preview_validator(calls):
    async def validate(uri, registered, default_result):
        calls.append((uri, list(registered), default_result))
        if uri == "https://boom.example.com/cb":
            raise RuntimeError("boom")
        return default_result or uri.startswith("https://pr-1.preview.example.com/")

    return validate


async def test_validate_redirect_uri_accepts_a_custom_uri_and_sees_the_default():
    calls = []
    auth = provider_auth(validate_redirect_uri=_preview_validator(calls))
    await seed_client(auth, scopes=["openid"])
    async with make_client(auth) as client:
        custom = "https://pr-1.preview.example.com/cb"
        assert loc_of(
            await client.get(authorize_url(redirect_uri=custom, scope="openid"))
        ).startswith(LOGIN)
        loc = loc_of(await client.get(authorize_url(scope="openid")))
        assert loc.startswith(LOGIN)
        # An early protocol error reaches the custom-validated URI.
        loc = loc_of(await client.get(authorize_url(redirect_uri=custom, scope="nope")))
        assert loc.startswith(custom) and "invalid_scope" in loc
        # So does a query error caught before the client lookup.
        bad = authorize_url(redirect_uri=custom, scope="openid", code_challenge_method="plain")
        loc = loc_of(await client.get(bad))
        assert loc.startswith(custom) and "invalid_request" in loc
    assert calls[0] == (custom, ["https://app.example.com/cb"], False)
    assert calls[1][2] is True


async def test_validate_redirect_uri_fails_closed_and_keeps_userinfo_out():
    calls = []
    auth = provider_auth(validate_redirect_uri=_preview_validator(calls))
    await seed_client(auth, scopes=["openid"])
    async with make_client(auth) as client:
        loc = loc_of(
            await client.get(authorize_url(redirect_uri="https://boom.example.com/cb", scope="x"))
        )
        assert "/error" in loc and "invalid_redirect" in loc
        loc = loc_of(
            await client.get(
                authorize_url(
                    redirect_uri="https://u:p@pr-1.preview.example.com/cb", scope="openid"
                )
            )
        )
        assert "/error" in loc and "invalid_redirect" in loc
    # The userinfo URI never reaches the callback.
    assert all("@" not in uri for uri, _, _ in calls)


@pytest.mark.parametrize(
    "uri",
    [
        "https://evil.com\\.preview.example.com/cb",
        "https:/u:p@evil.com/",
        "https:/evil.com/",
        "https:evil.com/cb",
        "https:///evil.com/cb",
        " https://pr-1.preview.example.com/cb",
        "https://pr-1.preview.example.com/cb ",
        "https://evil.com\t.preview.example.com/cb",
        "https://evil.com\n.preview.example.com/cb",
        "https://evil.com\x00.preview.example.com/cb",
        "https://evil.com\u3002preview.example.com/cb",
        "https://evil.com@pr-1.preview.example.com/cb",
    ],
)
async def test_validate_redirect_uri_never_sees_ambiguous_uris(uri):
    """Security review of 683ac1ddc: Python's urlsplit and browsers can disagree on the host of
    these strings, so a urlsplit-based callback would approve a URI the browser sends to
    evil.com. They are refused before the callback runs."""
    calls = []

    def validate(candidate, registered, default_result):
        calls.append(candidate)
        return True

    auth = provider_auth(validate_redirect_uri=validate)
    await seed_client(auth, scopes=["openid"])
    async with make_client(auth) as client:
        loc = loc_of(await client.get(authorize_url(redirect_uri=uri, scope="openid")))
        assert "/error" in loc and "invalid_redirect" in loc
        # The early error path refuses them too.
        bad = authorize_url(redirect_uri=uri, scope="openid", code_challenge_method="plain")
        loc = loc_of(await client.get(bad))
        assert not loc.startswith("https://evil.com") and "/error" in loc
    assert calls == []


# --- 62146108c / 2fa7e2f8b native custom schemes and default application type ---------

CURSOR = "cursor://anysphere.cursor-mcp/oauth/callback"


@pytest.mark.parametrize(
    ("uri", "ok"),
    [
        (CURSOR, True),
        ("myapp://host:8080/cb", True),
        ("myapp://host", False),
        ("myapp://host?x=1", False),
        ("ws://host/cb", False),
        ("blob://host/cb", False),
        ("javascript://host/cb", False),
    ],
)
async def test_native_accepts_host_bearing_custom_schemes(uri, ok):
    auth = clients_auth()
    async with make_test_client(auth) as client:
        await sign_up(client)
        res = await register(client, redirect_uris=[uri], application_type="native")
        assert (res.status_code == 201) is ok, res.text
        if not ok:
            assert res.json()["error"] == "invalid_redirect_uri"


async def test_pairwise_refuses_host_bearing_custom_schemes():
    auth = clients_auth(pairwise_secret="s" * 32)
    async with make_test_client(auth) as client:
        await sign_up(client)
        res = await register(
            client, redirect_uris=[CURSOR], application_type="native", subject_type="pairwise"
        )
        assert res.status_code == 400
        assert res.json()["error"] == "invalid_client_metadata"


@pytest.mark.parametrize(
    ("default", "uris", "expected"),
    [
        (None, [CURSOR], None),
        ("native", [CURSOR], "native"),
        ("infer", [CURSOR, "https://rp.example.com/cb"], "native"),
        ("infer", ["http://127.0.0.1:3000/cb"], "native"),
        ("infer", ["https://rp.example.com/cb"], "web"),
        ("infer", ["http://localhost/cb", "https://localhost/cb"], None),
    ],
)
async def test_default_application_type_for_dynamic_registration(default, uris, expected):
    kwargs = {"client_registration_default_application_type": default} if default else {}
    auth = clients_auth(**kwargs)
    async with make_test_client(auth) as client:
        await sign_up(client)
        res = await register(client, redirect_uris=uris)
        if expected is None:
            assert res.status_code == 400
            assert res.json()["error"] == "invalid_redirect_uri"
        else:
            assert res.status_code == 201, res.text
            assert (await client_row(auth, res.json()["client_id"]))["applicationType"] == expected
        # A sent application_type is never overridden.
        res = await register(client, redirect_uris=[CURSOR], application_type="web")
        assert res.status_code == 400


async def test_default_application_type_leaves_managed_clients_alone():
    auth = clients_auth(client_registration_default_application_type="native")
    async with make_test_client(auth) as client:
        await sign_up(client)
        res = await client.post("/api/auth/oauth2/create-client", json={"redirect_uris": [CURSOR]})
        assert res.status_code == 400


# --- 1a9be41d1 / 847acd02b / e34b82827 admin client management -------------------------


async def test_admin_update_can_disable_a_client_and_privileges_see_the_client_id():
    seen = []

    def privileges(context):
        seen.append((context["action"], context.get("clientId")))
        return True

    auth = clients_auth(client_privileges=privileges)
    async with make_test_client(auth) as client:
        await sign_up(client)
        created = (
            await client.post("/api/auth/oauth2/create-client", json={"redirect_uris": [RP]})
        ).json()
        client_id = created["client_id"]
        update = {"client_id": client_id, "update": {"disabled": True}}
        updated = await plugin_of(auth).admin_update_client(
            await admin_ctx(auth, client, update, "/admin/oauth2/update-client")
        )
        assert not isinstance(updated, AuthResponse)
        assert updated["disabled"] is True
        assert (await client_row(auth, client_id))["disabled"] is True
        # The owner endpoint still ignores disabled.
        res = await client.post(
            "/api/auth/oauth2/update-client",
            json={"client_id": client_id, "update": {"disabled": False}},
        )
        assert res.status_code == 200
        assert (await client_row(auth, client_id))["disabled"] is True
        await client.get(f"/api/auth/oauth2/get-client?client_id={client_id}")
        await client.post("/api/auth/oauth2/client/rotate-secret", json={"client_id": client_id})
        await client.post("/api/auth/oauth2/delete-client", json={"client_id": client_id})
    assert ("create", None) in seen
    for action in ("update", "read", "rotate", "delete"):
        assert (action, client_id) in seen


async def test_trusted_client_changes_answer_400():
    auth = clients_auth(cached_trusted_clients={"trusted"})
    async with make_test_client(auth) as client:
        await sign_up(client)
        for path, body in (
            ("/api/auth/oauth2/update-client", {"client_id": "trusted", "update": {}}),
            ("/api/auth/oauth2/client/rotate-secret", {"client_id": "trusted"}),
            ("/api/auth/oauth2/delete-client", {"client_id": "trusted"}),
        ):
            res = await client.post(path, json=body)
            assert res.status_code == 400, path
            assert res.json() == {
                "error": "invalid_client",
                "error_description": "trusted clients must be updated manually",
            }


# --- 38f3bb34a resources on admin create, stricter identifiers ---------------------------


async def test_admin_create_links_resources_behind_the_link_privilege():
    from better_auth.adapters.base import Where

    seen = []

    def resource_privileges(context):
        seen.append((context["action"], context["resourceId"]))
        return context["resourceId"] != "https://api.example.com/locked"

    auth = clients_auth(
        resources=["https://api.example.com/a", "https://api.example.com/locked"],
        resource_privileges=resource_privileges,
    )
    async with make_test_client(auth) as client:
        await sign_up(client)
        await client.get("/api/auth/.well-known/oauth-authorization-server")  # seed resources
        body = {"redirect_uris": [RP], "resources": ["https://api.example.com/a"] * 2}
        created = await plugin_of(auth).admin_create_client(await admin_ctx(auth, client, body))
        assert created.status == 201, created.body
        assert created.body["resources"] == ["https://api.example.com/a"]
        links = await auth.adapter.find_many(
            "oauthClientResource", [Where("clientId", created.body["client_id"])]
        )
        assert [link["resourceId"] for link in links] == ["https://api.example.com/a"]
        assert seen == [("link", "https://api.example.com/a")]

        locked = {"redirect_uris": [RP], "resources": ["https://api.example.com/locked"]}
        with pytest.raises(APIError) as refused:
            await plugin_of(auth).admin_create_client(await admin_ctx(auth, client, locked))
        assert refused.value.status == 401
        unknown = {"redirect_uris": [RP], "resources": ["https://api.example.com/none"]}
        missing = await plugin_of(auth).admin_create_client(await admin_ctx(auth, client, unknown))
        assert missing.status == 400 and missing.body["error"] == "invalid_target"
        # The owner endpoint drops resources.
        res = await client.post(
            "/api/auth/oauth2/create-client",
            json={"redirect_uris": [RP], "resources": ["https://api.example.com/a"]},
        )
        assert res.status_code == 201 and "resources" not in res.json()


@pytest.mark.parametrize(
    ("identifier", "reason"),
    [
        ("https://api.example.com/x#", "resource must not contain a fragment"),
        ("javascript:alert(1)", "resource cannot use javascript:, data:, or vbscript: scheme"),
        ("data:text/plain,x", "resource cannot use javascript:, data:, or vbscript: scheme"),
    ],
)
async def test_resource_identifiers_reject_empty_fragments_and_script_schemes(identifier, reason):
    from test_oauth_provider_resources_admin import admin

    a = await admin()
    response = await a.create({"identifier": identifier})
    assert response.status == 400
    assert response.body == {
        "error": "invalid_target",
        "error_description": f"resource identifier {identifier} is invalid: {reason}",
    }


# --- 54a09948e / cdd491b9d DPoP htu from the public base URL ----------------------------


async def test_dpop_htu_is_checked_against_the_public_url_behind_a_proxy():
    from httpx import ASGITransport, AsyncClient
    from test_oauth_provider_dpop_tokens import TOKEN_URL, Key, code_form, post_token
    from test_oauth_provider_token import provider_auth as token_auth
    from test_oauth_provider_token import seed

    from conftest import make_app

    auth = token_auth()
    await seed(auth)
    key = Key()
    # The proxy forwards to an internal host; clients sign the public URL.
    internal = "http://internal:8080"
    async with AsyncClient(
        transport=ASGITransport(app=make_app(auth)),
        base_url=internal,
        headers={"origin": "http://localhost:3000"},
    ) as c:
        await sign_up(c)
        form = await code_form(c)
        res = await post_token(
            c, form, await key.proof("POST", f"{internal}/api/auth/oauth2/token")
        )
        assert res.status_code == 400 and res.json()["error"] == "invalid_dpop_proof"
        res = await post_token(c, form, await key.proof("POST", TOKEN_URL))
        assert res.status_code == 200, res.text


# --- 0a1a87e38 post_login isContinuation --------------------------------------------------


async def test_post_login_should_redirect_learns_it_is_a_continuation():
    from test_oauth_provider_consent import POSTLOGIN, signed
    from test_oauth_provider_consent import authorize_url as consent_authorize_url
    from test_oauth_provider_consent import make_client as consent_client
    from test_oauth_provider_consent import provider_auth as consent_auth
    from test_oauth_provider_consent import seed_client as consent_seed

    seen = []

    def should_redirect(info):
        seen.append(info["isContinuation"])
        return not info["isContinuation"]

    auth = consent_auth(post_login={"page": POSTLOGIN, "shouldRedirect": should_redirect})
    await consent_seed(auth, scopes=["openid"], skipConsent=True)
    async with consent_client(auth) as client:
        await sign_up(client)
        res = await client.get(consent_authorize_url(scope="openid"))
        assert res.headers["location"].startswith(POSTLOGIN)
        res = await client.post(
            "/api/auth/oauth2/continue",
            json={"postLogin": True, "oauth_query": signed(scope="openid")},
        )
        assert res.status_code == 200, res.text
        assert not res.json()["url"].startswith(POSTLOGIN)
    assert seen == [False, True]


# --- fe550a9c5 / 2832dbda0 client key rotation --------------------------------------------

ROTATE = "/api/auth/oauth2/client/rotate-keys"
ROTATE_AUD = "http://localhost:3000/api/auth/oauth2/client/rotate-keys"


def _new_jwk(kid):
    import json as _json

    from cryptography.hazmat.primitives.asymmetric import ec
    from jwt.algorithms import ECAlgorithm

    key = ec.generate_private_key(ec.SECP256R1())
    jwk = _json.loads(ECAlgorithm.to_jwk(key.public_key()))
    jwk.update({"kid": kid, "alg": "ES256"})
    return key, jwk


async def _rotation_setup(**provider):
    from test_oauth_provider_core import _pk_setup, client_for

    auth, key = await _pk_setup(**provider)
    return auth, key, client_for(auth)


def _rotation_body(key, jwk, **claims):
    from test_oauth_provider_core import ASSERTION_TYPE, _assertion

    claims.setdefault("aud", ROTATE_AUD)
    claims.setdefault("jti", "rot-1")
    return {
        "client_assertion_type": ASSERTION_TYPE,
        "client_assertion": _assertion(key, **claims),
        "jwks": {"keys": [jwk]},
    }


async def test_key_rotation_is_off_by_default():
    _auth, key, c = await _rotation_setup()
    _, jwk = _new_jwk("k2")
    async with c:
        res = await c.post(ROTATE, json=_rotation_body(key, jwk))
    assert res.status_code == 403
    assert res.json() == {
        "error": "access_denied",
        "error_description": "Client key rotation is disabled",
    }


async def test_key_rotation_replaces_inline_keys_with_a_single_use_assertion():
    import json as _json

    from test_oauth_provider_core import ASSERTION_TYPE, TOKEN_URL, _assertion, token

    auth, key, c = await _rotation_setup(allow_client_key_rotation=True)
    new_key, jwk = _new_jwk("k1")  # _assertion signs with kid k1
    async with c:
        # An assertion for the token endpoint or the issuer cannot rotate keys.
        for aud in (TOKEN_URL, "http://localhost:3000/api/auth"):
            res = await c.post(ROTATE, json=_rotation_body(key, jwk, aud=aud, jti=f"j-{aud}"))
            assert res.status_code == 401, res.text
            assert res.json()["error"] == "invalid_client"
        body = _rotation_body(key, jwk)
        res = await c.post(ROTATE, json=body)
        assert res.status_code == 200, res.text
        assert res.json() == {"client_id": "pk-client", "jwks": {"keys": [jwk]}}
        assert res.headers["cache-control"] == "no-store"
        row = await client_row(auth, "pk-client")
        assert _json.loads(row["jwks"]) == {"keys": [jwk]}
        # The assertion is spent.
        assert (await c.post(ROTATE, json=body)).json()["error"] == "invalid_client"
        # The old key stops working at once; the new one authenticates.
        form = {"grant_type": "client_credentials", "client_assertion_type": ASSERTION_TYPE}
        old = await token(c, **form, client_assertion=_assertion(key, jti="t-1"))
        assert old.status_code == 401
        new = await token(c, **form, client_assertion=_assertion(new_key, jti="t-2"))
        assert new.status_code == 200, new.text


async def test_key_rotation_refuses_bad_bodies_and_jwks_uri_clients():
    from better_auth.adapters.base import Where

    auth, key, c = await _rotation_setup(allow_client_key_rotation=True)
    _, jwk = _new_jwk("k2")
    async with c:
        res = await c.post(ROTATE, json={"jwks": {"keys": [jwk]}})
        assert res.status_code == 400
        assert res.json() == {
            "error": "invalid_client",
            "error_description": "client_assertion is required",
        }
        res = await c.post(ROTATE, json={**_rotation_body(key, jwk), "jwks": {"keys": []}})
        assert res.status_code == 400
        assert res.json()["error"] == "invalid_client_metadata"

        await auth.adapter.update(
            "oauthClient",
            [Where("clientId", "pk-client")],
            {"jwks": None, "jwksUri": "https://keys.example.com/jwks"},
        )
        res = await c.post(ROTATE, json=_rotation_body(key, jwk))
        assert res.status_code == 400
        assert res.json() == {
            "error": "invalid_client",
            "error_description": (
                "client keys are not stored inline; rotate them where the client publishes them"
            ),
        }
    # Refused before the assertion is spent.
    assert await auth.adapter.find_many("oauthClientAssertion", []) == []


async def test_key_rotation_loses_to_a_concurrent_rotation():
    from better_auth.adapters.base import Where

    auth, key, c = await _rotation_setup(allow_client_key_rotation=True)
    _, jwk = _new_jwk("k2")
    _, other = _new_jwk("k3")
    real_update = auth.adapter.update

    async def racing_update(model, where, data, *args, **kwargs):
        if model == "oauthClient" and "jwks" in data:
            await real_update(
                model, [Where("clientId", "pk-client")], {"jwks": f'{{"keys":[{other}]}}'}
            )
        return await real_update(model, where, data, *args, **kwargs)

    auth.adapter.update = racing_update
    async with c:
        res = await c.post(ROTATE, json=_rotation_body(key, jwk))
    assert res.status_code == 409
    assert res.json() == {
        "error": "invalid_request",
        "error_description": (
            "client keys changed while rotating; retry with a fresh client assertion"
        ),
    }


# --- 4d7da0bef PKCE errors are 400 --------------------------------------------------------


async def test_pkce_failures_are_400_and_a_wrong_verifier_is_invalid_grant():
    from test_oauth_provider_core import CB, SECRET, VERIFIER, client_for, get_code, seed, token
    from test_oauth_provider_core import provider_auth as core_auth

    auth = core_auth()
    await seed(auth)
    async with client_for(auth) as c:
        await sign_up(c)
        form = {
            "grant_type": "authorization_code",
            "client_id": "client-1",
            "client_secret": SECRET,
            "redirect_uri": CB,
        }
        code = await get_code(c, scope="openid", verifier=VERIFIER)
        bad = await token(c, **form, code=code, code_verifier="wrong-" + "b" * 40)
        assert bad.status_code == 400
        assert bad.json() == {
            "error": "invalid_grant",
            "error_description": "code verification failed",
        }
        missing = await token(c, **form, code=code)
        assert missing.status_code == 400
        assert missing.json()["error"] == "invalid_request"
        plain = await get_code(c, scope="openid")
        extra = await token(c, **form, code=plain, code_verifier=VERIFIER)
        assert extra.status_code == 400
        assert extra.json()["error"] == "invalid_request"


# --- f42c0c220 / 61c913da7 unknown client_id is "client not found" -----------------------


async def test_unknown_client_is_reported_as_not_found():
    from test_oauth_provider_core import (
        ASSERTION_TYPE,
        _assertion,
        _ec_keypair,
        basic,
        client_for,
        token,
    )
    from test_oauth_provider_core import provider_auth as core_auth

    auth = core_auth()
    async with client_for(auth) as c:
        res = await token(
            c, {"authorization": basic("nobody", "x")}, grant_type="client_credentials"
        )
        assert res.status_code == 401
        assert res.json() == {"error": "invalid_client", "error_description": "client not found"}
        key, _ = _ec_keypair()
        res = await token(
            c,
            grant_type="client_credentials",
            client_assertion_type=ASSERTION_TYPE,
            client_assertion=_assertion(key, sub="nobody"),
        )
        assert res.json() == {"error": "invalid_client", "error_description": "client not found"}
    auth = provider_auth()
    async with make_client(auth) as client:
        loc = loc_of(await client.get(authorize_url(client_id="nobody", scope="openid")))
        assert "invalid_client" in loc and "client+not+found" in loc


# --- 44f14bbf8 a narrowed device poll keeps every approved resource refreshable ------------


async def test_narrowed_device_poll_keeps_approved_resources_refreshable():
    from test_oauth_provider_device import (
        DEVICE_CODE_GRANT_TYPE,
        FORM,
        OTHER_RESOURCE,
        RESOURCE,
        admin_create,
        device_auth,
        poll,
    )

    auth = device_auth()
    async with make_test_client(auth) as client:
        await sign_up(client)
        created = await admin_create(
            auth,
            client,
            {
                "token_endpoint_auth_method": "none",
                "grant_types": [DEVICE_CODE_GRANT_TYPE, "refresh_token"],
                "scope": "openid offline_access",
                "application_type": "native",
            },
        )
        client_id = created["client_id"]
        res = await client.post(
            "/api/auth/device/code",
            content=(
                f"client_id={client_id}&scope=openid+offline_access"
                f"&resource={RESOURCE}&resource={OTHER_RESOURCE}"
            ),
            headers=FORM,
        )
        code = res.json()
        await client.get("/api/auth/device", params={"user_code": code["user_code"]})
        await client.post("/api/auth/device/approve", json={"userCode": code["user_code"]})
        tokens = await poll(
            client, device_code=code["device_code"], client_id=client_id, resource=RESOURCE
        )
        assert tokens.status_code == 200, tokens.text
        refreshed = await client.post(
            "/api/auth/oauth2/token",
            data={
                "grant_type": "refresh_token",
                "client_id": client_id,
                "refresh_token": tokens.json()["refresh_token"],
                "resource": OTHER_RESOURCE,
            },
            headers=FORM,
        )
        assert refreshed.status_code == 200, refreshed.text


# --- 906c32f4b dynamic registration keeps the supported grants ----------------------------

JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"


async def test_dcr_drops_unsupported_grants_and_returns_the_kept_ones():
    auth = clients_auth()
    async with make_test_client(auth) as client:
        await sign_up(client)
        res = await register(
            client,
            redirect_uris=[RP],
            grant_types=["authorization_code", "refresh_token", JWT_BEARER],
            response_types=["code"],
        )
        assert res.status_code == 201, res.text
        assert res.json()["grant_types"] == ["authorization_code", "refresh_token"]
        assert res.json()["response_types"] == ["code"]
        # Admin creation stays strict.
        strict = await client.post(
            "/api/auth/oauth2/create-client",
            json={"redirect_uris": [RP], "grant_types": ["authorization_code", JWT_BEARER]},
        )
        assert strict.status_code == 400
        assert strict.json()["error_description"] == f"unsupported grant_type {JWT_BEARER}"


async def test_dcr_drops_code_with_a_dropped_authorization_code_grant():
    auth = clients_auth(grant_types=["client_credentials"])
    async with make_test_client(auth) as client:
        await sign_up(client)
        res = await register(
            client,
            grant_types=["authorization_code", "client_credentials"],
            response_types=["code"],
        )
        assert res.status_code == 201, res.text
        assert res.json()["grant_types"] == ["client_credentials"]
        assert not res.json().get("response_types")

    # Anonymous registration is judged on the kept grants.
    auth = clients_auth(allow_unauthenticated_client_registration=True)
    async with make_test_client(auth) as client:
        res = await register(
            client, redirect_uris=[RP], grant_types=["authorization_code", JWT_BEARER]
        )
        assert res.status_code == 201, res.text


# --- 8f3da46ae unknown client at the token endpoint is invalid_client ----------------------


@pytest.mark.parametrize(
    "form",
    [
        {"grant_type": "authorization_code", "code": "nope", "redirect_uri": "https://x.test/cb"},
        {"grant_type": "refresh_token", "refresh_token": "nope"},
        {"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "device_code": "nope"},
    ],
)
async def test_unknown_client_is_invalid_client_before_the_grant_lookup(form):
    from test_oauth_provider_device import device_auth

    auth = device_auth()
    async with make_test_client(auth) as client:
        res = await client.post(
            "/api/auth/oauth2/token",
            data={**form, "client_id": "gone", "client_secret": "s"},
        )
    assert res.status_code == 400, res.text  # client_secret_post: no challenge
    assert res.json() == {"error": "invalid_client", "error_description": "client not found"}


# --- a3f50d064 / 79d61b0fb http on private networks ---------------------------------------

LAN = "http://192.168.1.50:8000/cb"
INSECURE = "Redirect URI must use HTTPS (HTTP allowed only for loopback hosts)"


def _lan_only(seen=None):
    def allow(url):
        if seen is not None:
            seen.append(url)
        return url.hostname == "192.168.1.50"

    return allow


async def test_http_issuer_on_a_private_network_is_kept_as_configured():
    from better_auth.plugins_ext.jwt import JWTPlugin
    from better_auth.plugins_ext.oauth_provider import OAuthProviderPlugin
    from conftest import make_auth

    auth = make_auth(
        base_url="http://auth.internal:3000", plugins=[JWTPlugin(), OAuthProviderPlugin()]
    )
    async with make_test_client(auth) as client:
        doc = (await client.get("/api/auth/.well-known/oauth-authorization-server")).json()
    assert doc["issuer"] == "http://auth.internal:3000/api/auth"


async def test_allow_insecure_redirect_uri_admits_http_on_a_private_network():
    seen = []
    auth = clients_auth(allow_insecure_redirect_uri=_lan_only(seen))
    async with make_test_client(auth) as client:
        await sign_up(client)
        res = await register(client, redirect_uris=[LAN], post_logout_redirect_uris=[LAN])
        assert res.status_code == 201, res.text
        assert seen and seen[0].hostname == "192.168.1.50"
        native = await register(
            client, redirect_uris=["http://192.168.1.50/app"], application_type="native"
        )
        assert native.status_code == 201, native.text
        # Loopback keeps the exact-host rule.
        loop = await register(client, redirect_uris=["http://127.1/cb"], application_type="native")
        assert loop.json()["error"] == "invalid_redirect_uri"
        other = await register(client, redirect_uris=["http://10.0.0.9/cb"])
        assert other.json()["error"] == "invalid_redirect_uri"


async def test_post_logout_redirect_uri_errors_are_invalid_redirect_uri():
    auth = clients_auth()
    async with make_test_client(auth) as client:
        await sign_up(client)
        res = await register(client, redirect_uris=[RP], post_logout_redirect_uris=[LAN])
        assert res.status_code == 400
        assert res.json() == {
            "error": "invalid_redirect_uri",
            "error_description": f"{INSECURE}: {LAN}",
        }
        cred = "https://u:p@rp.example.com/out"
        res = await register(client, redirect_uris=[RP], post_logout_redirect_uris=[cred])
        assert res.json() == {
            "error": "invalid_redirect_uri",
            "error_description": (
                f"post-logout redirect URI must be an absolute URI without credentials: {cred}"
            ),
        }


async def test_authorize_applies_the_transport_policy_and_exact_web_loopback_match():
    auth = provider_auth(
        allow_insecure_redirect_uri=lambda url: url.hostname in ("192.168.1.50", "localhost")
    )
    await seed_client(
        auth,
        scopes=["openid"],
        applicationType="web",
        redirectUris=[LAN, "http://localhost:3000/cb"],
    )
    async with make_client(auth) as client:
        assert loc_of(await client.get(authorize_url(redirect_uri=LAN, scope="openid"))).startswith(
            LOGIN
        )
        # A web client on loopback must match the registered port.
        loc = loc_of(
            await client.get(authorize_url(redirect_uri="http://localhost:4000/cb", scope="openid"))
        )
        assert "/error" in loc and "invalid_redirect" in loc
    auth = provider_auth()
    await seed_client(auth, scopes=["openid"], applicationType="web", redirectUris=[LAN])
    async with make_client(auth) as client:
        loc = loc_of(await client.get(authorize_url(redirect_uri=LAN, scope="openid")))
        assert "/error" in loc and "error=invalid_request" in loc


async def test_end_session_refuses_an_insecure_post_logout_redirect_uri():
    from urllib.parse import urlencode

    auth = provider_auth()
    async with make_client(auth) as client:
        res = await client.get(
            "/api/auth/oauth2/end-session?"
            + urlencode({"client_id": "client-1", "post_logout_redirect_uri": LAN})
        )
    assert res.status_code == 400
    assert res.json() == {"error": "invalid_request", "error_description": INSECURE}


# --- b0f795a0b an unprefixed client secret gets the standard invalid_client answer --------


async def test_unprefixed_secret_is_a_standard_invalid_client():
    from test_oauth_provider_core import basic, client_for, seed, token
    from test_oauth_provider_core import provider_auth as core_auth

    auth = core_auth(prefix={"clientSecret": "cs_"})
    await seed(auth, tokenEndpointAuthMethod="client_secret_basic")
    await seed(auth, client_id="post-client", tokenEndpointAuthMethod="client_secret_post")
    async with client_for(auth) as c:
        res = await token(
            c,
            {"authorization": basic("client-1", "cs-secret-value")},
            grant_type="client_credentials",
        )
        assert res.status_code == 401
        assert res.headers["www-authenticate"].startswith("Basic")
        assert res.json() == {
            "error": "invalid_client",
            "error_description": "invalid client_secret",
        }
        res = await token(
            c,
            grant_type="client_credentials",
            client_id="post-client",
            client_secret="cs-secret-value",
        )
        assert res.status_code == 400
        assert "www-authenticate" not in res.headers


# --- 139302823 / ad07edda1 / d04ea262d / f62411e87 401 challenges -------------------------

BASIC = 'Basic realm="oauth"'


def _assert_challenge(res, challenge):
    assert res.status_code == 401, res.text
    assert res.headers["www-authenticate"] == challenge
    assert res.headers["access-control-expose-headers"] == "WWW-Authenticate"


async def test_client_authentication_401s_carry_an_exposed_basic_realm_challenge():
    from test_oauth_provider_core import (
        ASSERTION_TYPE,
        _assertion,
        _pk_setup,
        basic,
        client_for,
        token,
    )
    from test_oauth_provider_core import provider_auth as core_auth

    auth = core_auth()
    async with client_for(auth) as c:
        res = await token(
            c, {"authorization": basic("nobody", "x")}, grant_type="client_credentials"
        )
        _assert_challenge(res, BASIC)
        res = await token(c, {"authorization": "Basic %%%"}, grant_type="client_credentials")
        _assert_challenge(res, BASIC)
        for path in ("/api/auth/oauth2/revoke", "/api/auth/oauth2/introspect"):
            res = await c.post(path, data={"token": "x"})
            _assert_challenge(res, BASIC)
            assert res.json() == {
                "error": "invalid_client",
                "error_description": "missing required credentials",
            }
    auth, _ = await _pk_setup()
    from test_oauth_provider_core import _ec_keypair

    other, _ = _ec_keypair()
    async with client_for(auth) as c:
        res = await token(
            c,
            grant_type="client_credentials",
            client_assertion_type=ASSERTION_TYPE,
            client_assertion=_assertion(other),
        )
        _assert_challenge(res, BASIC)


async def test_registration_and_invalid_token_challenges_are_exposed():
    auth = clients_auth()
    async with make_test_client(auth) as client:
        res = await register(client, redirect_uris=[RP])
        _assert_challenge(res, "Bearer")
        res = await register(client, headers={"authorization": "Bearer t"}, redirect_uris=[RP])
        assert res.headers["access-control-expose-headers"] == "WWW-Authenticate"


async def test_every_userinfo_401_carries_a_challenge():
    from test_oauth_provider_dpop_tokens import TOKEN_URL as DPOP_TOKEN_URL
    from test_oauth_provider_dpop_tokens import USERINFO_URL, Key, code_form, post_token
    from test_oauth_provider_token import make_client as token_client
    from test_oauth_provider_token import provider_auth as token_auth
    from test_oauth_provider_token import seed

    algs = 'algs="EdDSA ES256 ES512 PS256 RS256"'
    auth = token_auth()
    await seed(auth)
    async with token_client(auth) as c:
        res = await c.get(USERINFO_URL)
        _assert_challenge(res, f"Bearer, DPoP {algs}")
        assert res.json()["error"] == "invalid_request"
        res = await c.get(USERINFO_URL, headers={"authorization": "Bearer nope"})
        assert res.status_code == 401
        assert res.headers["www-authenticate"].startswith('Bearer error="invalid_token"')
        assert res.headers["access-control-expose-headers"] == "WWW-Authenticate"
        res = await c.get(USERINFO_URL, headers={"authorization": "DPoP nope"})
        assert res.status_code == 401
        assert res.headers["www-authenticate"].startswith('DPoP error="invalid_token"')
        assert res.headers["www-authenticate"].endswith(algs)

        await sign_up(c)
        key = Key()
        form = await code_form(c)
        access = (await post_token(c, form, await key.proof("POST", DPOP_TOKEN_URL))).json()[
            "access_token"
        ]
        res = await c.get(USERINFO_URL, headers={"authorization": f"Bearer {access}"})
        assert res.status_code == 401
        assert res.headers["www-authenticate"] == (
            'DPoP error="invalid_token", error_description="DPoP-bound access token requires '
            f'the DPoP authorization scheme", {algs}'
        )


# --- be0d01c8c / dd04a8838 / dc7e2c3a6 discovery metadata ---------------------------------

AS_METADATA = "/api/auth/.well-known/oauth-authorization-server"


async def _discovery(**options):
    from better_auth.plugins_ext.jwt import JWTPlugin
    from better_auth.plugins_ext.oauth_provider import OAuthProviderPlugin
    from conftest import make_auth

    provider = OAuthProviderPlugin(**options)
    auth = make_auth(base_url="https://auth.example.com", plugins=[JWTPlugin(), provider])
    return auth, provider


async def test_two_extensions_setting_one_discovery_key_warn(caplog):
    auth, provider = await _discovery()
    provider.extension_metadata.extend(
        [lambda _a: {"x_feature": "first"}, lambda _a: {"x_feature": "second", "issuer": "z"}]
    )
    async with make_test_client(auth) as client:
        caplog.clear()
        doc = (await client.get(AS_METADATA)).json()
    assert doc["x_feature"] == "first"
    warnings = [r.getMessage() for r in caplog.records if "x_feature" in r.getMessage()]
    assert warnings == [
        # The openid scope makes this route serve the OIDC document (TS oauth.ts:343).
        'oauth-provider: two extensions contributed the discovery metadata key "x_feature" to '
        "openid-configuration; keeping the first-registered value."
    ]
    assert not [r for r in caplog.records if '"issuer"' in r.getMessage()]


async def test_advertised_token_endpoint_auth_methods_override_the_derived_list():
    auth, _ = await _discovery(
        advertised_metadata={"token_endpoint_auth_methods_supported": ["none", "private_key_jwt"]}
    )
    async with make_test_client(auth) as client:
        doc = (await client.get(AS_METADATA)).json()
    assert doc["token_endpoint_auth_methods_supported"] == ["none", "private_key_jwt"]
    assert doc["revocation_endpoint_auth_methods_supported"] == [
        "none",
        "client_secret_basic",
        "client_secret_post",
        "private_key_jwt",
    ]
    assert "none" not in doc["introspection_endpoint_auth_methods_supported"]


async def test_revocation_advertises_none_with_public_clients():
    auth, _ = await _discovery(
        allow_dynamic_client_registration=True, allow_unauthenticated_client_registration=True
    )
    async with make_test_client(auth) as client:
        doc = (await client.get(AS_METADATA)).json()
    assert doc["revocation_endpoint_auth_methods_supported"][0] == "none"
    assert "none" not in doc["introspection_endpoint_auth_methods_supported"]


@pytest.mark.parametrize(
    ("methods", "message"),
    [
        (
            [],
            "advertisedMetadata.token_endpoint_auth_methods_supported cannot be empty. "
            "Omit it to use the derived list.",
        ),
        (
            ["none", "none"],
            "advertisedMetadata.token_endpoint_auth_methods_supported lists none more than once",
        ),
        (
            ["tls_client_auth"],
            "advertisedMetadata.token_endpoint_auth_methods_supported tls_client_auth is not a "
            "supported token endpoint auth method",
        ),
    ],
)
def test_advertised_token_endpoint_auth_methods_are_checked(methods, message):
    from better_auth.plugins_ext.oauth_provider import OAuthProviderPlugin

    with pytest.raises(ValueError, match="^" + message.replace(".", r"\.") + "$"):
        OAuthProviderPlugin(advertised_metadata={"token_endpoint_auth_methods_supported": methods})


# --- 75c0821fa DPoP proofs recorded in secondary storage ----------------------------------


async def test_dpop_proofs_are_recorded_in_secondary_storage():
    from test_oauth_provider_dpop_tokens import TOKEN_URL as DPOP_TOKEN_URL
    from test_oauth_provider_dpop_tokens import USERINFO_URL, Key, code_form, post_token
    from test_oauth_provider_token import CONSENT, LOGIN, ORIGIN, seed
    from test_oauth_provider_token import make_client as token_client

    from better_auth.plugins_ext.jwt import JWTPlugin
    from better_auth.plugins_ext.oauth_provider import OAuthProviderPlugin
    from better_auth.secondary_storage import MemorySecondaryStorage
    from conftest import make_auth

    storage = MemorySecondaryStorage()
    auth = make_auth(
        base_url=ORIGIN,
        secondary_storage=storage,
        plugins=[JWTPlugin(), OAuthProviderPlugin(login_page=LOGIN, consent_page=CONSENT)],
    )
    await seed(auth)
    key = Key()
    async with token_client(auth) as c:
        await sign_up(c)
        form = await code_form(c)
        res = await post_token(c, form, await key.proof("POST", DPOP_TOKEN_URL))
        assert res.status_code == 200, res.text
        access = res.json()["access_token"]
        headers = {
            "authorization": f"DPoP {access}",
            "dpop": await key.proof("GET", USERINFO_URL, access),
        }
        assert (await c.get(USERINFO_URL, headers=headers)).status_code == 200
        replay = await c.get(USERINFO_URL, headers=headers)
    assert replay.status_code == 401
    assert replay.json()["error"] == "invalid_dpop_proof"
    assert len([k for k in storage._store if k.startswith("dpop-proof:")]) == 2


# --- f2428340b assertion_clock_tolerance ---------------------------------------------------


@pytest.mark.parametrize(
    ("tolerance", "skew", "ok"),
    [
        (None, -10, False),  # expired 5 s ago, no tolerance
        (30, -10, True),
        (30, -40, False),
        (600, -50, True),  # capped at 60
        (600, -70, False),
        (-5, -10, False),  # negative is 0
    ],
)
async def test_assertion_clock_tolerance(tolerance, skew, ok):
    import time

    from test_oauth_provider_core import (
        ASSERTION_TYPE,
        PKMemoryAdapter,
        _assertion,
        _pk_setup,
        client_for,
        token,
    )

    options = {} if tolerance is None else {"assertion_clock_tolerance": tolerance}
    auth, key = await _pk_setup(adapter=PKMemoryAdapter(), **options)
    now = int(time.time())
    # A client clock |skew| s behind: iat and exp both look old here.
    assertion = _assertion(key, iat=now + skew, exp=now + skew + 5, nbf=now + skew)
    async with client_for(auth) as c:
        res = await token(
            c,
            grant_type="client_credentials",
            client_assertion_type=ASSERTION_TYPE,
            client_assertion=assertion,
        )
    assert (res.status_code == 200) is ok, res.text
    if ok:
        row = (await auth.adapter.find_many("oauthClientAssertion", []))[0]
        expected = now + skew + 5 + min(max(tolerance, 0), 60)
        assert abs(row["expiresAt"].timestamp() - expected) <= 1


async def test_assertion_clock_tolerance_admits_a_client_clock_running_ahead():
    import time

    from test_oauth_provider_core import (
        ASSERTION_TYPE,
        PKMemoryAdapter,
        _assertion,
        _pk_setup,
        client_for,
        token,
    )

    auth, key = await _pk_setup(adapter=PKMemoryAdapter(), assertion_clock_tolerance=20)
    now = int(time.time())
    assertion = _assertion(key, iat=now + 15, nbf=now + 15, exp=now + 300 + 15)
    async with client_for(auth) as c:
        res = await token(
            c,
            grant_type="client_credentials",
            client_assertion_type=ASSERTION_TYPE,
            client_assertion=assertion,
        )
    assert res.status_code == 200, res.text


# --- b9369e5c4 a refresh token the format rejects is unknown ------------------------------


def _rejecting_format(error):
    def decrypt(_token):
        raise error

    return {"encrypt": lambda token, _session_id=None: token, "decrypt": decrypt}


async def test_a_refresh_token_the_format_rejects_reads_as_unknown():
    import jwt as pyjwt
    from test_oauth_provider_token import SECRET, introspect, seed
    from test_oauth_provider_token import make_client as token_client
    from test_oauth_provider_token import provider_auth as token_auth

    auth = token_auth(format_refresh_token=_rejecting_format(pyjwt.InvalidTokenError("bad")))
    await seed(auth)
    creds = {"client_id": "client-1", "client_secret": SECRET}
    async with token_client(auth) as c:
        res = await introspect(c, token="not-a-token", **creds)
        assert res.status_code == 200
        assert res.json() == {"active": False}
        res = await c.post(
            "/api/auth/oauth2/revoke",
            data={"token": "not-a-token", "token_type_hint": "refresh_token", **creds},
        )
        assert res.status_code == 200


async def test_a_decoder_failure_is_still_a_server_error():
    import jwt as pyjwt
    from test_oauth_provider_token import SECRET, introspect, seed
    from test_oauth_provider_token import make_client as token_client
    from test_oauth_provider_token import provider_auth as token_auth

    for error in (RuntimeError("kms down"), pyjwt.PyJWKClientError("jwks timeout")):
        auth = token_auth(format_refresh_token=_rejecting_format(error))
        await seed(auth)
        async with token_client(auth) as c:
            res = await introspect(c, token="x", client_id="client-1", client_secret=SECRET)
            assert res.status_code == 500


# --- 7db8d0b56 / ddec4d7c4 shared jwks_uri fetches -----------------------------------------

JWKS_URI = "https://rp.example.com/jwks"


@pytest.fixture
def jwks_module(monkeypatch):
    from better_auth.plugins_ext.oauth_provider import client_assertion as ca

    monkeypatch.setattr(ca, "_jwks_cache", {})
    monkeypatch.setattr(ca, "_jwks_fetches", {})
    return ca


def _fake_fetcher(monkeypatch, ca, results):
    """Each call takes the next (gate, outcome); an Exception outcome is raised."""
    import asyncio

    calls = []

    async def fetch(uri):
        index = len(calls)
        calls.append(uri)
        gate, outcome = results[index]
        if gate is not None:
            await gate.wait()
        await asyncio.sleep(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(ca, "_fetch_jwks_from_uri", fetch)
    return calls


async def test_concurrent_callers_share_one_jwks_fetch(monkeypatch, jwks_module):
    import asyncio

    ca = jwks_module
    gate = asyncio.Event()
    calls = _fake_fetcher(monkeypatch, ca, [(gate, {"keys": ["a"]})])
    tasks = [asyncio.ensure_future(ca._load_jwks("k", JWKS_URI)) for _ in range(3)]
    await asyncio.sleep(0)
    gate.set()
    assert await asyncio.gather(*tasks) == [{"keys": ["a"]}] * 3
    assert len(calls) == 1
    assert ca._jwks_fetches == {}


async def test_a_joined_failure_gets_its_own_fetch(monkeypatch, jwks_module):
    import asyncio

    ca = jwks_module
    gate = asyncio.Event()
    calls = _fake_fetcher(monkeypatch, ca, [(gate, RuntimeError("down")), (None, {"keys": ["b"]})])
    starter = asyncio.ensure_future(ca._load_jwks("k", JWKS_URI))
    await asyncio.sleep(0)
    joiner = asyncio.ensure_future(ca._load_jwks("k", JWKS_URI))
    await asyncio.sleep(0)
    gate.set()
    with pytest.raises(RuntimeError):
        await starter
    assert await joiner == {"keys": ["b"]}
    assert len(calls) == 2


async def test_the_newest_fetch_wins_and_older_ones_answer_with_it(monkeypatch, jwks_module):
    import asyncio

    ca = jwks_module
    old_gate = asyncio.Event()
    _fake_fetcher(monkeypatch, ca, [(old_gate, {"keys": ["old"]}), (None, {"keys": ["new"]})])
    older = asyncio.ensure_future(ca._load_jwks("k", JWKS_URI))
    await asyncio.sleep(0)
    newer = await ca._load_jwks("k", JWKS_URI, lambda _f: False)  # a refetch that cannot join
    old_gate.set()
    assert newer == {"keys": ["new"]}
    assert await older == {"keys": ["new"]}
    assert ca._jwks_cache["k"][0] == {"keys": ["new"]}


async def test_a_refetch_joins_only_a_fetch_started_after_the_request(monkeypatch, jwks_module):
    import asyncio

    ca = jwks_module
    gate = asyncio.Event()
    calls = _fake_fetcher(monkeypatch, ca, [(gate, {"keys": ["pre"]}), (None, {"keys": ["post"]})])
    early = asyncio.ensure_future(ca._load_jwks("k", JWKS_URI))
    await asyncio.sleep(0)
    requested = ca._peek_sequence()
    client = {"jwksUri": JWKS_URI}
    monkeypatch.setattr(ca, "_cache_key", lambda _c: "k")
    refreshed = await ca._refetch_client_jwks(client, requested)
    gate.set()
    await early
    assert refreshed == {"keys": ["post"]}
    assert len(calls) == 2


def test_the_jwks_cache_evicts_the_least_recently_used_set(monkeypatch, jwks_module):
    ca = jwks_module
    monkeypatch.setattr(ca, "_JWKS_CACHE_MAX_ENTRIES", 2)
    ca._cache_set("a", {"keys": ["a"]}, 0, 0)
    ca._cache_set("b", {"keys": ["b"]}, 0, 1)
    ca._cache_read("a")
    ca._cache_set("c", {"keys": ["c"]}, 0, 2)
    assert list(ca._jwks_cache) == ["a", "c"]


async def test_a_failed_refresh_serves_the_set_a_concurrent_refresh_stored(
    monkeypatch, jwks_module
):
    import asyncio
    import time

    ca = jwks_module
    key = ca._cache_key({"jwksUri": JWKS_URI})
    ca._cache_set(key, {"keys": ["expired"]}, time.time() - 3 * ca._JWKS_CACHE_TTL_S, 0)

    async def no_ssrf(_ctx, _uri):
        return None

    monkeypatch.setattr(ca, "_validate_jwks_uri", no_ssrf)

    async def failing_load(cache_key, _uri, *_):
        await asyncio.sleep(0)
        ca._cache_set(cache_key, {"keys": ["fresh"]}, time.time(), 5)  # stored meanwhile
        raise RuntimeError("down")

    monkeypatch.setattr(ca, "_load_jwks", failing_load)
    assert await ca._fetch_client_jwks(None, {"jwksUri": JWKS_URI}) == {"keys": ["fresh"]}


# --- 929e29f89 a signed query survives one URL decode -------------------------------------


def _signed_query_with_plus():
    import time
    from urllib.parse import parse_qsl

    from better_auth.plugins_ext.oauth_provider.utils import sign_oauth_query

    for n in range(200):
        query = sign_oauth_query(
            [("client_id", f"c{n}")],
            "s3cret",
            exp=int(time.time()) + 60,
            issued_at_ms=int(time.time() * 1000),
        )
        sig = dict(parse_qsl(query))["sig"]
        if "+" in sig and "/" in sig:
            return query, sig
    raise AssertionError("no signature with + and / found")


@pytest.mark.parametrize("form", ["decoded", "base64url"])
def test_signed_query_sig_matches_after_one_decode_or_in_base64url(form):
    from urllib.parse import quote, unquote_plus

    from better_auth.plugins_ext.oauth_provider.utils import verify_oauth_query_params

    query, sig = _signed_query_with_plus()
    assert verify_oauth_query_params(query, "s3cret")
    encoded_sig = quote(sig, safe="")
    if form == "decoded":
        # A proxy decoded the query once: "+" now reads as a space.
        tampered = query.replace(encoded_sig, quote(unquote_plus(sig), safe=""))
    else:
        tampered = query.replace(encoded_sig, sig.rstrip("=").replace("+", "-").replace("/", "_"))
    assert tampered != query
    assert verify_oauth_query_params(tampered, "s3cret")
    assert not verify_oauth_query_params(tampered.replace("c", "d", 1), "s3cret")


# --- 0c6305e21 id_token_hint with a trailing-slash issuer ----------------------------------


@pytest.mark.parametrize(("iss_suffix", "ok"), [("", True), ("/", True), ("/x", False)])
async def test_id_token_hint_accepts_the_configured_trailing_slash_issuer(iss_suffix, ok):
    from test_oauth_provider_logout import (
        BASE,
        END_SESSION,
        HTML,
        claims,
        issue,
        seed,
        session_exists,
    )
    from test_oauth_provider_logout import CONSENT as L_CONSENT
    from test_oauth_provider_logout import LOGIN as L_LOGIN
    from test_oauth_provider_logout import ORIGIN as L_ORIGIN
    from test_oauth_provider_logout import make_client as logout_client

    from better_auth.plugins_ext.jwt import JWTPlugin
    from better_auth.plugins_ext.oauth_provider import OAuthProviderPlugin
    from conftest import make_auth

    jwt_plugin = JWTPlugin(issuer=f"{BASE}/")
    auth = make_auth(
        base_url=L_ORIGIN,
        plugins=[jwt_plugin, OAuthProviderPlugin(login_page=L_LOGIN, consent_page=L_CONSENT)],
    )
    await seed(auth)
    async with logout_client(auth) as c:
        await sign_up(c)
        payload = claims((await issue(c))["id_token"])
        hint = await jwt_plugin.sign_jwt(payload={**payload, "iss": f"{BASE}{iss_suffix}"})
        res = await c.get(END_SESSION, params={"id_token_hint": hint}, headers=HTML)
        assert res.status_code == 200
    assert (not await session_exists(auth, payload["sid"])) is ok


async def test_a_hung_jwks_fetch_is_cancelled_at_the_deadline(monkeypatch, jwks_module):
    """Review: a timed-out waiter must not leave the shared fetch (and its socket) running."""
    import asyncio

    ca = jwks_module
    monkeypatch.setattr(ca, "_JWKS_FETCH_TIMEOUT_S", 0.05)
    cancelled = []

    async def hang(_uri):
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            cancelled.append(True)
            raise

    monkeypatch.setattr(ca, "_fetch_jwks_from_uri", hang)
    with pytest.raises(asyncio.TimeoutError):  # builtin TimeoutError only from 3.11
        await ca._load_jwks("k", JWKS_URI)
    await asyncio.sleep(0.01)
    assert cancelled
    assert ca._jwks_fetches == {}


# --- 260b86979 a client_credentials token keeps the client id as sub ----------------------


async def test_introspected_client_credentials_sub_is_the_client_id():
    from test_oauth_provider_token import PAIRWISE, RESOURCE, SECRET, introspect, seed, unverified
    from test_oauth_provider_token import make_client as token_client
    from test_oauth_provider_token import provider_auth as token_auth

    auth = token_auth(pairwise_secret=PAIRWISE, valid_audiences=[RESOURCE])
    await seed(
        auth, subjectType="pairwise", clientCredentialsScopes=["read:posts"], scopes=["read:posts"]
    )
    creds = {"client_id": "client-1", "client_secret": SECRET}
    async with token_client(auth) as c:
        res = await c.post(
            "/api/auth/oauth2/token",
            data={"grant_type": "client_credentials", "resource": RESOURCE, **creds},
        )
        assert unverified(res.json()["access_token"])["sub"] == "client-1"
        assert res.status_code == 200, res.text
        body = (await introspect(c, token=res.json()["access_token"], **creds)).json()
    assert body["active"] is True
    assert body["sub"] == "client-1"


# --- 3a7e13c5e require_openid -------------------------------------------------------------


@pytest.mark.parametrize("scope", ["profile", None])
async def test_require_openid_refuses_an_authorize_request_without_openid(scope):
    from urllib.parse import parse_qs, urlsplit

    auth = provider_auth(require_openid=True)
    await seed_client(auth)
    async with make_client(auth) as client:
        await sign_up(client)
        loc = loc_of(await client.get(authorize_url(scope=scope, state="s1")))
        assert loc.startswith("https://app.example.com/cb?")
        query = parse_qs(urlsplit(loc).query)
        assert query["error"] == ["invalid_scope"]
        assert query["error_description"] == ["the openid scope is required"]
        assert query["state"] == ["s1"]
        ok = loc_of(await client.get(authorize_url(scope="openid profile")))
        assert "error=" not in ok


def test_require_openid_needs_openid_in_scopes():
    from better_auth.plugins_ext.oauth_provider import OAuthProviderPlugin

    with pytest.raises(ValueError, match=r"^requireOpenId requires openid in scopes$"):
        OAuthProviderPlugin(require_openid=True, scopes=["profile"])


# --- c39714b75 missing redirect_uri --------------------------------------------------------


async def test_a_missing_redirect_uri_says_so():
    auth = provider_auth()
    await seed_client(auth)
    async with make_client(auth) as client:
        await sign_up(client)
        loc = loc_of(await client.get(authorize_url(redirect_uri=None, scope="openid")))
        assert "error=invalid_redirect" in loc
        assert "error_description=redirect_uri+is+required" in loc
        loc = loc_of(
            await client.get(authorize_url(redirect_uri="https://x.example/cb", scope="openid"))
        )
        assert "error_description=invalid+redirect+uri" in loc


# --- 054ac0ed9 confirmed logouts may redirect ----------------------------------------------


async def test_logout_confirmation_page_csp_has_no_form_action():
    from test_oauth_provider_logout import END_SESSION, HTML
    from test_oauth_provider_logout import make_client as logout_client
    from test_oauth_provider_logout import provider_auth as logout_auth

    auth = logout_auth()
    async with logout_client(auth) as c:
        await sign_up(c)
        res = await c.get(END_SESSION, headers=HTML)
    assert "Confirm logout" in res.text
    assert res.headers["content-security-policy"] == (
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    )


# --- c87030213 a client_id outside the RFC 6749 charset is unknown ---------------------------


@pytest.mark.parametrize("client_id", ["bad\x00id", "caf\u00e9", "tab\tid", ""])
async def test_client_id_outside_vschar_is_unknown_without_a_lookup(client_id):
    from better_auth.plugins_ext.oauth_provider.client_crud import get_client

    auth = provider_auth()
    looked_up = []
    original = auth.adapter.find_one

    async def spy(model, where, *args, **kwargs):
        looked_up.append(model)
        return await original(model, where, *args, **kwargs)

    auth.adapter.find_one = spy  # type: ignore[method-assign]

    class _Ctx:
        adapter = auth.adapter

    ctx: Any = _Ctx()
    assert await get_client(ctx, None, client_id) is None
    assert looked_up == []


async def test_a_token_request_with_a_control_character_client_id_is_invalid_client():
    from test_oauth_provider_token import make_client as token_client
    from test_oauth_provider_token import provider_auth as token_auth

    auth = token_auth()
    async with token_client(auth) as c:
        res = await c.post(
            "/api/auth/oauth2/token",
            data={"grant_type": "client_credentials", "client_id": "a\x00b", "client_secret": "x"},
        )
    assert res.status_code == 400
    assert res.json() == {"error": "invalid_client", "error_description": "client not found"}


# --- 850032813 signed_query_expires_in -----------------------------------------------------


@pytest.mark.parametrize(
    ("options", "window"),
    [({}, 600), ({"code_expires_in": 120}, 120), ({"signed_query_expires_in": 30}, 30)],
)
async def test_signed_query_expires_in(options, window):
    import time
    from urllib.parse import parse_qs, urlsplit

    auth = provider_auth(**options)
    await seed_client(auth)
    async with make_client(auth) as client:
        before = int(time.time())
        loc = loc_of(await client.get(authorize_url(scope="openid")))
    exp = int(parse_qs(urlsplit(loc).query)["exp"][0])
    assert before + window <= exp <= before + window + 1


# --- 1e05684af unique violations detected by error type, not message words -----------------


class _DriverError(Exception):
    def __init__(self, message, **attrs):
        super().__init__(message)
        for name, value in attrs.items():
            setattr(self, name, value)


class _OrmError(Exception):
    """An ORM wrapper (SQLAlchemy IntegrityError style): driver error in ``orig``."""

    def __init__(self, message, orig):
        super().__init__(message)
        self.orig = orig


def _raise_on_create(a, model, error):
    original = a.auth.adapter.create

    async def create(m, data, *args, **kwargs):
        if m == model:
            raise error
        return await original(m, data, *args, **kwargs)

    a.auth.adapter.create = create


def _wrapped(error):
    wrapper = RuntimeError("(insert failed) [parameters: ...]")
    wrapper.__cause__ = error
    return wrapper


@pytest.mark.parametrize(
    "error",
    [
        _wrapped(_DriverError("boom", pgcode="23505")),
        _OrmError("insert failed", _DriverError("x", sqlstate="23505")),
        _DriverError("UNIQUE constraint failed: oauthResource.identifier"),
        _DriverError("dup", errno=1062),
    ],
)
async def test_resource_create_detects_wrapped_unique_violations(error):
    from test_oauth_provider_resources_admin import admin, assert_oauth_error

    a = await admin()
    await a.seed_client("c1")
    await a.auth.adapter.create("oauthResource", {"identifier": "https://api.example.com/l"})
    _raise_on_create(a, "oauthResource", error)
    response = await a.create({"identifier": "https://api.example.com/w"})
    assert_oauth_error(
        response, 400, "invalid_request", "resource https://api.example.com/w already exists"
    )
    _raise_on_create(a, "oauthClientResource", error)
    assert await a.link("https://api.example.com/l", "c1") == {
        "linked": True,
        "alreadyLinked": True,
    }


async def test_a_non_unique_error_echoing_duplicate_is_not_a_duplicate():
    from test_oauth_provider_resources_admin import admin

    a = await admin()
    # A not-null failure whose message echoes user input containing "duplicate".
    _raise_on_create(a, "oauthResource", _DriverError("null in duplicate-name", pgcode="23502"))
    with pytest.raises(_DriverError):
        await a.create({"identifier": "https://api.example.com/duplicate"})


# --- bde96d18d a vetoed authorization code is never handed out ------------------------------


async def test_a_vetoed_authorization_code_redirects_with_server_error():
    from urllib.parse import parse_qs, urlsplit

    from test_oauth_provider_authorize import CONSENT, ORIGIN

    from better_auth.plugins_ext.jwt import JWTPlugin
    from better_auth.plugins_ext.oauth_provider import OAuthProviderPlugin
    from conftest import make_auth

    async def veto(verification, ctx=None):
        return not str(verification.get("value", "")).startswith('{"type":"authorization_code"')

    auth = make_auth(
        base_url=ORIGIN,
        plugins=[JWTPlugin(), OAuthProviderPlugin(login_page=LOGIN, consent_page=CONSENT)],
        database_hooks={"verification": {"create": {"before": veto}}},
    )
    await seed_client(auth, skipConsent=True)
    async with make_client(auth) as client:
        await sign_up(client)
        loc = loc_of(await client.get(authorize_url(scope="openid", state="s1")))
    assert loc.startswith("https://app.example.com/cb?")
    query = parse_qs(urlsplit(loc).query)
    assert "code" not in query
    assert query["error"] == ["server_error"]
    assert query["error_description"] == ["unable to issue an authorization code"]
    assert query["state"] == ["s1"]


# --- 50f724040 resume the authorization after an OIDC SSO sign-in ---------------------------


async def test_authorization_resumes_after_an_oidc_sso_sign_in():
    from urllib.parse import parse_qs, urlsplit

    from test_sso_callback import (
        IDP,
        _rsa_jwks_and_signer,
        callback,
        id_token_claims,
        idp_http,
        seed_provider,
    )

    from better_auth.plugins_ext.jwt import JWTPlugin
    from better_auth.plugins_ext.oauth_provider import OAuthProviderPlugin
    from better_auth.plugins_ext.sso import SSOPlugin
    from conftest import make_auth

    jwks, sign = _rsa_jwks_and_signer()
    auth = make_auth(
        plugins=[
            SSOPlugin(),
            JWTPlugin(),
            OAuthProviderPlugin(login_page="https://app.example.com/login", consent_page="/c"),
        ],
        trusted_origins=[IDP],
        http_client=idp_http(jwks, sign(id_token_claims())),
    )
    await seed_provider(auth)
    await seed_client(auth, clientId="rp-1", skipConsent=True)
    async with make_test_client(auth) as client:
        login = loc_of(await client.get(authorize_url(client_id="rp-1", scope="openid", state="s")))
        signed = urlsplit(login).query
        res = await client.post(
            "/api/auth/sign-in/sso",
            json={"providerId": "corp", "callbackURL": "/dash", "oauth_query": signed},
        )
        assert res.status_code == 200, res.text
        state = parse_qs(urlsplit(res.json()["url"]).query)["state"][0]
        done = await callback(client, auth, state=state)
    # The test client sends no navigation headers, so the resume answers as JSON.
    assert done.status_code == 200, done.text
    location = done.json()["url"]
    assert location.startswith("https://app.example.com/cb?")
    query = parse_qs(urlsplit(location).query)
    assert query["state"] == ["s"]
    assert "code" in query
