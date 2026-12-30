"""oauth-provider security fixes for 1.1.3, anchored to the upstream TS commits after v1.7.6.

Each block names the upstream sha it ports (some were reverted upstream by bb3d38dab and
are kept here because the hole is real in this port).
"""

from __future__ import annotations

from datetime import datetime, timezone

import jwt as pyjwt
from test_oauth_provider_device import approved_code, device_auth, poll, public_device_client
from test_oauth_provider_dpop_tokens import API, TOKEN_URL, Key, code_form, post_token
from test_oauth_provider_token import (
    CB,
    CONSENT,
    LOGIN,
    ORIGIN,
    SECRET,
    VERIFIER,
    get_code,
    introspect,
    make_client,
    provider_auth,
    seed,
    token,
    unverified,
)

from better_auth.adapters.base import Where
from better_auth.plugins_ext.jwt import JWTPlugin
from better_auth.plugins_ext.oauth_provider import OAuthProviderPlugin
from better_auth.secondary_storage import MemorySecondaryStorage
from conftest import make_auth, sign_up
from conftest import make_client as make_test_client

# --- b9c259b61: request checks run before the code is consumed ------------------------


async def test_wrong_code_verifier_leaves_the_code_for_a_retry():
    auth = provider_auth()
    await seed(auth)
    async with make_client(auth) as c:
        await sign_up(c)
        code = await get_code(c, scope="openid", verifier=VERIFIER)
        form = {
            "grant_type": "authorization_code",
            "client_id": "client-1",
            "client_secret": SECRET,
            "code": code,
            "redirect_uri": CB,
        }
        bad = await token(c, **form, code_verifier="wrong-" + "b" * 40)
        assert bad.json()["error_description"] == "code verification failed"
        res = await token(c, **form, code_verifier=VERIFIER)
        assert res.status_code == 200, res.text
        # still single use once redeemed
        again = await token(c, **form, code_verifier=VERIFIER)
        assert again.json() == {"error": "invalid_grant", "error_description": "invalid code"}


async def test_redirect_uri_and_resource_typos_leave_the_code_for_a_retry():
    auth = provider_auth()
    await seed(auth)
    async with make_client(auth) as c:
        await sign_up(c)
        form = await code_form(c)
        bad = await token(c, **{**form, "redirect_uri": "https://app.example.com/other"})
        assert bad.json()["error_description"] == "redirect_uri mismatch"
        res = await token(c, **form)
        assert res.status_code == 200, res.text

    auth = provider_auth(resources=[API], enforce_per_client_resources=False)
    await seed(auth)
    async with make_client(auth) as c:
        await sign_up(c)
        form = await code_form(c, resource=API)
        bad = await token(c, **form, resource="https://other.example.com")
        assert bad.json()["error"] == "invalid_target"
        res = await token(c, **form, resource=API)
        assert res.status_code == 200, res.text


async def test_rejected_dpop_proof_leaves_the_code_for_a_retry():
    auth = provider_auth()
    await seed(auth)
    key, other = Key(), Key()
    async with make_client(auth) as c:
        await sign_up(c)
        form = await code_form(c, dpop_jkt=await key.jkt())
        bad = await post_token(c, form, await other.proof("POST", TOKEN_URL))
        assert bad.json()["error"] == "invalid_dpop_proof"
        missing = await post_token(c, form)
        assert missing.json()["error"] == "invalid_dpop_proof"
        proof = await key.proof("POST", TOKEN_URL)
        res = await post_token(c, form, proof)
        assert res.status_code == 200, res.text
        assert res.json()["token_type"] == "DPoP"
        # the proof's jti is recorded once the code is consumed
        form2 = await code_form(c, dpop_jkt=await key.jkt())
        replay = await post_token(c, form2, proof)
        assert replay.json() == {
            "error": "invalid_dpop_proof",
            "error_description": "DPoP proof jti has already been used",
        }


async def test_expired_code_is_still_rejected():
    auth = provider_auth()
    await seed(auth)
    async with make_client(auth) as c:
        await sign_up(c)
        form = await code_form(c)
        await auth.adapter.update_many(
            "verification", [], {"expiresAt": datetime(2000, 1, 1, tzinfo=timezone.utc)}
        )
        res = await token(c, **form)
        assert res.json() == {"error": "invalid_grant", "error_description": "invalid code"}


async def test_rejected_dpop_proof_leaves_the_device_code_for_a_retry():
    auth = device_auth()
    device_url = "http://testserver/api/auth/oauth2/token"
    key = Key()
    async with make_test_client(auth) as c:
        await sign_up(c)
        client_id = await public_device_client(auth, c)
        device_code = await approved_code(c, client_id)
        bad = await key.proof("POST", "http://testserver/api/auth/oauth2/other")
        res = await poll(c, {"dpop": bad}, client_id=client_id, device_code=device_code)
        assert res.json()["error"] == "invalid_dpop_proof"
        # skip the polling interval rather than sleeping
        await auth.adapter.update_many("deviceCode", [], {"lastPolledAt": None})
        proof = await key.proof("POST", device_url)
        res = await poll(c, {"dpop": proof}, client_id=client_id, device_code=device_code)
        assert res.status_code == 200, res.text
        assert res.json()["token_type"] == "DPoP"
        assert not await auth.adapter.find_many("deviceCode", [Where("deviceCode", device_code)])


# --- 297ef887c + b0cda692b: session-bound refresh tokens end with their session --------


async def _offline_grant(c, auth, **seed_fields):
    await seed(auth, **seed_fields)
    await sign_up(c)
    code = await get_code(c, scope="openid offline_access", verifier=VERIFIER)
    res = await token(
        c,
        grant_type="authorization_code",
        client_id="client-1",
        client_secret=SECRET,
        code=code,
        redirect_uri=CB,
        code_verifier=VERIFIER,
    )
    assert res.status_code == 200, res.text
    return res.json()


def _refresh_form(refresh_token, **extra):
    return {
        "grant_type": "refresh_token",
        "client_id": "client-1",
        "client_secret": SECRET,
        "refresh_token": refresh_token,
        **extra,
    }


async def _end_sessions(auth):
    await auth.adapter.update_many(
        "session", [], {"expiresAt": datetime(2000, 1, 1, tzinfo=timezone.utc)}
    )


async def test_session_bound_refresh_token_stops_working_once_its_session_ends():
    auth = provider_auth()
    async with make_client(auth) as c:
        offline = await _offline_grant(c, auth)
        narrowed = await token(c, **_refresh_form(offline["refresh_token"], scope="openid"))
        assert narrowed.status_code == 200, narrowed.text
        bound = narrowed.json()["refresh_token"]  # no offline_access: bound to the session
        await _end_sessions(auth)

        res = await token(c, **_refresh_form(bound))
        assert res.status_code == 400
        assert res.json() == {
            "error": "invalid_grant",
            "error_description": "invalid refresh token",
        }
        intro = await introspect(c, client_id="client-1", client_secret=SECRET, token=bound)
        assert intro.json() == {"active": False}


async def test_revoked_session_bound_refresh_token_is_not_treated_as_replay():
    auth = provider_auth()
    async with make_client(auth) as c:
        offline = await _offline_grant(c, auth)
        bound = (await token(c, **_refresh_form(offline["refresh_token"], scope="openid"))).json()[
            "refresh_token"
        ]
        # sign-out revoked the session-bound token and ended the session
        rows = await auth.adapter.find_many("oauthRefreshToken", [])
        bound_row = next(r for r in rows if r["scopes"] == ["openid"])
        await auth.adapter.update(
            "oauthRefreshToken",
            [Where("id", bound_row["id"])],
            {"revoked": datetime.now(timezone.utc)},
        )
        await _end_sessions(auth)
        before = len(await auth.adapter.find_many("oauthRefreshToken", []))

        res = await token(c, **_refresh_form(bound))
        assert res.json()["error"] == "invalid_grant"
        # reuse detection did not wipe the client's family
        assert len(await auth.adapter.find_many("oauthRefreshToken", [])) == before


async def test_offline_refresh_after_session_end_omits_sid_and_refuses_to_narrow():
    auth = provider_auth()
    async with make_client(auth) as c:
        offline = await _offline_grant(c, auth, enableEndSession=True)
        assert unverified(offline["id_token"])["sid"]
        session_id = (await auth.adapter.find_many("session", []))[0]["id"]
        await _end_sessions(auth)

        # dropping offline_access would start a session-bound grant with no session
        narrowed = await token(c, **_refresh_form(offline["refresh_token"], scope="openid"))
        assert narrowed.json() == {
            "error": "invalid_grant",
            "error_description": "invalid refresh token",
        }
        # the presented offline token was not rotated and still works, without sid
        res = await token(c, **_refresh_form(offline["refresh_token"]))
        assert res.status_code == 200, res.text
        assert "sid" not in unverified(res.json()["id_token"])
        rows = await auth.adapter.find_many("oauthRefreshToken", [Where("revoked", None)])
        assert [r["sessionId"] for r in rows] == [session_id]  # still bound for cleanup
        access = await auth.adapter.find_many("oauthAccessToken", [])
        assert access[-1]["sessionId"] is None


async def test_code_redemption_works_with_secondary_storage_only_verification():
    # secondary storage without store_in_database keeps verification values only in the cache
    auth = make_auth(
        base_url=ORIGIN,
        secondary_storage=MemorySecondaryStorage(),
        plugins=[JWTPlugin(), OAuthProviderPlugin(login_page=LOGIN, consent_page=CONSENT)],
    )
    assert auth.verification.store_in_database is False
    await seed(auth)
    async with make_client(auth) as c:
        await sign_up(c)
        form = await code_form(c)
        bad = await token(c, **{**form, "redirect_uri": "https://app.example.com/other"})
        assert bad.json()["error_description"] == "redirect_uri mismatch"
        res = await token(c, **form)
        assert res.status_code == 200, res.text
        again = await token(c, **form)
        assert again.json() == {"error": "invalid_grant", "error_description": "invalid code"}


# --- 1904081ba: a foreign revoked refresh token keeps the presenting client's grants ---


async def test_revoking_another_clients_revoked_token_keeps_own_family():
    auth = provider_auth()
    await seed(auth, client_id="client-2")
    async with make_client(auth) as c:
        offline = await _offline_grant(c, auth)  # client-1
        rotated = await token(c, **_refresh_form(offline["refresh_token"]))
        assert rotated.status_code == 200  # the first token is now revoked
        code = await get_code(
            c, scope="openid offline_access", client_id="client-2", verifier=VERIFIER
        )
        own = (
            await token(
                c,
                grant_type="authorization_code",
                client_id="client-2",
                client_secret=SECRET,
                code=code,
                redirect_uri=CB,
                code_verifier=VERIFIER,
            )
        ).json()["refresh_token"]

        res = await c.post(
            "/api/auth/oauth2/revoke",
            data={
                "client_id": "client-2",
                "client_secret": SECRET,
                "token": offline["refresh_token"],
                "token_type_hint": "refresh_token",
            },
        )
        assert res.status_code == 200
        refreshed = await token(c, **{**_refresh_form(own), "client_id": "client-2"})
        assert refreshed.status_code == 200, refreshed.text


# --- 900195df3 / db930d901: an issuance that loses to family revocation -----------------


def _revoke_family_before_access_insert(auth, *, fail_insert):
    """Run a concurrent family teardown right before the access-token insert."""
    original = auth.adapter.create

    async def create(model, data, *args, **kwargs):
        if model == "oauthAccessToken" and data.get("refreshId"):
            await auth.adapter.delete_many("oauthRefreshToken", [])
            if fail_insert:  # a database enforcing the refreshId foreign key
                raise RuntimeError("FOREIGN KEY constraint failed")
        return await original(model, data, *args, **kwargs)

    auth.adapter.create = create


async def test_access_insert_rejected_by_the_foreign_key_answers_invalid_grant():
    auth = provider_auth()
    async with make_client(auth) as c:
        offline = await _offline_grant(c, auth)
        _revoke_family_before_access_insert(auth, fail_insert=True)
        res = await token(c, **_refresh_form(offline["refresh_token"]))
        assert res.status_code == 400
        assert res.json() == {
            "error": "invalid_grant",
            "error_description": "grant revoked during token issuance",
        }


async def test_access_token_minted_during_family_revocation_does_not_survive():
    auth = provider_auth()
    async with make_client(auth) as c:
        offline = await _offline_grant(c, auth)
        before = len(await auth.adapter.find_many("oauthAccessToken", []))
        _revoke_family_before_access_insert(auth, fail_insert=False)
        res = await token(c, **_refresh_form(offline["refresh_token"]))
        assert res.json() == {
            "error": "invalid_grant",
            "error_description": "grant revoked during token issuance",
        }
        assert len(await auth.adapter.find_many("oauthAccessToken", [])) == before


async def test_family_teardown_deletes_access_tokens_stored_between_its_deletes():
    from better_auth.plugins_ext.oauth_provider.token import invalidate_refresh_family
    from better_auth.types import AuthRequest, Ctx

    auth = provider_auth()
    async with make_client(auth) as c:
        await _offline_grant(c, auth)
    refresh = (await auth.adapter.find_many("oauthRefreshToken", []))[0]
    original = auth.adapter.delete_many

    async def delete_many(model, where):
        if model == "oauthRefreshToken":  # an in-flight issuance lands here
            await auth.adapter.create(
                "oauthAccessToken",
                {
                    "token": "late",
                    "clientId": refresh["clientId"],
                    "userId": refresh["userId"],
                    "refreshId": refresh["id"],
                    "scopes": ["openid"],
                },
            )
        return await original(model, where)

    auth.adapter.delete_many = delete_many
    ctx = Ctx(auth=auth, request=AuthRequest(method="POST", path="/", headers={}, body=b""))
    await invalidate_refresh_family(ctx, refresh["clientId"], refresh["userId"])
    assert await auth.adapter.find_many("oauthAccessToken", [Where("refreshId", None, "ne")]) == []


async def test_family_teardown_on_sql_deletes_only_refresh_linked_access_tokens():
    from sqlalchemy.ext.asyncio import create_async_engine
    from sqlalchemy.pool import StaticPool

    from better_auth.adapters.sqlalchemy import SQLAlchemyAdapter

    engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)
    adapter = SQLAlchemyAdapter(engine)
    auth = make_auth(
        base_url=ORIGIN,
        adapter=adapter,
        plugins=[JWTPlugin(), OAuthProviderPlugin(login_page=LOGIN, consent_page=CONSENT)],
    )
    await adapter.create_tables()
    try:
        async with make_client(auth) as c:
            offline = await _offline_grant(c, auth)
            no_refresh = await token(
                c,
                grant_type="authorization_code",
                client_id="client-1",
                client_secret=SECRET,
                code=await get_code(c, scope="openid"),
                redirect_uri=CB,
            )
            assert no_refresh.status_code == 200
            rotated = await token(c, **_refresh_form(offline["refresh_token"]))
            assert rotated.status_code == 200
            replay = await token(c, **_refresh_form(offline["refresh_token"]))
            assert replay.json()["error"] == "invalid_grant"
            assert await auth.adapter.find_many("oauthRefreshToken", []) == []
            left = await auth.adapter.find_many("oauthAccessToken", [])
            assert [r["refreshId"] for r in left] == [None]
    finally:
        await engine.dispose()


# --- fd72b12a4: DPoP proof checked before refresh token reuse detection --------------


async def test_proofless_replay_of_rotated_dpop_token_keeps_the_family():
    auth = provider_auth()
    await seed(auth)
    key = Key()
    async with make_client(auth) as c:
        await sign_up(c)
        form = await code_form(c, scope="openid offline_access", verifier=VERIFIER)
        form["code_verifier"] = VERIFIER
        first = (await post_token(c, form, await key.proof("POST", TOKEN_URL))).json()
        rotated = await post_token(
            c, _refresh_form(first["refresh_token"]), await key.proof("POST", TOKEN_URL)
        )
        assert rotated.status_code == 200, rotated.text

        stolen = await post_token(c, _refresh_form(first["refresh_token"]))
        assert stolen.json() == {
            "error": "invalid_dpop_proof",
            "error_description": "DPoP proof header is required",
        }
        res = await post_token(
            c, _refresh_form(rotated.json()["refresh_token"]), await key.proof("POST", TOKEN_URL)
        )
        assert res.status_code == 200, res.text
        # a replay by the key holder still tears down the family
        replay = await post_token(
            c, _refresh_form(first["refresh_token"]), await key.proof("POST", TOKEN_URL)
        )
        assert replay.json()["error"] == "invalid_grant"
        assert await auth.adapter.find_many("oauthRefreshToken", []) == []


# --- fd66861c3: consent denial revalidates the client and redirect_uri ---------------


async def test_consent_denial_for_a_disabled_client_goes_to_the_error_page():
    from urllib.parse import parse_qs, urlsplit

    from test_oauth_provider_consent import CB as CONSENT_CB
    from test_oauth_provider_consent import _consent_redirect_query, seed_client
    from test_oauth_provider_consent import make_client as consent_client
    from test_oauth_provider_consent import provider_auth as consent_auth

    for change in ({"disabled": True}, {"redirectUris": ["https://app.example.com/new"]}):
        auth = consent_auth()
        await seed_client(auth, scopes=["openid"])
        async with consent_client(auth) as client:
            await sign_up(client)
            query = await _consent_redirect_query(client, scope="openid", state="s1")
            await auth.adapter.update("oauthClient", [Where("clientId", "client-1")], change)
            res = await client.post(
                "/api/auth/oauth2/consent", json={"accept": False, "oauth_query": query}
            )
            url = res.json()["url"]
            assert not url.startswith(CONSENT_CB), change
            assert parse_qs(urlsplit(url).query)["error"] == ["access_denied"]


# --- dc07ae456: prelogin lookup bound to the signed query's client_id -----------------


async def test_public_client_prelogin_only_returns_the_signed_querys_client():
    from test_oauth_provider_consent import make_client as consent_client
    from test_oauth_provider_consent import provider_auth as consent_auth
    from test_oauth_provider_consent import seed_client, signed

    auth = consent_auth(allow_public_client_prelogin=True)
    await seed_client(auth, name="One")
    await seed_client(auth, clientId="client-2", name="Two")
    async with consent_client(auth) as client:
        query = signed(scope="openid")  # signed for client-1
        path = "/api/auth/oauth2/public-client-prelogin"
        ok = await client.post(path, json={"client_id": "client-1", "oauth_query": query})
        assert ok.status_code == 200, ok.text
        assert ok.json()["client_id"] == "client-1"
        other = await client.post(path, json={"client_id": "client-2", "oauth_query": query})
        assert other.status_code == 401
        assert other.json() == {
            "error": "invalid_client",
            "error_description": "client_id does not match the signed oauth_query",
        }


# --- 99cdfe7c2: consent kept separate per reference -----------------------------------


def _reference_auth(reference):
    from test_oauth_provider_consent import provider_auth as consent_auth

    return consent_auth(
        post_login={
            "page": "https://app.example.com/post-login",
            "shouldRedirect": lambda _ctx: False,
            "consentReferenceId": lambda _ctx: reference["value"],
        }
    )


async def test_consent_without_reference_does_not_use_or_overwrite_an_org_consent():
    from test_oauth_provider_consent import CONSENT as CONSENT_PAGE
    from test_oauth_provider_consent import authorize_url, seed_client, user_id
    from test_oauth_provider_consent import make_client as consent_client

    reference = {"value": "org-1"}
    auth = _reference_auth(reference)
    await seed_client(auth, scopes=["openid"])
    async with consent_client(auth) as client:
        await sign_up(client)
        uid = await user_id(auth)
        await auth.adapter.create(
            "oauthConsent",
            {"clientId": "client-1", "userId": uid, "scopes": ["openid"], "referenceId": "org-1"},
        )
        # the org consent covers the org reference
        res = await client.get(authorize_url(scope="openid"))
        assert "code=" in res.headers["location"]

        for value in (None, ""):
            reference["value"] = value
            res = await client.get(authorize_url(scope="openid"))
            assert res.headers["location"].startswith(CONSENT_PAGE), value

        query = res.headers["location"].split("?", 1)[1]
        res = await client.post(
            "/api/auth/oauth2/consent", json={"accept": True, "oauth_query": query}
        )
        assert "code=" in res.json()["url"]
    rows = await auth.adapter.find_many("oauthConsent", [])
    assert sorted((r["referenceId"] or "") for r in rows) == ["", "org-1"]
    assert all(r["referenceId"] in ("org-1", None) for r in rows)


# --- 54c1b693c: DPoP replay reservation outlives the accepted window ------------------


async def test_dpop_replay_is_refused_at_the_last_accepted_second():
    import pytest

    from better_auth.plugins_ext.oauth_provider import dpop

    key = Key()
    proof = await key.proof("POST", TOKEN_URL)
    iat = pyjwt.decode(proof, options={"verify_signature": False})["iat"]
    store = dpop.create_in_memory_dpop_replay_store()

    async def verify(now):
        return await dpop.verify_dpop_proof(
            proof_jwt=proof,
            method="POST",
            url=TOKEN_URL,
            now_seconds=now,
            proof_max_age_seconds=60,
            replay_store=store,
        )

    await verify(iat)
    with pytest.raises(dpop.DpopProofError, match="already been used"):
        await verify(iat + 60)  # still inside the window: now - iat > 60 is false


# --- a2b111695 (reverted upstream, kept here): back-channel logout SSRF guard ----------


async def test_backchannel_logout_is_not_sent_to_internal_addresses(monkeypatch):
    from test_oauth_provider_logout import RP, issue
    from test_oauth_provider_logout import make_client as logout_client
    from test_oauth_provider_logout import provider_auth as logout_auth
    from test_oauth_provider_logout import seed as logout_seed

    from better_auth.plugins_ext.oauth_provider import logout

    dns = {
        "internal.example.com": ["10.0.0.7"],
        "mixed.example.com": ["93.184.216.34", "::1"],
        "rp.example.com": ["93.184.216.34"],
    }

    async def resolve(host):
        return dns[host]

    monkeypatch.setattr(logout, "_resolve_host", resolve)
    for uri, delivered in (
        ("https://127.0.0.1/logout", False),
        ("https://169.254.169.254/latest", False),
        ("https://internal.example.com/logout", False),
        ("https://mixed.example.com/logout", False),
        ("https://rp.example.com/logout", True),
    ):
        rp = RP()
        auth = logout_auth(rp=rp)
        await logout_seed(auth, backchannelLogoutUri=uri)  # bypasses registration checks
        async with logout_client(auth) as c:
            await sign_up(c)
            await issue(c)
            assert (await c.post("/api/auth/sign-out")).status_code == 200
        assert bool(rp.received) is delivered, uri
