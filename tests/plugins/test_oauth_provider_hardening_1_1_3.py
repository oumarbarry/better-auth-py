"""oauth-provider security fixes for 1.1.3, anchored to the upstream TS commits after v1.7.6.

Each block names the upstream sha it ports (some were reverted upstream by bb3d38dab and
are kept here because the hole is real in this port).
"""

from __future__ import annotations

from datetime import datetime, timezone

from test_oauth_provider_device import approved_code, device_auth, poll, public_device_client
from test_oauth_provider_dpop_tokens import API, TOKEN_URL, Key, code_form, post_token
from test_oauth_provider_token import (
    CB,
    SECRET,
    VERIFIER,
    get_code,
    make_client,
    provider_auth,
    seed,
    token,
)

from better_auth.adapters.base import Where
from conftest import make_client as make_test_client
from conftest import sign_up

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
