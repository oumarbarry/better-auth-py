"""Security fixes of 1.1.2: holes better-auth found after 1.7.30, plus our own."""

from urllib.parse import parse_qs, urlsplit

from better_auth.adapters.base import Where
from better_auth.config import AccountOptions
from better_auth.crypto import symmetric_decrypt, symmetric_encrypt
from conftest import SECRET, make_client, sign_up
from test_oauth_machinery import VERIFIED, _make_account, gh_auth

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
