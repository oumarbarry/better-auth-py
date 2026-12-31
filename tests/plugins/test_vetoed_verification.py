"""A verification row vetoed by a ``verification.create.before`` hook is never handed out
(TS bde96d18d): the link, token, nonce or challenge would never verify."""

from __future__ import annotations

from typing import Any

from better_auth.plugins_ext.magic_link import MagicLinkPlugin
from better_auth.plugins_ext.one_time_token import OneTimeTokenPlugin
from better_auth.plugins_ext.passkey import PasskeyPlugin
from better_auth.plugins_ext.siwe import SiwePlugin
from conftest import make_auth, make_client, sign_up

FAILED = (500, "FAILED_TO_CREATE_VERIFICATION")


def _veto(auth: Any) -> None:
    auth.internal.hooks.append({"verification": {"create": {"before": lambda *_: False}}})


def _code(r: Any) -> tuple[int, str]:
    return r.status_code, r.json()["code"]


async def test_magic_link_is_not_sent():
    sent: list[Any] = []

    async def send(data: dict[str, Any], *_: Any) -> None:
        sent.append(data)

    auth = make_auth(plugins=[MagicLinkPlugin(send_magic_link=send)])
    _veto(auth)
    async with make_client(auth) as client:
        r = await client.post("/api/auth/sign-in/magic-link", json={"email": "a@example.com"})
        assert _code(r) == FAILED
    assert sent == []


async def test_one_time_token_generate_fails_and_sign_in_skips_the_header():
    auth = make_auth(plugins=[OneTimeTokenPlugin(set_ott_header_on_new_session=True)])
    _veto(auth)
    async with make_client(auth) as client:
        r = await client.post(
            "/api/auth/sign-up/email",
            json={"email": "a@example.com", "password": "password123", "name": "A"},
        )
        assert r.status_code == 200 and "set-ott" not in r.headers
        assert _code(await client.get("/api/auth/one-time-token/generate")) == FAILED


async def test_siwe_nonce_fails():
    async def nonce() -> str:
        return "A1b2C3d4E5f6G7h8"

    async def verify(_: dict) -> bool:
        return True

    auth = make_auth(
        plugins=[SiwePlugin(domain="example.com", get_nonce=nonce, verify_message=verify)]
    )
    _veto(auth)
    async with make_client(auth) as client:
        assert _code(await client.post("/api/auth/siwe/nonce", json={})) == FAILED


async def test_passkey_options_fail():
    auth = make_auth(plugins=[PasskeyPlugin()])
    async with make_client(auth) as client:
        await sign_up(client)
        _veto(auth)
        assert _code(await client.get("/api/auth/passkey/generate-register-options")) == FAILED
        assert _code(await client.get("/api/auth/passkey/generate-authenticate-options")) == FAILED
