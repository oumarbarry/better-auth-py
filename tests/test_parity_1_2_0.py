"""Core parity with better-auth v1.7.32 (1.2.0)."""

import httpx

from better_auth.config import OnAPIError
from conftest import make_client, sign_up
from test_oauth_machinery import VERIFIED, _make_account, gh_auth

# --- a refresh failure keeps its cause server side (TS 02b3578af) ----------------------


async def test_refresh_failure_keeps_the_provider_error_as_cause():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(502, text="Bad Gateway")

    for path in ("/api/auth/refresh-token", "/api/auth/get-access-token"):
        seen: list[BaseException] = []

        async def on_error(error, request):
            seen.append(error)

        auth = gh_auth(
            VERIFIED,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
            on_api_error=OnAPIError(on_error=on_error),
        )
        async with make_client(auth) as client:
            signup = await sign_up(client)
            await _make_account(auth, signup["user"]["id"])
            r = await client.post(path, json={"accountId": "acc1"})
        assert r.status_code == 400, r.text
        assert seen and seen[-1].__cause__ is not None, path
