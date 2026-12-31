"""oauth-provider: upstream changes ported in 1.2.0 (better-auth v1.7.6..v1.7.32).

Each test names the upstream commit it follows.
"""

from __future__ import annotations

import pytest
from test_oauth_provider_authorize import (
    LOGIN,
    authorize_url,
    loc_of,
    make_client,
    provider_auth,
    seed_client,
)
from test_oauth_provider_clients import provider_auth as clients_auth
from test_oauth_provider_clients import register
from test_oauth_provider_clients import row as client_row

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
