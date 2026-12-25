"""Regressions for the bugs found by checking the whole repository after 1.1.1."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from better_auth.access_control import ORG_DEFAULT_STATEMENTS, create_access_control
from better_auth.adapters.base import Where
from better_auth.adapters.transform import Caps, transform_output
from better_auth.config import CookieCache, SessionOptions
from better_auth.crypto import decode_jwk_private_key
from better_auth.oauth.providers import call_exchange
from better_auth.oauth.providers_ext.apple import Apple
from better_auth.oauth.providers_ext.vk import VK
from better_auth.plugins_ext import AdminPlugin, JWTPlugin, OrganizationPlugin, UsernamePlugin
from better_auth.plugins_ext.jwt import generate_exported_key_pair
from better_auth.plugins_ext.sso.discovery import DiscoveryError, assert_endpoint_resolves_public
from better_auth.plugins_ext.sso.host import classify_host, is_public_routable_host
from better_auth.schema import Field
from better_auth.session import utcnow
from conftest import SECRET, SIGNUP, make_auth, make_client, sign_up

BASE = "/api/auth"


# --- sessions ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "body"), [("update-session", {"theme": "dark"}), ("update-user", {"name": "B"})]
)
async def test_a_revoked_session_gets_no_new_cookies(path: str, body: dict[str, str]):
    auth = make_auth(
        session=SessionOptions(
            cookie_cache=CookieCache(enabled=True), additional_fields={"theme": Field("string")}
        )
    )
    async with make_client(auth) as client:
        await sign_up(client)
        assert (await client.post(f"{BASE}/{path}", json=body)).status_code == 200
        await auth.adapter.delete_many("session", [])
        r = await client.post(f"{BASE}/{path}", json=body)
        assert r.status_code == 401
        assert all("Max-Age=0" in c for c in r.headers.get_list("set-cookie"))


async def test_list_sessions_needs_a_fresh_session():
    auth = make_auth()
    async with make_client(auth) as client:
        token = (await sign_up(client))["token"]
        assert (await client.get(f"{BASE}/list-sessions")).status_code == 200
        await auth.adapter.update(
            "session", [Where("token", token)], {"createdAt": utcnow() - timedelta(days=2)}
        )
        r = await client.get(f"{BASE}/list-sessions")
        assert (r.status_code, r.json()["code"]) == (403, "SESSION_NOT_FRESH")


# --- admin and organization ---------------------------------------------------------------


async def test_admin_update_user_refuses_an_id():
    auth = make_auth(plugins=[AdminPlugin()])
    async with make_client(auth) as client:
        user = (await sign_up(client))["user"]
        await auth.adapter.update("user", [Where("id", user["id"])], {"role": "admin"})
        r = await client.post(
            f"{BASE}/admin/update-user", json={"userId": user["id"], "data": {"id": "root"}}
        )
        assert (r.status_code, r.json()["code"]) == (400, "USER_ID_CANNOT_BE_UPDATED")
        assert await auth.adapter.find_one("user", [Where("id", user["id"])])


async def test_custom_organization_roles_replace_the_defaults():
    ac = create_access_control(ORG_DEFAULT_STATEMENTS)
    roles = {
        "owner": ac.new_role(ORG_DEFAULT_STATEMENTS),
        "manager": ac.new_role({"member": ["update"]}),
    }
    auth = make_auth(plugins=[OrganizationPlugin(ac=ac, roles=roles)])
    async with make_client(auth) as owner, make_client(auth) as manager:
        await sign_up(owner)
        org = (
            await owner.post(f"{BASE}/organization/create", json={"name": "A", "slug": "a"})
        ).json()
        user = (await sign_up(manager, email="m@x.co"))["user"]
        member = await auth.adapter.create(
            "member",
            {
                "organizationId": org["id"],
                "userId": user["id"],
                "role": "manager",
                "createdAt": utcnow(),
            },
        )
        # the default name is accepted, as in TS, but grants nothing
        await manager.post(
            f"{BASE}/organization/update-member-role",
            json={"memberId": member["id"], "role": "admin", "organizationId": org["id"]},
        )
        update = {"organizationId": org["id"], "data": {"name": "B"}}
        assert (await manager.post(f"{BASE}/organization/update", json=update)).status_code == 403
        assert (await owner.post(f"{BASE}/organization/update", json=update)).status_code == 200


async def test_a_malformed_role_permission_is_not_stored():
    ac = create_access_control({**ORG_DEFAULT_STATEMENTS, "project": ["create"]})
    auth = make_auth(plugins=[OrganizationPlugin(ac=ac, dynamic_access_control={"enabled": True})])
    async with make_client(auth) as client:
        await sign_up(client)
        org = (
            await client.post(f"{BASE}/organization/create", json={"name": "A", "slug": "a"})
        ).json()
        good = {"organizationId": org["id"], "role": "x", "permission": {"team": ["create"]}}
        assert (await client.post(f"{BASE}/organization/create-role", json=good)).status_code == 200
        for bad in ({"project": {}}, {"team": "create"}, {"team": [1]}):
            r = await client.post(
                f"{BASE}/organization/create-role", json={**good, "role": "y", "permission": bad}
            )
            assert (r.status_code, r.json()["code"]) == (400, "INVALID_BODY")
            r = await client.post(
                f"{BASE}/organization/update-role",
                json={
                    "organizationId": org["id"],
                    "roleName": "x",
                    "data": {"permission": bad},
                },
            )
            assert (r.status_code, r.json()["code"]) == (400, "INVALID_BODY")
        r = await client.get(f"{BASE}/organization/list-roles?organizationId={org['id']}")
        assert [row["role"] for row in r.json()] == ["x"]


# --- SSO host checks ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host", ["127.1", "2130706433", "0x7f000001", "0177.0.0.1", "10.1", "1.2.3.999", "x.0x7f"]
)
def test_numeric_hosts_are_addresses(host: str):
    assert classify_host(host).literal == "ipv4"
    assert not is_public_routable_host(host)


def test_ordinary_hosts_stay_public():
    for host in ("idp.example.com", "1password.com", "0x.org", "8.8.8.8", "134744072"):
        assert is_public_routable_host(host), host


async def test_the_default_resolver_is_the_one_the_http_client_uses(monkeypatch):
    import asyncio

    async def getaddrinfo(host: str, port: Any, **_: Any):
        return [(2, 1, 6, "", ("10.0.0.5", 0))]

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", getaddrinfo)
    with pytest.raises(DiscoveryError) as err:
        await assert_endpoint_resolves_public(
            "tokenEndpoint", "https://intranet.example.com/token", lambda _url: False
        )
    assert err.value.code == "discovery_private_host"


# --- OAuth callbacks ----------------------------------------------------------------------


async def test_a_post_callback_continues_as_a_get():
    auth = make_auth(
        social_providers={"apple": Apple(client_id="a", client_secret="b")},
        plugins=[UsernamePlugin()],
    )
    async with make_client(auth) as client:
        r = await client.post(
            f"{BASE}/callback/apple?state=from-query",
            data={"code": "c&1", "state": "from-body", "user": '{"name":1}', "id_token": "t"},
            headers={"origin": "https://appleid.apple.com"},
        )
        assert r.status_code == 302
        target = urlsplit(r.headers["location"])
        assert f"{target.scheme}://{target.netloc}{target.path}" == (
            f"http://testserver{BASE}/callback/apple"
        )
        assert parse_qs(target.query) == {
            "code": ["c&1"],
            "state": ["from-query"],
            "user": ['{"name":1}'],
        }


async def test_username_plugin_ignores_a_body_that_is_not_json():
    auth = make_auth(plugins=[UsernamePlugin()])
    seen: list[Any] = []

    class FormCtx:
        request = type("R", (), {"path": "/callback/:id"})()
        adapter = auth.adapter

        def body(self) -> Any:
            seen.append(1)
            raise AssertionError("the body must not be read")

    ctx: Any = FormCtx()
    user = await auth.internal.create_user({"name": "J", "email": "j@x.co"}, ctx=ctx)
    assert user is not None
    assert user.get("username") is None
    assert seen == []


async def test_vk_code_exchange_sends_the_device_id():
    bodies: list[dict[str, list[str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(parse_qs(request.content.decode()))
        return httpx.Response(200, json={"access_token": "t"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        await call_exchange(
            VK(client_id="a", client_secret="b"),
            http,
            code="c",
            redirect_uri="https://x.co/cb",
            code_verifier="v",
            device_id="DEV1",
        )
        # a provider that does not know the parameter is called without it
        await call_exchange(
            Apple(client_id="a", client_secret="b"),
            http,
            code="c",
            redirect_uri="https://x.co/cb",
            code_verifier=None,
            device_id="DEV1",
        )
    assert bodies[0]["device_id"] == ["DEV1"]
    assert "device_id" not in bodies[1]


# --- JWT keys -------------------------------------------------------------------------------


async def test_a_key_keeps_its_algorithm_when_the_config_changes():
    before = JWTPlugin()
    auth = make_auth(plugins=[before])
    async with make_client(auth) as client:
        await sign_up(client)
        old = (await client.get(f"{BASE}/token")).json()["token"]

    after = JWTPlugin(key_pair_config={"alg": "ES256"})
    auth = make_auth(adapter=auth.adapter, plugins=[after])
    async with make_client(auth) as client:
        await client.post(f"{BASE}/sign-in/email", json=SIGNUP)
        assert await after.verify_jwt(old)
        assert (await client.get(f"{BASE}/get-session")).status_code == 200
        assert (await client.get(f"{BASE}/jwks")).json()["keys"][0]["alg"] == "EdDSA"

        # an ES256 key, once there is one, signs from then on
        public, private, _alg = generate_exported_key_pair({"alg": "ES256"})
        await auth.adapter.create(
            "jwks",
            {
                "publicKey": json.dumps(public),
                "privateKey": after._encode_private(private),
                "createdAt": utcnow() - timedelta(days=1),
            },
        )
        token = (await client.get(f"{BASE}/token")).json()["token"]
        assert await after._signing_alg() == "ES256"
        assert await after.verify_jwt(token)
        assert await after.verify_jwt(old)


async def test_private_keys_survive_a_secret_rotation():
    new = "new-secret-0123456789-abcdefghijklmnopq"
    auth = make_auth(plugins=[JWTPlugin()])
    async with make_client(auth) as client:
        await sign_up(client)
        assert (await client.get(f"{BASE}/token")).status_code == 200

    # the new secret in both places (docs), or the old one kept as the legacy secret (TS)
    for secret in (new, SECRET):
        plugin = JWTPlugin()
        rotated = make_auth(
            adapter=auth.adapter,
            plugins=[plugin],
            secret=secret,
            secrets=[(2, new), (1, SECRET)],
        )
        async with make_client(rotated) as client:
            await client.post(f"{BASE}/sign-in/email", json=SIGNUP)
            assert (await client.get(f"{BASE}/get-session")).status_code == 200
        stored = plugin._encode_private({"kty": "OKP"})
        assert json.loads(stored).startswith("$ba$2$")
        assert decode_jwk_private_key(rotated.secret_config, stored) == {"kty": "OKP"}


# --- storage --------------------------------------------------------------------------------


def test_stored_text_that_is_not_json_reads_as_null():
    schema = {"user": {"prefs": Field("json"), "tags": Field("string[]"), "ok": Field("json")}}
    caps = Caps(json=False, arrays=False)
    row = {"prefs": "dark", "tags": "a,b", "ok": '{"a": 1}'}
    assert transform_output(row, "user", schema, caps) == {
        "prefs": None,
        "tags": None,
        "ok": {"a": 1},
    }
