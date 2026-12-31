"""Security fixes of better-auth 1.7.16 to 1.7.30 carried into 1.1.1."""

from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from better_auth.access_control import create_access_control
from better_auth.adapters.base import Where
from better_auth.config import AccountLinking, AccountOptions, CookieCache, SessionOptions
from better_auth.oauth.models import OAuthTokens, OAuthUserInfo
from better_auth.plugins_ext.admin import AdminPlugin
from better_auth.plugins_ext.anonymous import AnonymousPlugin
from better_auth.plugins_ext.bearer import BearerPlugin
from better_auth.plugins_ext.device_authorization import DeviceAuthorizationPlugin
from better_auth.plugins_ext.generic_oauth import GenericOAuthConfig, _GenericProvider
from better_auth.plugins_ext.multi_session import MultiSessionPlugin
from better_auth.plugins_ext.organization import OrganizationPlugin, parse_role_list
from better_auth.plugins_ext.phone_number import PhoneNumberPlugin
from better_auth.plugins_ext.two_factor import TwoFactorPlugin
from conftest import SIGNUP, make_auth, make_client, sign_up
from test_oauth_machinery import VERIFIED, gh_auth

BASE = "/api/auth"


# --- social sign-in ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("claim", "verified"),
    [(True, True), ("true", True), ("false", False), (False, False), ("yes", False), (None, False)],
)
def test_only_a_real_yes_verifies_a_provider_email(claim: Any, verified: bool):
    assert OAuthUserInfo("1", "a@x.co", "a", email_verified=claim).email_verified is verified


async def test_link_is_refused_once_its_session_is_revoked():
    auth = gh_auth(VERIFIED, account=AccountOptions(account_linking=AccountLinking()))
    async with make_client(auth) as client:
        await sign_up(client)
        started = await client.post(f"{BASE}/link-social", json={"provider": "github"})
        state = parse_qs(urlsplit(started.json()["url"]).query)["state"][0]
        await auth.adapter.delete_many("session", [])
        done = await client.get(f"{BASE}/callback/github?code=abc&state={state}")
        assert "error=unable_to_link_account" in done.headers["location"]
        assert await auth.adapter.find_many("account", [Where("providerId", "github")]) == []


async def test_generic_oauth_profile_must_match_the_id_token_subject():
    config = GenericOAuthConfig(provider_id="acme", client_id="c", client_secret="s")
    provider = _GenericProvider(client_id="c", generic=config)
    provider.userinfo_endpoint = "https://idp.example/userinfo"

    def userinfo(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"sub": "victim", "email": "v@x.co"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(userinfo)) as http:
        tokens = OAuthTokens(access_token="at")
        with pytest.raises(Exception, match="subject"):
            await provider._resolve_user_info(tokens, http, {"sub": "attacker"})
        same = await provider._resolve_user_info(tokens, http, {"sub": "victim"})
        assert same.email == "v@x.co"


# --- second factor ----------------------------------------------------------------------


async def test_pending_second_factor_keeps_the_guest_and_leaks_no_session():
    linked: list[Any] = []
    plugins = [
        AnonymousPlugin(on_link_account=linked.append),
        BearerPlugin(),
        MultiSessionPlugin(),
        TwoFactorPlugin(skip_verification_on_enable=True, allow_unverified_email=True),
    ]
    auth = make_auth(plugins=plugins)
    async with make_client(auth) as owner, make_client(auth) as guest:
        await sign_up(owner)
        enabled = await owner.post(
            f"{BASE}/two-factor/enable", json={"password": SIGNUP["password"]}
        )
        assert enabled.status_code == 200, enabled.text
        await guest.post(f"{BASE}/sign-in/anonymous")
        credentials = {"email": SIGNUP["email"], "password": SIGNUP["password"]}
        r = await guest.post(f"{BASE}/sign-in/email", json=credentials)
        assert r.json()["twoFactorRedirect"] is True
        assert "set-auth-token" not in r.headers
        assert not [c for c in r.headers.get_list("set-cookie") if "_multi-" in c.split("=")[0]]
        assert linked == []
        assert len(await auth.adapter.find_many("user")) == 2


async def test_cached_session_cannot_enable_two_factor_or_approve_a_device():
    auth = make_auth(
        session=SessionOptions(cookie_cache=CookieCache(enabled=True)),
        plugins=[TwoFactorPlugin(), DeviceAuthorizationPlugin()],
    )
    async with make_client(auth) as client:
        await sign_up(client)
        code = (await client.post(f"{BASE}/device/code", json={"client_id": "tv"})).json()
        await auth.adapter.delete_many("session", [])
        assert (await client.get(f"{BASE}/get-session")).json() is not None  # still cached
        enabled = await client.post(
            f"{BASE}/two-factor/enable", json={"password": SIGNUP["password"]}
        )
        assert enabled.status_code == 401
        approved = await client.post(f"{BASE}/device/approve", json={"userCode": code["user_code"]})
        assert approved.status_code == 401


# --- admin ------------------------------------------------------------------------------


async def test_admin_needs_set_phone_to_change_a_phone_number():
    ac = create_access_control({"user": ["update", "set-phone"], "session": []})
    roles = {"admin": ac.new_role({"user": ["set-phone", "update"]})}
    roles["support"] = ac.new_role({"user": ["update"]})
    plugins = [AdminPlugin(ac=ac, roles=roles), PhoneNumberPlugin()]
    auth = make_auth(plugins=plugins)
    async with make_client(auth) as client:
        me = (await sign_up(client))["user"]["id"]
        body = {"userId": me, "data": {"phoneNumber": "+33600000000"}}
        for role, status in (("support", 403), ("admin", 200)):
            await auth.adapter.update("user", [Where("id", me)], {"role": role})
            r = await client.post(f"{BASE}/admin/update-user", json=body)
            assert r.status_code == status, r.text


# --- organizations ----------------------------------------------------------------------


def test_role_names_are_parsed_one_way():
    assert parse_role_list("admin, owner,") == ["admin", "owner"]
    assert parse_role_list(["admin", " owner"]) == ["admin", "owner"]


async def test_owner_invitations_stay_between_owners():
    org = f"{BASE}/organization"
    auth = make_auth(plugins=[OrganizationPlugin()])
    async with make_client(auth) as owner, make_client(auth) as other:
        await sign_up(owner)
        scope = {
            "organizationId": (
                await owner.post(f"{org}/create", json={"name": "a", "slug": "a"})
            ).json()["id"]
        }
        user_id = (await sign_up(other, email="b@x.co"))["user"]["id"]
        member = await auth.adapter.create("member", {**scope, "userId": user_id, "role": "admin"})
        for email, role in (("o@x.co", "owner"), ("m@x.co", "member")):
            invite = {**scope, "email": email, "role": role}
            assert (await owner.post(f"{org}/invite-member", json=invite)).status_code == 200

        async def listed(client: Any) -> Any:
            return await client.get(f"{org}/list-invitations", params=scope)

        async def full(client: Any) -> list[str]:
            r = await client.get(f"{org}/get-full-organization", params=scope)
            return [i["email"] for i in r.json()["invitations"]]

        assert len((await listed(owner)).json()) == len(await full(owner)) == 2
        # an admin who is no owner neither sees nor resends an owner's invitation
        assert [i["email"] for i in (await listed(other)).json()] == ["m@x.co"]
        assert await full(other) == ["m@x.co"]
        again = {**scope, "email": "o@x.co", "role": "member", "resend": True}
        assert (await other.post(f"{org}/invite-member", json=again)).status_code == 403
        padded = {**scope, "email": "p@x.co", "role": "admin, owner"}
        assert (await other.post(f"{org}/invite-member", json=padded)).status_code == 403
        empty = {**scope, "email": "e@x.co", "role": " , "}
        assert (await owner.post(f"{org}/invite-member", json=empty)).json()[
            "code"
        ] == "ROLE_NOT_FOUND"

        await auth.adapter.update("member", [Where("id", member["id"])], {"role": "member"})
        assert (await listed(other)).status_code == 403
        assert await full(other) == []
