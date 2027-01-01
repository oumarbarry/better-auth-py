"""Core parity with better-auth v1.7.32 (1.2.0)."""

import httpx

from better_auth.config import OnAPIError
from conftest import SIGNUP, make_client, sign_up
from test_oauth_machinery import VERIFIED, _make_account, gh_auth

# --- a refresh failure keeps its cause server side (TS 02b3578af) ----------------------


async def test_refresh_failure_keeps_the_provider_error_as_cause():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(502, text="Bad Gateway")

    for path in ("/api/auth/refresh-token", "/api/auth/get-access-token"):
        seen: list[BaseException] = []

        async def on_error(error, request, seen=seen):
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


# --- compact cookie cache: JSON.stringify text, verified exactly (TS 9ec7f6cf1) ---------


def _ts_compact_value(auth, name: str, separators: tuple[str, str] = (",", ":")) -> str:
    """A compact cache as a TS server writes it: JSON.stringify keeps non-ASCII raw."""
    import json
    import time

    from better_auth.crypto import b64url_encode_nopad, sign_hmac_b64url
    from test_cookie_cache import _session_user

    session, user = _session_user()
    payload = json.loads(
        json.dumps(
            {"session": session, "user": {**user, "name": name}, "updatedAt": 1, "version": "1"},
            default=lambda d: d.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        )
    )
    expires_at = int(time.time() * 1000) + 60_000

    def stringify(value):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    signature = sign_hmac_b64url(auth.secret, stringify({**payload, "expiresAt": expires_at}))
    envelope = {"session": payload, "expiresAt": expires_at, "signature": signature}
    text = json.dumps(envelope, ensure_ascii=False, separators=separators)
    return b64url_encode_nopad(text.encode())


async def test_compact_cache_from_ts_with_a_non_ascii_name_verifies():
    from better_auth.cookie_cache import get_cookie_cache
    from test_cookie_cache import _cached_auth, _request_with_cache

    auth = _cached_auth()
    cached = get_cookie_cache(auth, _request_with_cache(auth, _ts_compact_value(auth, "Zoë")))
    assert cached is not None and cached["user"]["name"] == "Zoë"


async def test_compact_cache_written_here_signs_the_raw_utf8_text():
    from better_auth.cookie_cache import make_cache_value
    from better_auth.crypto import b64url_decode_nopad
    from test_cookie_cache import _cached_auth, _session_user

    auth = _cached_auth()
    session, user = _session_user()
    value = make_cache_value(auth, session, {**user, "name": "Zoë"})
    assert '"name":"Zoë"' in b64url_decode_nopad(value).decode()


async def test_compact_cache_text_that_does_not_serialize_back_is_refused():
    from better_auth.cookie_cache import get_cookie_cache
    from test_cookie_cache import _cached_auth, _request_with_cache

    auth = _cached_auth()
    spaced = _ts_compact_value(auth, "Ada", separators=(", ", ": "))
    assert get_cookie_cache(auth, _request_with_cache(auth, spaced)) is None


# --- update hooks and verification updates (TS fcd3cbf4a) -----------------------------


def _ia(**kwargs):
    from better_auth.adapters.memory import MemoryAdapter
    from better_auth.internal_adapter import InternalAdapter
    from better_auth.schema import CORE_SCHEMA

    adapter = MemoryAdapter()
    adapter.init(CORE_SCHEMA)
    return InternalAdapter(adapter, **kwargs)


def _in_a_minute():
    from datetime import datetime, timedelta, timezone

    return datetime.now(timezone.utc) + timedelta(minutes=1)


async def test_update_after_hooks_do_not_run_when_no_row_matched():
    seen: list = []
    ia = _ia(database_hooks={"user": {"update": {"after": seen.append}}})
    assert await ia.update_user("missing", {"name": "X"}) is None
    assert seen == []


async def test_update_verification_returns_none_when_the_value_is_gone_or_vetoed():
    from better_auth.secondary_storage import MemorySecondaryStorage

    # secondary storage only: no stored value
    ia = _ia(secondary_storage=MemorySecondaryStorage())
    assert await ia.update_verification_by_identifier("nope", {"value": "x"}) is None
    # a verification.update.before veto, in each storage layout
    veto = {"verification": {"update": {"before": lambda data: False}}}
    for kwargs in (
        {},
        {"secondary_storage": MemorySecondaryStorage()},
        {"secondary_storage": MemorySecondaryStorage(), "verification_store_in_database": True},
    ):
        ia = _ia(database_hooks=veto, **kwargs)
        await ia.create_verification_value(
            {"identifier": "id1", "value": "old", "expiresAt": _in_a_minute()}
        )
        assert await ia.update_verification_by_identifier("id1", {"value": "new"}) is None, kwargs
        row = await ia.find_verification_value("id1")
        assert row is not None and row["value"] == "old", kwargs


async def test_update_verification_runs_update_hooks_on_secondary_storage():
    from better_auth.secondary_storage import MemorySecondaryStorage

    seen: list = []
    hooks = {
        "verification": {
            "update": {
                "before": lambda data: {"data": {"value": "hooked"}},
                "after": seen.append,
            }
        }
    }
    ia = _ia(database_hooks=hooks, secondary_storage=MemorySecondaryStorage())
    await ia.create_verification_value(
        {"identifier": "id1", "value": "old", "expiresAt": _in_a_minute()}
    )
    updated = await ia.update_verification_by_identifier("id1", {"value": "new"})
    assert updated is not None and updated["value"] == "hooked"
    assert len(seen) == 1 and seen[0]["value"] == "hooked"
    row = await ia.find_verification_value("id1")
    assert row is not None and row["value"] == "hooked"


async def test_update_verification_changes_the_cache_only_after_the_database():
    from better_auth.adapters.base import Where
    from better_auth.secondary_storage import MemorySecondaryStorage

    ss = MemorySecondaryStorage()
    ia = _ia(secondary_storage=ss, verification_store_in_database=True)
    await ia.create_verification_value(
        {"identifier": "id1", "value": "old", "expiresAt": _in_a_minute()}
    )
    await ia.adapter.delete_many("verification", [Where("identifier", "id1")])
    assert await ia.update_verification_by_identifier("id1", {"value": "new"}) is None
    cached = await ss.get("verification:id1")
    assert cached is not None and '"value":"old"' in cached


# --- after-commit work: one raising hook no longer skips the rest (55513e853, 47a77c0fd)


async def _user_with_cached_session(ia):
    user = await ia.create_user({"name": "Ada", "email": "ada@x.com"}, force_allow_id=True)
    assert user is not None
    session = await ia.create_session(user["id"])
    assert session is not None
    return user, session


def _raise(*_):
    raise RuntimeError("after hook failed")


async def test_a_raising_after_hook_does_not_keep_cached_sessions_on_delete_user():
    import pytest

    from better_auth.secondary_storage import MemorySecondaryStorage

    ss = MemorySecondaryStorage()
    hooks = {"user": {"delete": {"after": _raise}}}
    ia = _ia(secondary_storage=ss, store_session_in_database=True, database_hooks=hooks)
    user, session = await _user_with_cached_session(ia)
    with pytest.raises(RuntimeError, match="after hook failed"):
        await ia.delete_user(user["id"])
    assert await ss.get(session["token"]) is None


async def test_a_raising_session_after_hook_does_not_keep_cached_sessions():
    import pytest

    from better_auth.secondary_storage import MemorySecondaryStorage

    ss = MemorySecondaryStorage()
    hooks = {"session": {"delete": {"after": _raise}}}
    ia = _ia(secondary_storage=ss, store_session_in_database=True, database_hooks=hooks)
    user, session = await _user_with_cached_session(ia)
    with pytest.raises(RuntimeError, match="after hook failed"):
        await ia.delete_user_sessions(user["id"])
    assert await ss.get(session["token"]) is None


async def test_after_commit_failures_raise_the_first_and_log_the_rest(caplog):
    import pytest

    calls: list[str] = []

    def first(row):
        calls.append("first")
        raise RuntimeError("first")

    def second(row):
        calls.append("second")
        raise RuntimeError("second")

    async def handled():
        second(None)

    ia = _ia(database_hooks=[{"user": {"create": {"after": first}}}])

    async def work(tx):
        await tx.create_user({"name": "A", "email": "a@x.com"})
        # handled work (the cached-session revocation kind) still runs after a failure
        await tx._after_commit(handled, handled=True)

    with caplog.at_level("ERROR", logger="better_auth"), pytest.raises(RuntimeError, match="first"):
        await ia.transaction(work)
    assert calls == ["first", "second"]
    assert "Failed to run an after-commit hook" in caplog.text


# --- a vetoed verification row hands nothing out (TS bde96d18d) -------------------------

_VETO = {"verification": {"create": {"before": lambda data: False}}}


async def test_vetoed_reset_token_is_not_sent_and_the_reply_is_unchanged():
    from better_auth.config import EmailAndPassword
    from conftest import make_auth

    sent: list = []

    async def send(user, url, token):
        sent.append(token)

    auth = make_auth(
        email_and_password=EmailAndPassword(enabled=True, send_reset_password=send),
        database_hooks=_VETO,
    )
    async with make_client(auth) as client:
        await sign_up(client)
        r = await client.post("/api/auth/request-password-reset", json={"email": SIGNUP["email"]})
        unknown = await client.post(
            "/api/auth/request-password-reset", json={"email": "nobody@b.com"}
        )
    assert r.status_code == 200 and r.json() == unknown.json()
    assert sent == []


async def test_vetoed_delete_account_token_fails_with_failed_to_create_verification():
    from test_user_management import delete_user_auth

    sent: list = []

    async def send_delete(user, url, token):
        sent.append(token)

    auth, _events = delete_user_auth(send_delete_account_verification=send_delete)
    async with make_client(auth) as client:
        await sign_up(client)
        auth.internal.hooks = [*auth.internal.hooks, _VETO]
        r = await client.post("/api/auth/delete-user", json={})
    assert r.status_code == 500 and r.json()["code"] == "FAILED_TO_CREATE_VERIFICATION", r.text
    assert r.json()["message"] == "Unable to create verification"
    assert sent == []


# --- /revoke-session reports a veto and expires the current cookies (7e229f009, 946177e50)


def _expires_session_cookies(response) -> bool:
    cookies = response.headers.get_list("set-cookie")
    return any(c.startswith("better-auth.session_token=;") and "Max-Age=0" in c for c in cookies)


async def test_revoke_session_answers_false_when_a_hook_vetoes_the_delete():
    from conftest import make_auth

    auth = make_auth()
    async with make_client(auth) as client:
        signup = await sign_up(client)
        auth.internal.hooks = [*auth.internal.hooks, {"session": {"delete": {"before": _no}}}]
        r = await client.post("/api/auth/revoke-session", json={"token": signup["token"]})
    assert r.status_code == 200 and r.json() == {"status": False}
    assert not _expires_session_cookies(r)


def _no(*_):
    return False


async def test_revoking_the_current_session_or_all_sessions_expires_the_cookies():
    from conftest import make_auth

    for path in ("/api/auth/revoke-session", "/api/auth/revoke-sessions"):
        auth = make_auth()
        async with make_client(auth) as client:
            signup = await sign_up(client)
            r = await client.post(path, json={"token": signup["token"]})
        assert r.status_code == 200 and r.json() == {"status": True}
        assert _expires_session_cookies(r), path


async def test_revoking_another_session_keeps_the_cookies():
    from conftest import make_auth

    auth = make_auth()
    async with make_client(auth) as client:
        signup = await sign_up(client)
        other = await auth.internal.create_session(signup["user"]["id"])
        assert other is not None
        r = await client.post("/api/auth/revoke-session", json={"token": other["token"]})
    assert r.json() == {"status": True} and not _expires_session_cookies(r)


# --- getAccountFields: a provider stores declared account fields (TS ae6584c7d) ---------


def _account_fields_auth(get_account_fields, **account_kwargs):
    from better_auth.config import AccountOptions
    from better_auth.oauth.providers import GitHub
    from better_auth.schema import Field
    from conftest import make_auth
    from test_oauth_machinery import github_http

    return make_auth(
        social_providers={
            "github": GitHub(
                client_id="cid", client_secret="cs", get_account_fields=get_account_fields
            )
        },
        http_client=github_http(VERIFIED),
        account=AccountOptions(
            additional_fields={
                "providerEmail": Field("string", required=False),
                "role": Field("string", required=False, input=False),
            },
            **account_kwargs,
        ),
    )


async def _github_account(auth):
    from better_auth.adapters.base import Where

    return await auth.adapter.find_one("account", [Where("providerId", "github")])


async def test_get_account_fields_are_stored_on_create_and_on_sign_in():
    from test_oauth_machinery import start_and_callback

    calls: list = []

    async def fields(tokens, info):
        calls.append(info.email)
        return {
            "providerEmail": f"{info.email}#{len(calls)}",
            "role": "admin",  # input: false, ignored
            "accountId": "rebound",  # reserved, ignored
            "accessToken": "forged",  # reserved, ignored
            "undeclared": "x",  # not a declared field, ignored
        }

    auth = _account_fields_auth(fields)
    async with make_client(auth) as client:
        r = await start_and_callback(client)
        assert r.status_code == 302, r.text
        account = await _github_account(auth)
        assert account is not None
        assert account["providerEmail"] == f"{SIGNUP['email']}#1"
        assert account.get("role") is None and account["accountId"] == "4242"
        assert account["accessToken"] != "forged" and "undeclared" not in account
        await start_and_callback(client)  # a returning user: the fields are updated
    account = await _github_account(auth)
    assert account is not None and account["providerEmail"] == f"{SIGNUP['email']}#2"


async def test_get_account_fields_wait_for_update_account_on_sign_in():
    from test_oauth_machinery import start_and_callback

    n = {"calls": 0}

    def fields(tokens, info):
        n["calls"] += 1
        return {"providerEmail": str(n["calls"])}

    auth = _account_fields_auth(fields, update_account_on_sign_in=False)
    async with make_client(auth) as client:
        await start_and_callback(client)
        await start_and_callback(client)
    account = await _github_account(auth)
    assert account is not None and account["providerEmail"] == "1"


async def test_get_account_fields_none_stores_nothing_and_an_error_redirects():
    from test_oauth_machinery import start_and_callback

    auth = _account_fields_auth(lambda tokens, info: None)
    async with make_client(auth) as client:
        assert (await start_and_callback(client)).status_code == 302
    account = await _github_account(auth)
    assert account is not None and account.get("providerEmail") is None

    def broken(tokens, info):
        raise RuntimeError("boom")

    auth = _account_fields_auth(broken)
    async with make_client(auth) as client:
        r = await start_and_callback(client)
    assert "error=unable_to_get_user_info" in r.headers["location"]
    assert await _github_account(auth) is None


# --- the authorization endpoint keeps its own query (TS 69e14d89b, ddcb9a25e) ----------


def _authorize(endpoint: str, **kwargs) -> str:
    from better_auth.oauth.machinery import build_authorization_url

    return build_authorization_url(
        authorization_endpoint=endpoint,
        client_id="client-123",
        state="state-xyz",
        redirect_uri="https://app/cb",
        **kwargs,
    )


def _query(url: str) -> str:
    return url.split("?", 1)[1]


def test_authorization_endpoint_query_text_is_kept_and_params_replace_same_names():
    from urllib.parse import parse_qs

    url = _authorize("https://idp.example/authorize?tenant=acme%20inc&value=~")
    assert _query(url).startswith("tenant=acme%20inc&value=~&response_type=code&")
    assert parse_qs(_query(url))["client_id"] == ["client-123"]

    url = _authorize("https://idp.example/authorize?prompt=login&tenant=acme%20inc", prompt="c")
    assert _query(url).startswith("tenant=acme%20inc&response_type=")
    assert parse_qs(_query(url))["prompt"] == ["c"]


def test_authorization_endpoint_query_keeps_empty_segments_and_odd_names():
    from urllib.parse import parse_qs

    url = _authorize("https://idp.example/authorize?tenant=acme&&value=~&&prompt=login", prompt="c")
    assert _query(url).startswith("tenant=acme&&value=~&&response_type=")
    assert parse_qs(_query(url))["prompt"] == ["c"]
    assert _query(_authorize("https://idp.example/authorize?prompt=login&", prompt="c")).startswith(
        "&response_type="
    )
    url = _authorize("https://idp.example/authorize?tenant=acme&?", additional_params={"?": "new"})
    assert _query(url).startswith("tenant=acme&response_type=")
    assert parse_qs(_query(url))["?"] == ["new"]
    url = _authorize("https://idp.example/authorize??state=stale")
    assert _query(url).startswith("?state=stale&response_type=")
    assert parse_qs(_query(url))["state"] == ["state-xyz"]
    assert _authorize("https://idp.example/authorize#frag").endswith("#frag")


# --- token endpoint headers: one value per name, client auth wins (fb48efe10, c3a94c546)


def _token_http(seen: list):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get_list("authorization"))
        seen.append(request.headers.get("x-tenant"))
        return httpx.Response(200, json={"access_token": "t"})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_caller_headers_in_any_casing_are_replaced_by_client_auth():
    from better_auth.oauth.machinery import exchange_code, refresh_access_token

    seen: list = []
    caller = {"Authorization": "Bearer caller", "X-Tenant": "acme"}
    await exchange_code(
        _token_http(seen),
        token_endpoint="https://idp/token",
        code="c",
        redirect_uri="https://app/cb",
        client_id="cid",
        client_secret="cs",
        authentication="basic",
        headers=caller,
    )
    await refresh_access_token(
        _token_http(seen),
        token_endpoint="https://idp/token",
        refresh_token="r",
        client_id="cid",
        client_secret="cs",
        authentication="basic",
        headers=caller,
    )
    basic = seen[0]
    assert len(basic) == 1 and basic[0].startswith("Basic "), seen
    assert seen == [basic, "acme", basic, "acme"]


async def test_a_custom_token_auth_hook_replaces_caller_headers_in_any_casing():
    from better_auth.oauth.machinery import TokenEndpointAuth, exchange_code

    def customize(request):
        request["headers"]["Authorization"] = "Custom hook"

    seen: list = []
    await exchange_code(
        _token_http(seen),
        token_endpoint="https://idp/token",
        code="c",
        redirect_uri="https://app/cb",
        client_id="cid",
        client_secret="",
        headers={"authorization": "Bearer caller"},
        token_endpoint_auth=TokenEndpointAuth("custom", customize_request=customize),
    )
    assert seen[0] == ["Custom hook"]


# --- a failing sign-up verification email keeps the sign-up (TS 1c3410a5c) --------------


async def test_a_raising_sign_up_verification_email_is_logged_and_the_sign_up_kept(caplog):
    from better_auth.config import EmailAndPassword, EmailVerification
    from conftest import make_auth

    async def send(user, url, token):
        raise RuntimeError("mail server down")

    auth = make_auth(
        email_and_password=EmailAndPassword(enabled=True),
        email_verification=EmailVerification(send_on_sign_up=True, send_verification_email=send),
    )
    async with make_client(auth) as client:
        with caplog.at_level("ERROR", logger="better_auth"):
            r = await client.post("/api/auth/sign-up/email", json=SIGNUP)
    assert r.status_code == 200, r.text
    assert "mail server down" in caplog.text
    assert await auth.internal.find_user_by_email(SIGNUP["email"]) is not None


# --- expired verification rows are swept, at most once a minute (TS b77e78341) ----------


async def test_expired_verification_rows_are_swept_at_most_once_a_minute():
    from datetime import datetime, timedelta, timezone

    ia = _ia()
    past = datetime.now(timezone.utc) - timedelta(minutes=1)
    for identifier in ("a", "b"):
        await ia.create_verification_value(
            {"identifier": identifier, "value": "v", "expiresAt": past}
        )
    await ia.create_verification_value(
        {"identifier": "live", "value": "v", "expiresAt": _in_a_minute()}
    )
    assert await ia.find_verification_value("live") is not None  # the sweep runs here
    assert await ia.adapter.count("verification") == 1
    for identifier in ("a", "b"):
        await ia.create_verification_value(
            {"identifier": identifier, "value": "v", "expiresAt": past}
        )
    found = await ia.find_verification_value("a")  # within the minute: only "a" goes
    assert found is not None and found["identifier"] == "a"
    assert await ia.find_verification_value("a") is None
    assert {r["identifier"] for r in await ia.adapter.find_many("verification")} == {"b", "live"}


async def test_disable_cleanup_keeps_expired_verification_rows():
    from datetime import datetime, timedelta, timezone

    ia = _ia(verification_disable_cleanup=True)
    past = datetime.now(timezone.utc) - timedelta(minutes=1)
    await ia.create_verification_value({"identifier": "a", "value": "v", "expiresAt": past})
    await ia.find_verification_value("a")
    assert await ia.adapter.count("verification") == 1
