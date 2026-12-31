---
title: Kakao
---

# Kakao

Kakao Login OAuth2 with PKCE and ID token sign-in.

## Configure

```python
from better_auth import BetterAuth
from better_auth.oauth.providers_ext import Kakao

auth = BetterAuth(
    secret=...,
    social_providers={
        "kakao": Kakao(client_id="…", client_secret="…"),
    },
)
```

Or name-keyed (no import):

```python
auth = BetterAuth(
    secret=...,
    social_providers={
        "kakao": {"client_id": "…", "client_secret": "…"},
    },
)
```

## Options

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `client_id` | `str \| list[str]` | required | The Kakao REST API key. With a list, the first one signs in and an ID token may name any of them. |
| `client_secret` | `str` | required | |

All shared [`ProviderConfig` options](/providers/#per-provider-options) apply.

## Notes

- Default scopes: `account_email profile_image profile_nickname`.
- Register `{base_url}{base_path}/callback/kakao` as the redirect URI in the Kakao developers console.
- The profile is nested under `kakao_account` (and `kakao_account.profile`): nickname, `profile_image_url`/`thumbnail_image_url`, email.
- `email_verified` is the AND of Kakao's `is_email_valid` and `is_email_verified` flags.
- The redirect flow uses PKCE (S256) and forwards `loginHint`.
- ID tokens are verified against `https://kauth.kakao.com/.well-known/jwks.json` with issuer `https://kauth.kakao.com`, RS256 only. Turn on OpenID Connect for your app in the Kakao console to get them. The token's `sub` is the same id as the redirect flow's, so both reach the same account. An ID token carries no email verification status, so `email_verified` is false on that path.
