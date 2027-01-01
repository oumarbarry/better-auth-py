---
title: Passkey (WebAuthn)
---

# Passkey (WebAuthn)

WebAuthn/FIDO2 registration and authentication: Touch ID, Windows Hello,
hardware keys. Mirrors the TS `@better-auth/passkey` plugin. Requires the
`passkey` extra (`pip install "better-auth-server[passkey]"`, which pulls in
`webauthn`).

## Enable

```python
from better_auth import BetterAuth
from better_auth.plugins_ext import PasskeyPlugin

auth = BetterAuth(
    secret="a-strong-32-character-minimum-secret",
    plugins=[
        PasskeyPlugin(
            rp_id="example.com", rp_name="Example", origin="https://example.com"
        )
    ],
)
```

## Options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `rp_id` | `str \| None` | `None` (hostname of `base_url`) | The relying-party id: the registrable domain, no scheme. |
| `rp_name` | `str` | `"Better Auth"` | Human-readable relying-party name. |
| `origin` | `str \| list[str] \| None` | `None` (origin of `base_url`) | Expected WebAuthn origin(s). Without it, an origin listed exactly in `trusted_origins` is accepted too. If a wildcard in `DynamicBaseURL.allowed_hosts` covers `rp_id`, the `base_url` default does not apply: list each exact origin here or in `trusted_origins`. |
| `authenticator_selection` | `dict \| None` | `None` | WebAuthn authenticator selection criteria, e.g. `{"residentKey": "preferred", "userVerification": "preferred"}`. |
| `challenge_cookie` | `str` | `"better-auth-passkey"` | Name of the signed challenge cookie. |
| `registration` | `dict \| None` | `None` | Registration ceremony overrides. |
| `authentication` | `dict \| None` | `None` | Authentication ceremony overrides. |

## Endpoints

7 routes under `/passkey/`:

| Method | Path |
| --- | --- |
| GET | `/passkey/generate-register-options` |
| POST | `/passkey/verify-registration` |
| GET | `/passkey/generate-authenticate-options` |
| POST | `/passkey/verify-authentication` |
| GET | `/passkey/list-user-passkeys` |
| POST | `/passkey/delete-passkey` |
| POST | `/passkey/update-passkey` |

## Schema

| Table | Columns |
| --- | --- |
| `passkey` | `name`, `publicKey`, `userId`, `credentialID`, `counter`, `deviceType`, `backedUp`, `transports`, `createdAt`, `aaguid` |

## Notes

- Cross-runtime storage parity is exact: `publicKey` is standard padded base64
  of the raw COSE bytes, `credentialID` is unpadded base64url, `deviceType` is
  camelCase (`"singleDevice"`/`"multiDevice"`). A row written by the TS plugin
  verifies here and vice versa.
- Challenges are single-use: a signed cookie (max age 300s) plus a verification
  row consumed atomically on verify. A challenge only works for the ceremony
  it was created for: a registration challenge cannot finish an
  authentication, and a challenge with no ceremony type is refused with
  `CHALLENGE_NOT_FOUND`.
- `/passkey/verify-registration` accepts `createSession: true` to sign the
  user in right after the passkey is saved. The response is then the passkey
  row plus `session` and `user`, and the session cookie is set.
- `registration={"supported_algorithm_ids": [-7, -257]}` picks the COSE
  algorithms offered for new passkeys, most preferred first, and refuses a
  new passkey that uses any other one. Without it, new passkeys can use
  EdDSA (-8), ES256 (-7) or RS256 (-257). ES384 (-35) is not supported yet.
  An empty list, a repeated id or an unknown id raises `BetterAuthError` at
  startup.
- Importing `better_auth.plugins_ext` without the `passkey` extra installed
  raises `ModuleNotFoundError`.
