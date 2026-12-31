---
title: Two-Factor Authentication
---

# Two-Factor Authentication

Second-factor authentication via TOTP, emailed/SMS OTP and backup codes, with a
short-lived two-factor cookie between the password step and the code step,
trusted devices, and optional account lockout. Mirrors the TS `twoFactor()`
plugin.

## Enable

```python
from better_auth import BetterAuth
from better_auth.plugins_ext import TwoFactorPlugin

auth = BetterAuth(
    secret="a-strong-32-character-minimum-secret",
    plugins=[TwoFactorPlugin(issuer="Example")],
)
```

## Options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `issuer` | `str \| None` | `None` | Issuer shown in the authenticator app (defaults to the app name). |
| `two_factor_table` | `str` | `"twoFactor"` | Model name for the plugin's table. |
| `totp_options` | `dict \| None` | `None` | TOTP group, e.g. `{"digits": 6, "period": 30}`. |
| `otp_options` | `dict \| None` | `None` | OTP group, e.g. `{"send_otp": fn, "period": 3, "store_otp": "plain"}`. |
| `backup_code_options` | `dict \| None` | `None` | Backup-code group, e.g. `{"amount": 10, "length": 10}`. |
| `skip_verification_on_enable` | `bool` | `False` | Enable 2FA without requiring a first verified code. |
| `allow_passwordless` | `bool` | `False` | Allow enabling 2FA on accounts without a password credential. |
| `allow_unverified_email` | `bool` | `False` | Allow enabling 2FA before the user has verified their email. See below. |
| `two_factor_cookie_max_age` | `int` | `600` | Lifetime (seconds) of the sign-in challenge cookie. |
| `trust_device_max_age` | `int` | `2592000` | Lifetime (seconds) of the trusted-device cookie (30 days). |
| `account_lockout` | `dict \| None` | `None` | Lockout group (failed-attempt threshold and duration). |

Sub-option dicts use snake_case keys mirroring the TS option groups.

## Endpoints

8 routes under `/two-factor/`:

| Method | Path |
| --- | --- |
| POST | `/two-factor/enable` |
| POST | `/two-factor/disable` |
| POST | `/two-factor/get-totp-uri` |
| POST | `/two-factor/verify-totp` |
| POST | `/two-factor/send-otp` |
| POST | `/two-factor/verify-otp` |
| POST | `/two-factor/verify-backup-code` |
| POST | `/two-factor/generate-backup-codes` |

The TS server-only endpoints `/totp/generate` and
`/two-factor/view-backup-codes` are not mounted as HTTP routes; they are
exposed as plain async methods on the plugin instance:
`generate_totp_code(secret)` and `view_backup_codes(user_id)`, following the
[Email OTP](./email-otp) precedent.

## Each TOTP code works once

A code is accepted from one period before to one period after the current
one, and only once, as [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238#section-5.2)
requires. After a code is accepted, the same code fails with `INVALID_CODE` on
any later sign-in, step-up check or enrollment, even inside its window. The
user enters the next code from their app.

Each accepted code is recorded as a verification value named
`totp-used:<twoFactorId>:<step>`. Two requests sending the same code at the
same moment get one success when verification values live in the database
with the default or `"uuid"` id strategy, or in a secondary storage that
implements `increment`. With another id strategy, or a storage without
`increment`, that holds within one process only.

## Verify the email first

Since 1.2, enabling two-factor is refused while the user's email is not
verified: `/two-factor/enable`, and `/two-factor/verify-totp` or
`/two-factor/verify-otp` when they would turn it on, answer `403` with the
code `EMAIL_NOT_VERIFIED`.

The reason: anyone can sign up with someone else's address. If your app lets
unverified users sign in, that person could add a second factor, and the real
owner would be locked out once they take the address back. When the real owner
proves the email (magic link, email OTP, password reset by email), the
account's earlier access is removed, and since 1.2 that includes a second
factor: its `twoFactor` rows are deleted and `twoFactorEnabled` goes back to
`false`.

Set `allow_unverified_email=True` to allow enabling anyway, for example when
users have no real email (anonymous accounts).

## Schema

| Table | Columns |
| --- | --- |
| `user` | adds `twoFactorEnabled` |
| `twoFactor` | `secret`, `backupCodes`, `userId`, `verified`, `failedVerificationCount`, `lockedUntil` |

## Notes

- Cross-runtime storage parity: `secret` and `backupCodes` are
  XChaCha20-Poly1305 encrypted exactly like TS; a row written by the TS library
  verifies here and vice versa.
- To import a TOTP secret from another provider (they are Base32), store it
  encrypted as `base32:<secret>`, for example
  `symmetric_encrypt(secret, "base32:JBSWY3DPEHPK3PXP")`. Codes and the TOTP
  URI then use the decoded key, as in better-auth.
- `/two-factor/enable` takes `password` and an optional `method`: `"totp"`
  (the default) or `"otp"`. With `"totp"` the response is

  ```json
  {
    "method": "totp",
    "totpURI": "otpauth://...",
    "backupCodes": ["..."]
  }
  ```

  and 2FA turns on once the first code is verified (or right away with
  `skip_verification_on_enable=True`). With `"otp"` 2FA turns on at once for
  email or SMS codes, no authenticator app and no `twoFactor` row are needed,
  and the response is `{"method": "otp"}`. `"otp"` needs
  `otp_options["send_otp"]` (else a 400 `OTP_NOT_CONFIGURED`); `"totp"` fails
  with a 400 `TOTP_NOT_CONFIGURED` when `totp_options["disable"]` is set.
- Calling `/two-factor/enable` with `"totp"` after TOTP is verified returns a
  400 `TOTP_ALREADY_ENABLED`. An unfinished enrollment is restarted in place
  with a new secret and new backup codes.
- An OTP-only account (no `twoFactor` row) can sign in with an OTP. The
  account lockout only applies to accounts that have a `twoFactor` row.
- When a challenge runs out of attempts it is cancelled. If the cancel fails,
  the request fails with a 500 `FAILED_TO_INVALIDATE_TWO_FACTOR_CHALLENGE`
  instead of letting the challenge stay usable.
- Sign-in with 2FA enabled returns
  `{"twoFactorRedirect": true, "twoFactorMethods": [...]}` and sets the signed
  `two_factor` challenge cookie instead of a session.

::: warning Changed in 1.1
In 1.0, calling `/two-factor/enable` again replaced a verified TOTP secret.
It now returns `TOTP_ALREADY_ENABLED`: disable 2FA first to enroll a new
authenticator. See [Upgrade from 1.0](/migrate/from-1-0).
:::
