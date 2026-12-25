---
title: Organization
---

# Organization

Organizations, members, invitations, teams, and dynamic access control (the
largest plugin in the set). Mirrors the TS `organization()` plugin.

## Enable

```python
from better_auth import BetterAuth
from better_auth.access_control import (
    ORG_DEFAULT_ROLES,
    ORG_DEFAULT_STATEMENTS,
    create_access_control,
)
from better_auth.plugins_ext import OrganizationPlugin

ac = create_access_control(
    {**ORG_DEFAULT_STATEMENTS, "project": ["create", "share", "update", "delete"]}
)
admin = ac.new_role(
    {**ORG_DEFAULT_ROLES["admin"].statements, "project": ["create", "update", "delete"]}
)

auth = BetterAuth(
    secret="a-strong-32-character-minimum-secret",
    plugins=[
        OrganizationPlugin(
            ac=ac,
            roles={**ORG_DEFAULT_ROLES, "admin": admin},
            creator_role="owner",
        )
    ],
)
```

## Options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `allow_user_to_create_organization` | `bool \| callable` | `True` | Gate organization creation, statically or per user. |
| `organization_limit` | `int \| callable \| None` | `None` | Max organizations a user may create. |
| `creator_role` | `str` | `"owner"` | Role given to the creating member. |
| `membership_limit` | `int \| callable` | `100` | Max members per organization. |
| `ac` | `AccessControl \| None` | `None` | Access-control statement set backing `roles`. |
| `roles` | `dict[str, Role] \| None` | `None` | Custom role definitions. They replace the default `owner`, `admin` and `member` roles: include `ORG_DEFAULT_ROLES` to keep them. |
| `dynamic_access_control` | `dict \| None` | `None` | Enable per-organization roles stored in the database. |
| `disable_organization_deletion` | `bool` | `False` | Reject `/organization/delete`. |
| `invitation_expires_in` | `int` | `172800` | Invitation lifetime in seconds (2 days). |
| `invitation_limit` | `int \| callable \| None` | `100` | Max pending invitations per inviter. |
| `cancel_pending_invitations_on_re_invite` | `bool` | `False` | Cancel a previous pending invitation when re-inviting the same email. |
| `require_email_verification_on_invitation` | `bool \| None` | `None` | Require a verified email to read, accept or reject an invitation. `None` requires it only when invitation ids can be guessed (`generate_id` set to anything but the default or `"uuid"`). |
| `send_invitation_email` | `callable \| None` | `None` | `(data) -> None`, called when an invitation is created. |
| `teams` | `dict \| None` | `None` | Team support, gated on `{"enabled": True}` (plus team options). |
| `organization_hooks` | `dict[str, callable] \| None` | `None` | Lifecycle hooks, snake_case keys (`before_create_organization`, ...); `before_*` hooks may return `{"data": {...}}` to merge. |
| `additional_fields` | `dict \| None` | `None` | Extra schema fields per organization table. |

## Endpoints

21 core routes under `/organization/`:

| Method | Path |
| --- | --- |
| POST | `/organization/create` |
| POST | `/organization/update` |
| POST | `/organization/delete` |
| POST | `/organization/set-active` |
| GET | `/organization/get-organization` |
| GET | `/organization/get-full-organization` |
| GET | `/organization/list` |
| POST | `/organization/check-slug` |
| POST | `/organization/leave` |
| GET | `/organization/list-members` |
| POST | `/organization/remove-member` |
| POST | `/organization/update-member-role` |
| GET | `/organization/get-active-member` |
| POST | `/organization/has-permission` |
| POST | `/organization/invite-member` |
| POST | `/organization/accept-invitation` |
| POST | `/organization/reject-invitation` |
| POST | `/organization/cancel-invitation` |
| GET | `/organization/get-invitation` |
| GET | `/organization/list-invitations` |
| GET | `/organization/list-user-invitations` |

With `teams={"enabled": True}`, 9 more:

| Method | Path |
| --- | --- |
| POST | `/organization/create-team` |
| POST | `/organization/update-team` |
| POST | `/organization/remove-team` |
| GET | `/organization/list-teams` |
| POST | `/organization/set-active-team` |
| GET | `/organization/list-user-teams` |
| GET | `/organization/list-team-members` |
| POST | `/organization/add-team-member` |
| POST | `/organization/remove-team-member` |

`GET /organization/get-organization` returns the organization row only, without
members or invitations. It takes `organizationId` or `organizationSlug` and
falls back to the active organization (a `null` body when there is none).

`GET /organization/list-user-teams` accepts `userId` and `organizationId`. A
caller with the `member:update` permission in that organization can list
another member's teams. Without parameters it lists the caller's own teams.

## Schema

| Table | Columns |
| --- | --- |
| `organization` | `id`, `name`, `slug`, `logo`, `metadata`, `createdAt` |
| `member` | `id`, `organizationId`, `userId`, `role`, `createdAt` |
| `invitation` | `id`, `organizationId`, `email`, `role`, `status`, `expiresAt`, `createdAt`, `inviterId` |
| `session` | adds `activeOrganizationId` |

With teams enabled: `team`, `teamMember` tables, `invitation.teamId` and
`session.activeTeamId`. `team.memberCount` and `teamMember.membershipKey` back
atomic team capacity checks. Both are internal: never accepted as input and
never returned.

::: warning Changed in 1.1
`team.memberCount` and `teamMember.membershipKey` are new columns. Run your
migrations. Existing teams resync their count on the next join. See
[Upgrade from 1.0](/migrate/from-1-0).
:::

## Notes

- `metadata` is stored as a JSON string column, identical to TS, so a Python
  and a TS app can share the database.
- Deleting an organization cascades to members, invitations and teams; the
  cascade is not wrapped in a transaction here (a deliberate simplification:
  the MemoryAdapter has no transactions; TS wraps it in one).
- Accepting an invitation is a guarded compare-and-set on its `pending`
  status: of two concurrent accepts, the loser gets `INVITATION_NOT_FOUND`
  instead of a success. A failed accept rolls the status back the same way.
- Team member limits reserve a seat on `team.memberCount` before adding the
  member, so a full team refuses the request. The limit on the number of
  teams is still checked with count-then-create, which races under heavy
  concurrency, the same known FIXME as TS.
- For instance-wide (non-organization) roles, see [Admin](./admin).
