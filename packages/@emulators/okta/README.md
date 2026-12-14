# @emulators/okta

Okta identity provider emulation with OAuth 2.0 / OIDC, user management, groups, apps, and authorization servers.

Part of [emulate](https://github.com/vercel-labs/emulate) — local drop-in replacement services for CI and no-network sandboxes.

## Install

```bash
npm install @emulators/okta
```

## Endpoints

### OAuth / OIDC

Default org server and custom authorization server paths (`/oauth2/:authServerId/...`):

- `GET /.well-known/openid-configuration` — OIDC discovery (default)
- `GET /oauth2/:authServerId/.well-known/openid-configuration` — per-server discovery
- `GET /oauth2/v1/keys` — JSON Web Key Set (JWKS)
- `GET /oauth2/v1/authorize` — authorization endpoint
- `POST /oauth2/v1/token` — token endpoint
- `GET /oauth2/v1/userinfo` — user info
- `POST /oauth2/v1/revoke` — token revocation
- `POST /oauth2/v1/introspect` — token introspection
- `GET /oauth2/v1/logout` — end session

### Users
- `GET /api/v1/users` — list users
- `POST /api/v1/users` — create user
- `GET /api/v1/users/me` — current user (from token)
- `GET /api/v1/users/:userId` — get user
- `PUT /api/v1/users/:userId` — replace user
- `POST /api/v1/users/:userId` — partial update
- `DELETE /api/v1/users/:userId` — delete user
- `GET /api/v1/users/:userId/groups` — list user groups
- `POST /api/v1/users/:userId/lifecycle/activate` — activate
- `POST /api/v1/users/:userId/lifecycle/deactivate` — deactivate
- `POST /api/v1/users/:userId/lifecycle/suspend` — suspend
- `POST /api/v1/users/:userId/lifecycle/unsuspend` — unsuspend
- `POST /api/v1/users/:userId/lifecycle/reactivate` — reactivate

### Groups
- `GET /api/v1/groups` — list groups
- `POST /api/v1/groups` — create group
- `GET /api/v1/groups/:groupId` — get group
- `PUT /api/v1/groups/:groupId` — update group
- `DELETE /api/v1/groups/:groupId` — delete group
- `GET /api/v1/groups/:groupId/users` — list group members
- `PUT /api/v1/groups/:groupId/users/:userId` — add user to group
- `DELETE /api/v1/groups/:groupId/users/:userId` — remove user from group

### Apps
- `GET /api/v1/apps` — list apps
- `POST /api/v1/apps` — create app
- `GET /api/v1/apps/:appId` — get app
- `PUT /api/v1/apps/:appId` — update app
- `DELETE /api/v1/apps/:appId` — delete app
- `GET /api/v1/apps/:appId/users` — list assigned users
- `PUT /api/v1/apps/:appId/users/:userId` — assign user
- `DELETE /api/v1/apps/:appId/users/:userId` — unassign user
- `POST /api/v1/apps/:appId/lifecycle/activate` — activate app
- `POST /api/v1/apps/:appId/lifecycle/deactivate` — deactivate app

### Authorization Servers
- `GET /api/v1/authorizationServers` — list
- `POST /api/v1/authorizationServers` — create
- `GET /api/v1/authorizationServers/:authServerId` — get
- `PUT /api/v1/authorizationServers/:authServerId` — update
- `DELETE /api/v1/authorizationServers/:authServerId` — delete
- `POST /api/v1/authorizationServers/:authServerId/lifecycle/activate` — activate
- `POST /api/v1/authorizationServers/:authServerId/lifecycle/deactivate` — deactivate

### Sessions

Signing in on the sign-in page opens an Okta session, kept in the `idx` cookie (`HttpOnly`, `Secure`, `SameSite=None`). A later authorize request with that cookie signs the user in without the sign-in page, unless it asks `prompt=login` or the last sign-in is older than its `max_age`; `prompt=none` without a session returns `error=login_required` to the redirect URI. A session ends after 120 minutes without use or 24 hours after it opened (the default global session policy). Logout with an `id_token_hint` for the session's user ends the session and clears the cookie, and leaves the user's tokens valid. Revoking a session, revoking a user's sessions, deactivating or suspending the user, and a password reset or change with `revokeSessions` end them too (`revokeSessions` keeps the session the request is made in, and the user's tokens); an expired session leaves no record, as in Okta. The System Log ties a session's events together with its id in `authenticationContext.externalSessionId`, and records `user.session.end` for each session a logout or an administrator ends, then `user.session.clear` when an administrator revokes all of a user's sessions, deactivates or suspends the user, or resets or changes their password with `revokeSessions`.

- `GET /api/v1/sessions/:sessionId` — get a session
- `POST /api/v1/sessions/:sessionId/lifecycle/refresh` — refresh a session's expiry
- `DELETE /api/v1/sessions/:sessionId` — revoke a session

### Factors and passwords

Users can be seeded with a `password` and with active `token:software:totp` factors (`factors`: `user_okta_id`, `provider` `GOOGLE` or `OKTA`, base32 `shared_secret`). Enrolling returns the shared secret; activating checks the six-digit TOTP code (30 second steps) and answers `403` with `E0000068` for a wrong one. Other factor types are refused with `400`. Factor changes are recorded in the System Log as `user.mfa.factor.activate` and `user.mfa.factor.deactivate`, one for each factor a reset removes, as Identity Engine records them.

- `GET /api/v1/users/:userId/factors` — list enrolled factors
- `POST /api/v1/users/:userId/factors` — enroll a `token:software:totp` factor
- `GET /api/v1/users/:userId/factors/:factorId` — get a factor
- `POST /api/v1/users/:userId/factors/:factorId/lifecycle/activate` — activate with `{ "passCode": "123456" }`
- `DELETE /api/v1/users/:userId/factors/:factorId` — unenroll a factor
- `POST /api/v1/users/:userId/lifecycle/reset_factors` — unenroll all factors

Password operations move the user between `ACTIVE`, `RECOVERY`, `PASSWORD_EXPIRED` and `LOCKED_OUT`, and only `ACTIVE` users can sign in. `reset_password` and `expire_password` answer `403` with `E0000017` for a `STAGED`, `SUSPENDED` or `DEPROVISIONED` user. `reset_password` sends no email (it answers `{}`): with `sendEmail=false` it returns a `resetPasswordUrl`, which the emulator does not serve; the user leaves `RECOVERY` by changing their password. Passwords are not checked against a password policy. Changes are recorded as `user.account.reset_password`, `user.account.expire_password`, `user.account.unlock_by_admin` and `user.account.update_password`.

- `POST /api/v1/users/:userId/lifecycle/reset_password` — reset a password (`sendEmail`, `revokeSessions`)
- `POST /api/v1/users/:userId/lifecycle/expire_password` — expire a password
- `POST /api/v1/users/:userId/lifecycle/unlock` — unlock a `LOCKED_OUT` user
- `POST /api/v1/users/:userId/credentials/change_password` — change a password, checking the old one (`revokeSessions`)

### Administrator roles

Standard administrator roles assigned to users (`API_ACCESS_MANAGEMENT_ADMIN`, `APP_ADMIN`, `GROUP_MEMBERSHIP_ADMIN`, `HELP_DESK_ADMIN`, `ORG_ADMIN`, `READ_ONLY_ADMIN`, `REPORT_ADMIN`, `SUPER_ADMIN`, `USER_ADMIN`), seeded with `role_assignments`. Assigning a role the user already holds returns `409` with `E0000090`. Each change is recorded in the System Log: `user.account.privilege.grant` with the roles the user holds after it, or `user.account.privilege.revoke` when the user has none left. Roles are not enforced on management calls.

- `GET /api/v1/users/:userId/roles` — list a user's role assignments
- `POST /api/v1/users/:userId/roles` — assign a standard role (`{ "type": "HELP_DESK_ADMIN" }`)
- `GET /api/v1/users/:userId/roles/:roleAssignmentId` — get a role assignment
- `DELETE /api/v1/users/:userId/roles/:roleAssignmentId` — unassign a role

### API tokens

API tokens seeded with `api_tokens` (`token`, `name`, `user_okta_id`, optional `id`) authenticate `SSWS` calls as the user who created them, and the System Log records their id. A token unused for 30 days, revoked, or whose user is deactivated is refused with `401` and `E0000011`, in permissive mode too. Revocations are recorded as `system.api_token.revoke`. Tokens from the global `tokens` config keep working as before and are not listed.

- `GET /api/v1/api-tokens` — list active API token metadata
- `GET /api/v1/api-tokens/:apiTokenId` — get an API token's metadata
- `DELETE /api/v1/api-tokens/:apiTokenId` — revoke an API token
- `DELETE /api/v1/api-tokens/current` — revoke the API token of the request

### Policies and network zones

Policies of every type and their rules are stored with their `conditions`, `settings` and `actions` as given, and network zones (`IP`, `DYNAMIC`, `DYNAMIC_V2`) with their addresses and locations. The emulator does not enforce them: sign-in and API calls are not checked against policies or zones. Changes are recorded in the System Log as `policy.lifecycle.*`, `policy.rule.*` (the policy, then the rule, as targets; app sign-in and profile enrollment policies as `RuleSetEntity` and `RuleEntity`), with the changed name, description, priority and group count in `changeDetails` on `policy.lifecycle.update`, and `zone.*` (with the zone's definition in `debugData.zoneData`).

- `GET /api/v1/policies?type=:type` — list policies of a type (`status`, `q`)
- `POST /api/v1/policies` — create a policy
- `GET`, `PUT`, `DELETE /api/v1/policies/:policyId` — get, replace, delete a policy
- `POST /api/v1/policies/:policyId/lifecycle/activate` and `deactivate`
- `GET`, `POST /api/v1/policies/:policyId/rules` — list, create rules
- `GET`, `PUT`, `DELETE /api/v1/policies/:policyId/rules/:ruleId` — get, replace, delete a rule
- `POST /api/v1/policies/:policyId/rules/:ruleId/lifecycle/activate` and `deactivate`
- `GET`, `POST /api/v1/zones` — list, create network zones
- `GET`, `PUT`, `DELETE /api/v1/zones/:zoneId` — get, replace, delete a zone (an `ACTIVE` zone cannot be deleted)
- `POST /api/v1/zones/:zoneId/lifecycle/activate` and `deactivate`

### Event hooks and log streams

Event hooks are created `ACTIVE` and `UNVERIFIED`. Verifying one sends Okta's one-time `GET` with an `x-okta-verification-challenge` header, which the endpoint must echo as `{"verification": "..."}`; an active, verified hook then receives the event-hook-eligible events it subscribes to, batched, as `POST` requests in Okta's `com.okta.event_hook` envelope with its headers and authentication header. Requests time out after 3 seconds and are retried once (deliveries only on timeouts and `5xx` answers); a failed delivery is recorded as `event_hook.delivery`. Okta requires HTTPS endpoints; the emulator also accepts `http://` on the loopback interface. Changing a hook's channel requires a new verification, and only inactive hooks can be deleted.

- `GET`, `POST /api/v1/eventHooks` — list, create event hooks
- `GET`, `PUT`, `DELETE /api/v1/eventHooks/:eventHookId` — get, replace, delete an event hook
- `POST /api/v1/eventHooks/:eventHookId/lifecycle/activate`, `deactivate` and `verify`

Log streams (`aws_eventbridge`, `splunk_cloud_logstreaming`) are stored with Okta's settings checks and recorded as `system.log_stream.lifecycle.*`; the emulator does not send events to AWS EventBridge or Splunk Cloud. The Splunk HEC token is never returned.

- `GET`, `POST /api/v1/logStreams` — list, create log streams
- `GET`, `PUT`, `DELETE /api/v1/logStreams/:logStreamId` — get, replace, delete a log stream
- `POST /api/v1/logStreams/:logStreamId/lifecycle/activate` and `deactivate`

### System Log

The emulator records what users, administrators and clients do as Okta's System Log events (LogEvent records, with Okta's event types, actor, client address, targets, outcome and transaction):

- Sign-ins: `user.session.start` at the sign-in page, `user.authentication.sso` when a user signs in to an app linked to the OIDC client (its `credentials.oauthClient.client_id`) or to a SAML app, `app.generic.unauth_app_access_attempt` when that app refuses an unassigned user, and `user.session.end` at logout with an `id_token_hint` the emulator issued.
- OAuth, as `app.oauth2.*` for the org server and `app.oauth2.as.*` for custom servers: `authorize.code`, `token.grant.access_token`, `token.grant.id_token` and `token.grant.refresh_token` for each token a grant issues, and `token.revoke` when a known token is revoked.
- Users: `user.lifecycle.create`, `activate`, `deactivate`, `suspend`, `unsuspend`, `reactivate`, `delete.initiated` and `delete.completed`, `user.account.update_profile`, and `user.session.clear` when the user's sessions are revoked.
- Groups: `group.lifecycle.create` and `delete`, `group.profile.update`, `group.user_membership.add` and `remove`.
- Apps: `application.lifecycle.create`, `update`, `activate`, `deactivate` and `delete`, `application.user_membership.add` and `remove`.
- Authorization servers: `oauth2.as.created`, `updated`, `activated`, `deactivated` and `deleted`.
- Administrators: `user.account.privilege.grant` and `user.account.privilege.revoke` for role changes, and `system.api_token.revoke`.

A management call is recorded with the token's user as the actor and the API token's id in `transaction.detail.requestApiTokenId`; a call made with a client credentials access token has the service app as the actor. Geolocation and network fields (`geographicalContext`, `securityContext`) are null.

- `GET /api/v1/logs` lists events with `since`, `until`, `after`, `filter` (SCIM expressions with `eq`, `ne`, `co`, `sw`, `ew`, `gt`, `ge`, `lt`, `le`, `pr`, `and`, `or`, `not` and parentheses), `q` (keywords), `limit` (default 100, at most 1000) and `sortOrder`. A polling request (no `until`, ascending) always answers a `next` link, even with no new events; other requests answer one only while results remain. Events older than 90 days are not returned.

## Seed Configuration

```yaml
okta:
  users:
    - login: testuser@example.com
      email: testuser@example.com
      firstName: Test
      lastName: User
  groups:
    - name: Everyone
      description: All users
  apps:
    - name: My App
      label: My App
  authorization_servers:
    - name: default
      audiences: ["api://default"]
```

## Links

- [Full documentation](https://emulate.dev)
- [GitHub](https://github.com/vercel-labs/emulate)
