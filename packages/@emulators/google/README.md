# @emulators/google

Google OAuth 2.0, OpenID Connect, and mutable Google Workspace-style surfaces for local Gmail, Calendar, and Drive flows.

Part of [emulate](https://github.com/vercel-labs/emulate) — local drop-in replacement services for CI and no-network sandboxes.

## Install

```bash
npm install @emulators/google
```

## Endpoints

### OAuth & OIDC
- `GET /o/oauth2/v2/auth` — authorization endpoint
- `POST /oauth2/token` — token exchange
- `GET /o/oauth2/revoke`, `POST /o/oauth2/revoke` — legacy token revocation, with the `token` in the query string or the body; revokes as `POST /oauth2/revoke` does
- `GET /oauth2/v2/userinfo` — get user info
- `GET /.well-known/openid-configuration` — OIDC discovery document
- `GET /oauth2/v1/certs` — JSON map of key IDs to PEM-encoded X.509 signing certificates
- `GET /oauth2/v3/certs` — JSON Web Key Set (JWKS) with the RSA public key for ID token verification

### Gmail
- `GET /gmail/v1/users/:userId/messages` — list messages with `q`, `labelIds`, `maxResults`, and `pageToken`
- `GET /gmail/v1/users/:userId/messages/:id` — fetch message in `full`, `metadata`, `minimal`, or `raw` formats
- `GET /gmail/v1/users/:userId/messages/:messageId/attachments/:id` — fetch attachment bodies
- `POST /gmail/v1/users/:userId/messages/send` — create sent mail from `raw` MIME or structured fields
- `POST /gmail/v1/users/:userId/messages/import` — import inbox mail
- `POST /gmail/v1/users/:userId/messages` — insert a message directly
- `POST /gmail/v1/users/:userId/messages/:id/modify` — add/remove labels on one message
- `POST /gmail/v1/users/:userId/messages/batchModify` — add/remove labels across many messages
- `POST /gmail/v1/users/:userId/messages/:id/trash` — trash message
- `POST /gmail/v1/users/:userId/messages/:id/untrash` — untrash message

A message created without an ID gets one shaped like Gmail's, 16 hexadecimal digits, and a message that starts a thread gives the thread its ID. A message without a `Message-ID` header gets one in the form Gmail sets, `<CA...@mail.gmail.com>`, in its headers and in its `raw` form.

### Drafts
- `GET /gmail/v1/users/:userId/drafts` — list drafts
- `POST /gmail/v1/users/:userId/drafts` — create draft
- `GET /gmail/v1/users/:userId/drafts/:id` — get draft
- `PUT /gmail/v1/users/:userId/drafts/:id` — update draft
- `POST /gmail/v1/users/:userId/drafts/:id/send` — send draft
- `DELETE /gmail/v1/users/:userId/drafts/:id` — delete draft

### Threads
- `GET /gmail/v1/users/:userId/threads` — list threads
- `GET /gmail/v1/users/:userId/threads/:id` — get thread
- `POST /gmail/v1/users/:userId/threads/:id/modify` — add/remove labels across a thread

### Labels
- `GET /gmail/v1/users/:userId/labels` — list labels
- `POST /gmail/v1/users/:userId/labels` — create label
- `PATCH /gmail/v1/users/:userId/labels/:id` — update label
- `DELETE /gmail/v1/users/:userId/labels/:id` — delete label

### History, Watch & Settings
- `GET /gmail/v1/users/:userId/history` — list history
- `POST /gmail/v1/users/:userId/watch` — set up push notifications
- `POST /gmail/v1/users/:userId/stop` — stop push notifications
- `GET /gmail/v1/users/:userId/settings/filters` — list filters
- `POST /gmail/v1/users/:userId/settings/filters` — create filter
- `GET /gmail/v1/users/:userId/settings/filters/:id` — get filter
- `DELETE /gmail/v1/users/:userId/settings/filters/:id` — delete filter
- `GET /gmail/v1/users/:userId/settings/forwardingAddresses` — list forwarding addresses
- `POST /gmail/v1/users/:userId/settings/forwardingAddresses` — create forwarding address
- `GET /gmail/v1/users/:userId/settings/forwardingAddresses/:forwardingEmail` — get forwarding address
- `DELETE /gmail/v1/users/:userId/settings/forwardingAddresses/:forwardingEmail` — delete forwarding address
- `GET /gmail/v1/users/:userId/settings/autoForwarding` — get auto-forwarding
- `PUT /gmail/v1/users/:userId/settings/autoForwarding` — update auto-forwarding
- `GET /gmail/v1/users/:userId/settings/delegates` — list delegates
- `POST /gmail/v1/users/:userId/settings/delegates` — add delegate
- `GET /gmail/v1/users/:userId/settings/delegates/:delegateEmail` — get delegate
- `DELETE /gmail/v1/users/:userId/settings/delegates/:delegateEmail` — remove delegate
- `GET /gmail/v1/users/:userId/settings/sendAs` — list send-as aliases

Forwarding addresses in the user's domain or one of its subdomains are created `accepted`; any other address is `pending`, and the emulator does not model its owner's verification, so seed an address already verified with `forwarding_addresses`. Auto-forwarding and a filter's `forward` action require an `accepted` address, and a delegate must be another user with the same hosted domain.

### Calendar
- `GET /discovery/v1/apis/calendar/v3/rest` — public Calendar v3 REST discovery document
- `GET /calendar/v3/users/:userId/calendarList` — list calendars
- `GET /calendar/v3/calendars/:calendarId/events` — list events
- `POST /calendar/v3/calendars/:calendarId/events` — create event
- `DELETE /calendar/v3/calendars/:calendarId/events/:eventId` — delete event
- `POST /calendar/v3/freeBusy` — free/busy query

### Drive
- `GET /drive/v3/files` — list files
- `GET /drive/v3/files/:fileId` — get file metadata
- `POST /drive/v3/files` — create file
- `PATCH /drive/v3/files/:fileId` — update file metadata
- `PUT /drive/v3/files/:fileId` — update file content
- `POST /upload/drive/v3/files` — upload file
- `GET /drive/v3/files/:fileId/permissions` — list permissions
- `POST /drive/v3/files/:fileId/permissions` — share a file
- `GET /drive/v3/files/:fileId/permissions/:permissionId` — get permission
- `PATCH /drive/v3/files/:fileId/permissions/:permissionId` — change a permission's role
- `DELETE /drive/v3/files/:fileId/permissions/:permissionId` — remove permission

A file is its owner's until shared: `permissions` grant `reader`, `commenter`, or `writer` to a user, a group, a domain, or anyone with the link, a folder's permissions apply to the items in it, and a permission's ID is the same for its grantee on every file. Users reach a shared file by ID, and it appears in their file list when shared with them by address; writers can edit and share it. Group membership, ownership transfer, expiration times, and notification emails are not modeled.

### Directory
- `GET /discovery/v1/apis/admin/directory_v1/rest`, `GET /$discovery/rest?version=directory_v1` — Directory API discovery document
- `GET|POST /admin/directory/v1/users`, `GET|PUT|PATCH|DELETE /admin/directory/v1/users/:userKey`, `POST /admin/directory/v1/users/:userKey/makeAdmin`, `POST /admin/directory/v1/users/:userKey/signOut` — users
- `GET /admin/directory/v1/users/:userKey/tokens`, `GET|DELETE /admin/directory/v1/users/:userKey/tokens/:clientId` — tokens a user issued to applications
- `GET|POST /admin/directory/v1/groups`, `GET|PUT|PATCH|DELETE /admin/directory/v1/groups/:groupKey` — groups
- `GET|POST /admin/directory/v1/groups/:groupKey/members`, `GET|PUT|PATCH|DELETE /admin/directory/v1/groups/:groupKey/members/:memberKey`, `GET /admin/directory/v1/groups/:groupKey/hasMember/:memberKey` — group members

Admin SDK Directory API: users, groups, and group members under `/admin/directory/v1`, with the discovery document at `/discovery/v1/apis/admin/directory_v1/rest` and `/$discovery/rest?version=directory_v1`. The account's users are those of a hosted domain; `customer=my_customer` or the `google.customer_id` seed value selects them. A seeded user with `is_admin: true`, or one made so with `users.makeAdmin`, is a super administrator, and a user with `suspended: true` (seeded, or set through `users.update`) cannot sign in or refresh a token, and in strict mode the access tokens issued before the suspension are refused until the user is restored. Setting a user's `password` through `users.update` ends their refresh tokens that carry Gmail scopes. With `google.strict_scopes: true`, Directory calls need the method's `admin.directory.*` scope and a super administrator, and other users get `403` with `forbidden`. The `tokens` methods under `/admin/directory/v1/users/:userKey/tokens` list, get, and delete the tokens a user issued to applications, one per OAuth client with the scopes of its grants; deleting one ends every access and refresh token the user holds for that client, and they need the `admin.directory.user.security` scope. A token's `nativeApp` is `true` when every redirect URI of its client is on the loopback interface (`127.0.0.1`, `[::1]`, or `localhost`), as a desktop app's are. `POST /admin/directory/v1/users/:userKey/signOut` needs the same scope and keeps the tokens the user issued to applications, as Google does; the emulator keeps no sign-in session to end. Responses honor the `fields` parameter. Search queries, batch requests, aliases, organizational units, renaming, and delegated administrator roles are not modeled.

Groups Settings API: `GET`, `PUT` and `PATCH /groups/v1/groups/:groupUniqueId` (the group's email address), with the discovery document at `/discovery/v1/apis/groupssettings/v1/rest`. A group's `name` and `description` are shared with the Directory API; the other settings are stored as set, validated against the values the reference lists, with its documented rules (`whoCanPostMessage: NONE_CAN_POST` only for an archive-only group, `customReplyTo` required by `REPLY_TO_CUSTOM`, `whoCanAddExternalMembers` ignored unless `allowExternalMembers` is `true`). Settings never set are left out of the response, except the defaults the reference states. Responses are JSON (`alt=json`); Atom is not modeled. With `google.strict_scopes: true`, calls need `apps.groups.settings` and a super administrator.

### Reports
- `GET /discovery/v1/apis/admin/reports_v1/rest`, `GET /$discovery/rest?version=reports_v1` — Reports API discovery document
- `GET /admin/reports/v1/activity/users/:userKey/applications/:applicationName` — activities.list

Admin SDK Reports API: `activities.list` at `/admin/reports/v1/activity/users/:userKey/applications/:applicationName`, with the discovery document at `/discovery/v1/apis/admin/reports_v1/rest` and `/$discovery/rest?version=reports_v1`. The emulator records the activity of the account's users in three applications: `login` (`login_success` when a user signs in, with `login_type` `google_password`, or `saml` when an SSO profile's identity provider signed the user in at the ACS; `login_failure` when a suspended user tries), `token` (`authorize` when a user grants a client access, `revoke` when one of its tokens is revoked at `/oauth2/revoke`), and `admin` (the Directory API changes an administrator makes to users, administrator status, sign-in cookies (`users.signOut`), application tokens (`tokens.delete`), groups, and group members, one activity per request). Each activity carries its actor, the client's address (behind a proxy on the loopback interface, the address it adds to `X-Forwarded-For`), and, for administrator changes, the OAuth client used. The list honors `userKey` (`all`, an email address, or a profile ID), `eventName`, `filters`, `startTime`, `endTime`, `actorIpAddress`, `applicationInfoFilter` (`oAuthClientId="..."`, spaces around `=` allowed, the OAuth client an activity was made through), `customerId`, `maxResults`, and `pageToken`, newest first; the other applications return an empty report. With `google.strict_scopes: true`, it needs the `admin.reports.audit.readonly` scope and a super administrator. `activities.watch` (`POST .../applications/:applicationName/watch`, with the same `userKey`, `eventName`, `filters`, and `actorIpAddress`) opens a push notification channel: the emulator sends its `sync` message, then POSTs each new matching activity to the channel's `address` as `activities.list` returns it, with Google's `X-Goog-*` headers and the event name as `X-Goog-Resource-State`, until the channel expires (at most 21600 seconds, the default) or `POST /admin/reports_v1/channels/stop` ends it for the user and OAuth client that created it. The `address` must use HTTPS, or HTTP on the loopback interface (`localhost`, `127.0.0.1`, `[::1]`); another answers `400` with `push.webhookUrlInvalid`, as Google does. Where Google documents no answer, the emulator answers a channel without an `id`, a `web_hook` `type`, or an `address` with `400` `badRequest`, accepts a reused `id` and an expiration already past, answers a stop of an unknown channel with `404` and a successful one with `200` and an empty body, sends one message per activity, always with its body (`payload` is ignored), and does not retry a failed message. Organizational unit and group filters, usage reports, and the other events Google documents are not modeled.

## Auth

Refresh-token grants also return an RS256-signed `id_token` for the same user and client. The existing refresh token remains reusable.

`POST /oauth2/revoke` accepts an access or refresh token in the `token` query parameter, a form body, or a JSON body. A non-empty body token takes precedence over the query parameter.

Standard OAuth 2.0 authorization code flow with RS256-signed OIDC ID tokens. Configure clients in the seed config. The token endpoint accepts the client's credentials in the request body (`client_secret_post`) or in an HTTP Basic `Authorization` header (`client_secret_basic`), the two methods Google's discovery document lists. With OAuth clients configured, a request whose body credentials do not match the header returns `400 invalid_request`. The discovery document advertises RS256 and `/oauth2/v3/certs` returns the RSA public key used to verify issued ID tokens.

`/oauth2/v1/certs` returns X.509 certificates, matching [Google's PEM endpoint](https://www.googleapis.com/oauth2/v1/certs). Each certificate contains the same public key published under its key ID in `/oauth2/v3/certs`. Both endpoints are public and return `Cache-Control`, `Date`, and `Expires` headers with a one-hour cache lifetime. The emulator uses a locally generated, self-signed certificate valid for one year and a signing key fixed for the process lifetime; Google's periodic key rotation is not emulated.

## Seed Configuration

```yaml
google:
  users:
    - email: testuser@example.com
      name: Test User
  oauth_clients:
    - client_id: my-client-id.apps.googleusercontent.com
      client_secret: GOCSPX-secret
      redirect_uris:
        - http://localhost:3000/api/auth/callback/google
  labels:
    - id: Label_ops
      user_email: testuser@example.com
      name: Ops/Review
  messages:
    - id: msg_welcome
      user_email: testuser@example.com
      from: welcome@example.com
      to: testuser@example.com
      subject: Welcome to the Gmail emulator
      body_text: You can now test Gmail, Calendar, and Drive flows locally.
      label_ids: [INBOX, UNREAD, CATEGORY_UPDATES]
  calendars:
    - id: primary
      user_email: testuser@example.com
      summary: testuser@example.com
      primary: true
      time_zone: UTC
  calendar_events:
    - id: evt_kickoff
      user_email: testuser@example.com
      calendar_id: primary
      summary: Project Kickoff
      start_date_time: 2025-01-10T09:00:00.000Z
      end_date_time: 2025-01-10T09:30:00.000Z
  drive_items:
    - id: drv_docs
      user_email: testuser@example.com
      name: Docs
      mime_type: application/vnd.google-apps.folder
      parent_ids: [root]
  forwarding_addresses:
    - user_email: testuser@example.com
      forwarding_email: archive@example.org
```

## Links

- [Full documentation](https://emulate.dev/google)
- [GitHub](https://github.com/vercel-labs/emulate)
