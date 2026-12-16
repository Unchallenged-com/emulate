import type { Entity } from "@emulators/core";
import type { LogEvent } from "./system-log.js";

export type OktaUserStatus =
  | "STAGED"
  | "PROVISIONED"
  | "ACTIVE"
  | "RECOVERY"
  | "PASSWORD_EXPIRED"
  | "LOCKED_OUT"
  | "SUSPENDED"
  | "DEPROVISIONED";

export interface OktaUser extends Entity {
  okta_id: string;
  status: OktaUserStatus;
  activated_at: string | null;
  status_changed_at: string;
  last_login_at: string | null;
  password_changed_at: string | null;
  /** The user's Okta password, as a salted scrypt hash; absent when the user has none. */
  password_hash?: string | null;
  /** Wrong passwords given at sign-in since the user was last locked out, which the lockout counts. */
  failed_password_attempts?: number;
  /** When a lockout ends by itself, from the password policy's `autoUnlockMinutes` at the time of the lockout. */
  auto_unlock_at?: string | null;
  transitioning_to_status: OktaUserStatus | null;
  login: string;
  email: string;
  first_name: string;
  last_name: string;
  display_name: string;
  locale: string;
  time_zone: string;
}

export type OktaGroupType = "OKTA_GROUP" | "BUILT_IN";

export interface OktaGroup extends Entity {
  okta_id: string;
  type: OktaGroupType;
  name: string;
  description: string | null;
}

export type OktaAppStatus = "ACTIVE" | "INACTIVE";

export interface OktaApp extends Entity {
  okta_id: string;
  name: string;
  label: string;
  status: OktaAppStatus;
  sign_on_mode: string;
  settings: Record<string, unknown>;
  credentials: Record<string, unknown>;
  /** External key of a SAML 2.0 app (`exk...`), used in its SSO and metadata URLs and its issuer. */
  external_key?: string;
  /** The app sign-in policy (`ACCESS_POLICY`) assigned to the app; absent, the default "Any two factors" applies. */
  access_policy_id?: string | null;
}

export interface OktaOAuthClient extends Entity {
  client_id: string;
  client_secret?: string;
  name: string;
  redirect_uris: string[];
  response_types: string[];
  grant_types: string[];
  token_endpoint_auth_method: "client_secret_post" | "client_secret_basic" | "none";
  auth_server_id: string;
}

export type OktaAuthorizationServerStatus = "ACTIVE" | "INACTIVE";

export interface OktaAuthorizationServer extends Entity {
  server_id: string;
  name: string;
  description: string;
  audiences: string[];
  status: OktaAuthorizationServerStatus;
}

export interface OktaGroupMembership extends Entity {
  group_okta_id: string;
  user_okta_id: string;
}

export interface OktaAppAssignment extends Entity {
  app_okta_id: string;
  user_okta_id: string;
}

/** A System Log event, kept in the order it was recorded (its `id`). */
export interface OktaLogEventEntry extends Entity {
  uuid: string;
  published: string;
  event: LogEvent;
}

/** An Okta session, opened by a sign-in. */
export interface OktaSession extends Entity {
  session_id: string;
  user_okta_id: string;
  /** The last use of the session, which its idle expiry follows. */
  last_activity_at: string;
  /** When the user last authenticated in this session. */
  authenticated_at: string;
  /** The authentication methods verified in this session, as the Sessions API's `amr` lists them. */
  amr?: string[];
}

/** An enrolled factor (`token:software:totp` only). */
export interface OktaFactor extends Entity {
  factor_id: string;
  user_okta_id: string;
  factor_type: string;
  provider: string;
  status: "PENDING_ACTIVATION" | "ACTIVE";
  /** The TOTP shared secret, base32; for a `push` factor, the key its device answers pushes with. */
  shared_secret: string;
  /** A `push` factor's device: `name`, `platform`, `deviceType` and `version`, as the Factors API shows them. */
  profile?: Record<string, string>;
  /** The Identity Engine authenticator enrollment (`pfd`) of a `push` factor, as the System Log targets it. */
  enrollment_id?: string;
}

/** A standard administrator role assigned to a user. */
export interface OktaRoleAssignment extends Entity {
  assignment_id: string;
  user_okta_id: string;
  type: string;
}

/** An API token (`SSWS`), kept by the hash of its value. */
export interface OktaApiToken extends Entity {
  token_id: string;
  token_hash: string;
  name: string;
  user_okta_id: string;
  last_used_at: string;
}

/** A policy; its type-specific `conditions` and `settings` are kept as given. */
export interface OktaPolicy extends Entity {
  policy_id: string;
  type: string;
  name: string;
  description: string | null;
  status: "ACTIVE" | "INACTIVE";
  priority: number;
  conditions: Record<string, unknown> | null;
  settings: Record<string, unknown> | null;
}

/** A rule of a policy; its `conditions` and `actions` are kept as given. */
export interface OktaPolicyRule extends Entity {
  rule_id: string;
  policy_id: string;
  type: string;
  name: string;
  status: "ACTIVE" | "INACTIVE";
  priority: number;
  conditions: Record<string, unknown> | null;
  actions: Record<string, unknown> | null;
}

/** A network zone; the fields of its type (`gateways`, `proxies`, `asns`, `locations`, ...) are kept as given. */
export interface OktaNetworkZone extends Entity {
  zone_id: string;
  type: "IP" | "DYNAMIC" | "DYNAMIC_V2";
  name: string;
  status: "ACTIVE" | "INACTIVE";
  usage: "POLICY" | "BLOCKLIST";
  fields: Record<string, unknown>;
}

/** An event hook; `auth_value` is the secret of its authentication header, never returned. */
export interface OktaEventHook extends Entity {
  hook_id: string;
  name: string;
  description: string | null;
  status: "ACTIVE" | "INACTIVE";
  verification_status: "UNVERIFIED" | "VERIFIED";
  created_by: string | null;
  event_types: string[];
  uri: string;
  headers: Array<{ key: string; value: string }>;
  auth_key: string | null;
  auth_value: string | null;
}

/** A log stream; `settings` holds the type's write-only values too (the Splunk HEC token), never returned. */
export interface OktaLogStream extends Entity {
  stream_id: string;
  type: "aws_eventbridge" | "splunk_cloud_logstreaming";
  name: string;
  status: "ACTIVE" | "INACTIVE";
  settings: Record<string, string>;
}
