import { Store, type Collection } from "@emulators/core";
import type {
  OktaUser,
  OktaGroup,
  OktaApp,
  OktaOAuthClient,
  OktaAuthorizationServer,
  OktaGroupMembership,
  OktaAppAssignment,
  OktaLogEventEntry,
  OktaSession,
  OktaFactor,
  OktaRoleAssignment,
  OktaApiToken,
  OktaPolicy,
  OktaPolicyRule,
  OktaNetworkZone,
  OktaEventHook,
  OktaLogStream,
} from "./entities.js";

export interface OktaStore {
  users: Collection<OktaUser>;
  groups: Collection<OktaGroup>;
  apps: Collection<OktaApp>;
  oauthClients: Collection<OktaOAuthClient>;
  authorizationServers: Collection<OktaAuthorizationServer>;
  groupMemberships: Collection<OktaGroupMembership>;
  appAssignments: Collection<OktaAppAssignment>;
  logEvents: Collection<OktaLogEventEntry>;
  sessions: Collection<OktaSession>;
  factors: Collection<OktaFactor>;
  roleAssignments: Collection<OktaRoleAssignment>;
  apiTokens: Collection<OktaApiToken>;
  policies: Collection<OktaPolicy>;
  policyRules: Collection<OktaPolicyRule>;
  zones: Collection<OktaNetworkZone>;
  eventHooks: Collection<OktaEventHook>;
  logStreams: Collection<OktaLogStream>;
}

export function getOktaStore(store: Store): OktaStore {
  return {
    users: store.collection<OktaUser>("okta.users", ["okta_id", "login", "email"]),
    groups: store.collection<OktaGroup>("okta.groups", ["okta_id", "name"]),
    apps: store.collection<OktaApp>("okta.apps", ["okta_id", "name"]),
    oauthClients: store.collection<OktaOAuthClient>("okta.oauth_clients", ["client_id", "auth_server_id"]),
    authorizationServers: store.collection<OktaAuthorizationServer>("okta.auth_servers", ["server_id"]),
    groupMemberships: store.collection<OktaGroupMembership>("okta.group_memberships", [
      "group_okta_id",
      "user_okta_id",
    ]),
    appAssignments: store.collection<OktaAppAssignment>("okta.app_assignments", ["app_okta_id", "user_okta_id"]),
    logEvents: store.collection<OktaLogEventEntry>("okta.log_events", ["uuid"]),
    sessions: store.collection<OktaSession>("okta.sessions", ["session_id", "user_okta_id"]),
    factors: store.collection<OktaFactor>("okta.factors", ["factor_id", "user_okta_id"]),
    roleAssignments: store.collection<OktaRoleAssignment>("okta.role_assignments", ["assignment_id", "user_okta_id"]),
    apiTokens: store.collection<OktaApiToken>("okta.api_tokens", ["token_id", "token_hash", "user_okta_id"]),
    policies: store.collection<OktaPolicy>("okta.policies", ["policy_id", "type"]),
    policyRules: store.collection<OktaPolicyRule>("okta.policy_rules", ["rule_id", "policy_id"]),
    zones: store.collection<OktaNetworkZone>("okta.zones", ["zone_id", "name"]),
    eventHooks: store.collection<OktaEventHook>("okta.event_hooks", ["hook_id"]),
    logStreams: store.collection<OktaLogStream>("okta.log_streams", ["stream_id"]),
  };
}
