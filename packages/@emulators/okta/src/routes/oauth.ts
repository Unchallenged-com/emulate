import { createHash, randomBytes } from "node:crypto";
import { SignJWT, exportJWK, generateKeyPair } from "jose";
import type { Context } from "@emulators/core";
import type { AppEnv, RouteContext, Store, TokenMap } from "@emulators/core";
import {
  bodyStr,
  constantTimeSecretEqual,
  debug,
  escapeAttr,
  escapeHtml,
  matchesRedirectUri,
  renderCardPage,
  renderErrorPage,
  renderFormPostPage,
  renderUserButton,
} from "@emulators/core";
import type { OktaApp, OktaOAuthClient, OktaSession, OktaUser } from "../entities.js";
import { clearSessionCookie, cookieSession, endSession, openSession, touchSession } from "../sessions.js";
import {
  consumeSessionToken,
  evaluateSignOn,
  recordSessionEvaluation,
  registerSignInCompletion,
  sessionSatisfies,
  startTransaction,
  totpFactors,
} from "../sign-in.js";
import { renderChallengePage, renderSignInPage } from "./sign-in.js";
import {
  DEFAULT_AUDIENCE,
  DEFAULT_AUTH_SERVER_ID,
  ORG_AUTH_SERVER_ID,
  resolveOktaIssuer,
  userDisplayName,
} from "../helpers.js";
import { findUserByRef, oktaError } from "../route-helpers.js";
import { getOktaStore } from "../store.js";
import {
  accessTokenIds,
  appTarget,
  type LogEventType,
  type LogTarget,
  appUserTarget,
  oauthClientActor,
  recordLogEvent,
  userEntity,
} from "../system-log.js";

const keyPairPromise = generateKeyPair("RS256");
const KID = "emulate-okta-1";

const CODE_TTL_MS = 10 * 60 * 1000;

type PendingCode = {
  userRef: string;
  scope: string;
  redirectUri: string;
  clientId: string;
  nonce: string | null;
  codeChallenge: string | null;
  codeChallengeMethod: string | null;
  authServerId: string;
  createdAt: number;
  /** The Okta session the sign-in opened, which the System Log events of the exchange carry. */
  sessionId?: string;
};

type StoredAccessToken = {
  authServerId: string;
  clientId: string;
  scope: string;
  issuedAt: number;
  expiresAt: number;
  userOktaId: string | null;
  username: string | null;
};

type StoredRefreshToken = {
  authServerId: string;
  clientId: string;
  scope: string;
  userOktaId: string;
  username: string;
  nonce: string | null;
  /** The Okta session of the sign-in the grant came from. */
  sessionId?: string;
};

/** The user and Okta session of each ID token issued, so that a logout with `id_token_hint` names them. */
function getIdTokenSessions(store: Store): Map<string, { userOktaId: string; sessionId: string | null }> {
  let map = store.getData<Map<string, { userOktaId: string; sessionId: string | null }>>("okta.oauth.idTokenSessions");
  if (!map) {
    map = new Map();
    store.setData("okta.oauth.idTokenSessions", map);
  }
  return map;
}

function idTokenKey(idToken: string): string {
  return createHash("sha256").update(idToken).digest("hex");
}

type ResolvedServer = {
  authServerId: string;
  issuer: string;
  audiences: string[];
};

function getPendingCodes(store: Store): Map<string, PendingCode> {
  let map = store.getData<Map<string, PendingCode>>("okta.oauth.pendingCodes");
  if (!map) {
    map = new Map();
    store.setData("okta.oauth.pendingCodes", map);
  }
  return map;
}

function getAccessTokens(store: Store): Map<string, StoredAccessToken> {
  let map = store.getData<Map<string, StoredAccessToken>>("okta.oauth.accessTokens");
  if (!map) {
    map = new Map();
    store.setData("okta.oauth.accessTokens", map);
  }
  return map;
}

function getRefreshTokens(store: Store): Map<string, StoredRefreshToken> {
  let map = store.getData<Map<string, StoredRefreshToken>>("okta.oauth.refreshTokens");
  if (!map) {
    map = new Map();
    store.setData("okta.oauth.refreshTokens", map);
  }
  return map;
}

function isCodeExpired(code: PendingCode): boolean {
  return Date.now() - code.createdAt > CODE_TTL_MS;
}

function buildOAuthBasePath(authServerId: string): string {
  if (authServerId === ORG_AUTH_SERVER_ID) return "/oauth2/v1";
  return `/oauth2/${encodeURIComponent(authServerId)}/v1`;
}

function getClientsForServer(clients: OktaOAuthClient[], authServerId: string): OktaOAuthClient[] {
  return clients.filter((client) => client.auth_server_id === authServerId);
}

function resolveServer(
  authServerId: string,
  baseUrl: string,
  store: ReturnType<typeof getOktaStore>,
): ResolvedServer | null {
  if (authServerId === ORG_AUTH_SERVER_ID) {
    return {
      authServerId,
      issuer: baseUrl,
      audiences: [DEFAULT_AUDIENCE],
    };
  }

  const server = store.authorizationServers.findOneBy("server_id", authServerId);
  if (!server) return null;
  return {
    authServerId,
    issuer: resolveOktaIssuer(baseUrl, authServerId),
    audiences: server.audiences.length > 0 ? server.audiences : [DEFAULT_AUDIENCE],
  };
}

function buildOidcConfiguration(baseUrl: string, server: ResolvedServer): Record<string, unknown> {
  const oauthBase = buildOAuthBasePath(server.authServerId);
  const oauthUrlBase = `${baseUrl}${oauthBase}`;
  const tokenEndpointAuthMethods = ["client_secret_post", "client_secret_basic", "none"];
  return {
    issuer: server.issuer,
    authorization_endpoint: `${oauthUrlBase}/authorize`,
    token_endpoint: `${oauthUrlBase}/token`,
    userinfo_endpoint: `${oauthUrlBase}/userinfo`,
    jwks_uri: `${oauthUrlBase}/keys`,
    end_session_endpoint: `${oauthUrlBase}/logout`,
    revocation_endpoint: `${oauthUrlBase}/revoke`,
    introspection_endpoint: `${oauthUrlBase}/introspect`,
    registration_endpoint: `${oauthUrlBase}/clients`,
    response_types_supported: ["code"],
    response_modes_supported: ["query", "fragment", "form_post"],
    grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: ["RS256"],
    scopes_supported: ["openid", "profile", "email", "offline_access", "groups"],
    token_endpoint_auth_methods_supported: tokenEndpointAuthMethods,
    revocation_endpoint_auth_methods_supported: tokenEndpointAuthMethods,
    introspection_endpoint_auth_methods_supported: tokenEndpointAuthMethods,
    request_parameter_supported: false,
    request_uri_parameter_supported: false,
    claims_parameter_supported: false,
    request_object_signing_alg_values_supported: ["RS256"],
    claims_supported: [
      "sub",
      "iss",
      "aud",
      "exp",
      "iat",
      "auth_time",
      "nonce",
      "name",
      "preferred_username",
      "email",
      "email_verified",
      "locale",
      "zoneinfo",
      "groups",
    ],
    code_challenge_methods_supported: ["plain", "S256"],
  };
}

async function parseTokenLikeBody(c: Context<AppEnv>): Promise<Record<string, string>> {
  const contentType = c.req.header("Content-Type") ?? "";
  const raw = await c.req.text();

  if (contentType.includes("application/json")) {
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      const out: Record<string, string> = {};
      for (const [key, value] of Object.entries(parsed)) {
        if (typeof value === "string") out[key] = value;
      }
      return out;
    } catch {
      return {};
    }
  }

  return Object.fromEntries(new URLSearchParams(raw));
}

function parseClientCredentials(
  c: Context<AppEnv>,
  body: Record<string, string>,
): { clientId: string; clientSecret: string } {
  let clientId = body.client_id ?? "";
  let clientSecret = body.client_secret ?? "";

  const authHeader = c.req.header("Authorization") ?? "";
  if (authHeader.startsWith("Basic ")) {
    const decoded = Buffer.from(authHeader.slice(6), "base64").toString("utf8");
    const sep = decoded.indexOf(":");
    if (sep !== -1) {
      const headerId = decodeURIComponent(decoded.slice(0, sep));
      const headerSecret = decodeURIComponent(decoded.slice(sep + 1));
      if (!clientId) clientId = headerId;
      if (!clientSecret) clientSecret = headerSecret;
    }
  }

  return { clientId, clientSecret };
}

function clientAuthType(c: Context<AppEnv>, client: OktaOAuthClient | null): string {
  if (client?.token_endpoint_auth_method === "none") return "none";
  return (c.req.header("Authorization") ?? "").startsWith("Basic ") ? "client_secret_basic" : "client_secret_post";
}

interface ClientValidationError {
  body: { error: string; error_description: string };
  status: number;
}

function validateClient(
  clients: OktaOAuthClient[],
  authServerId: string,
  clientId: string,
  clientSecret: string,
): { client: OktaOAuthClient | null; error: ClientValidationError | null } {
  const scopedClients = getClientsForServer(clients, authServerId);
  if (scopedClients.length === 0) {
    return { client: null, error: null };
  }

  const client = scopedClients.find((entry) => entry.client_id === clientId);
  if (!client) {
    return {
      client: null,
      error: {
        body: { error: "invalid_client", error_description: "Unknown client." },
        status: 401,
      },
    };
  }

  if (client.token_endpoint_auth_method === "none") {
    return { client, error: null };
  }

  if (!constantTimeSecretEqual(client.client_secret ?? "", clientSecret)) {
    return {
      client: null,
      error: {
        body: { error: "invalid_client", error_description: "Invalid client credentials." },
        status: 401,
      },
    };
  }

  return { client, error: null };
}

function parseScope(scope: string): string[] {
  return scope
    .split(/\s+/)
    .map((part) => part.trim())
    .filter(Boolean);
}

// Okta stops honoring a suspended or deactivated user's tokens: they fail introspection, and the refresh grant only
// serves active users (release notes OKTA-1090006 and 2021.08.2). Checked on each use, so tokens are not deleted.
function ownerIsInactive(oktaStore: ReturnType<typeof getOktaStore>, userOktaId: string | null): boolean {
  if (!userOktaId) return false;
  const status = oktaStore.users.findOneBy("okta_id", userOktaId)?.status;
  return status === "SUSPENDED" || status === "DEPROVISIONED";
}

function collectUserGroups(oktaStore: ReturnType<typeof getOktaStore>, user: OktaUser): string[] {
  const memberships = oktaStore.groupMemberships.findBy("user_okta_id", user.okta_id);
  const names: string[] = [];
  for (const membership of memberships) {
    const group = oktaStore.groups.findOneBy("okta_id", membership.group_okta_id);
    if (group) names.push(group.name);
  }
  return names;
}

async function createIdToken(
  oktaStore: ReturnType<typeof getOktaStore>,
  user: OktaUser,
  clientId: string,
  nonce: string | null,
  issuer: string,
  scope: string,
): Promise<string> {
  const { privateKey } = await keyPairPromise;
  const now = Math.floor(Date.now() / 1000);
  const scopes = parseScope(scope);

  const claims: Record<string, unknown> = {
    sub: user.okta_id,
    name: userDisplayName(user),
    preferred_username: user.login,
    email: user.email,
    email_verified: true,
    locale: user.locale,
    zoneinfo: user.time_zone,
    auth_time: now,
  };

  if (nonce) claims.nonce = nonce;
  if (scopes.includes("groups")) {
    claims.groups = collectUserGroups(oktaStore, user);
  }

  return new SignJWT(claims)
    .setProtectedHeader({ alg: "RS256", kid: KID, typ: "JWT" })
    .setIssuer(issuer)
    .setAudience(clientId)
    .setIssuedAt(now)
    .setExpirationTime("1h")
    .sign(privateKey);
}

function unauthorizedOAuthError(): Response {
  return new Response(JSON.stringify({ error: "invalid_token", error_description: "The access token is invalid." }), {
    status: 401,
    headers: { "Content-Type": "application/json" },
  });
}

function linkedClientId(app: OktaApp): unknown {
  return (app.credentials.oauthClient as { client_id?: unknown } | undefined)?.client_id;
}

/** The app whose credentials.oauthClient.client_id is this client, if any. */
function findLinkedApp(oktaStore: ReturnType<typeof getOktaStore>, clientId: string): OktaApp | undefined {
  return oktaStore.apps.all().find((app) => linkedClientId(app) === clientId);
}

// Okta answers an inactive OIDC app's client as it answers an unknown client_id: a 400 with no error description at
// /authorize, so the emulator refuses it like an unknown client at every endpoint.
function isDeactivatedClient(oktaStore: ReturnType<typeof getOktaStore>, clientId: string): boolean {
  const linkedApp = findLinkedApp(oktaStore, clientId);
  return linkedApp !== undefined && linkedApp.status !== "ACTIVE";
}

/** Drops every access and refresh token issued to an app's OAuth client, and its authorization codes not yet
 * exchanged, when the app is deactivated: Okta invalidates them for good, and reactivating the app does not revive
 * them. */
export function revokeAppOAuthTokens(store: Store, app: OktaApp, tokenMap?: TokenMap): void {
  const clientId = linkedClientId(app);
  if (typeof clientId !== "string") return;
  for (const [code, pending] of getPendingCodes(store)) {
    if (pending.clientId === clientId) getPendingCodes(store).delete(code);
  }
  for (const [token, access] of getAccessTokens(store)) {
    if (access.clientId !== clientId) continue;
    getAccessTokens(store).delete(token);
    tokenMap?.delete(token);
  }
  for (const [token, refresh] of getRefreshTokens(store)) {
    if (refresh.clientId === clientId) getRefreshTokens(store).delete(token);
  }
}

/** Drops every access and refresh token issued to a user, plus any authorization code not yet exchanged so a sign-in
 * in flight cannot mint new tokens, for DELETE /api/v1/users/:userId/sessions. */
export function revokeUserOAuthTokens(store: Store, userOktaId: string, tokenMap?: TokenMap): void {
  for (const [code, pending] of getPendingCodes(store)) {
    if (pending.userRef === userOktaId) getPendingCodes(store).delete(code);
  }
  for (const [token, access] of getAccessTokens(store)) {
    if (access.userOktaId !== userOktaId) continue;
    getAccessTokens(store).delete(token);
    tokenMap?.delete(token);
  }
  for (const [token, refresh] of getRefreshTokens(store)) {
    if (refresh.userOktaId === userOktaId) getRefreshTokens(store).delete(token);
  }
}

type OAuthEventKind =
  | "authorize.code"
  | "token.grant.access_token"
  | "token.grant.id_token"
  | "token.grant.refresh_token"
  | "token.revoke";

const TOKEN_TARGETS = {
  access_token: { prefix: "AT", displayName: "Access Token" },
  id_token: { prefix: "ID", displayName: "ID Token" },
  refresh_token: { prefix: "RT", displayName: "Refresh Token" },
} as const;

/** A token as the System Log names it: its type, an id and hash derived from it, its expiry and subject. */
function tokenTarget(
  type: keyof typeof TOKEN_TARGETS,
  token: string,
  expiresAt: number | null,
  subject: string | null,
  audience?: string,
): LogTarget {
  const { prefix, displayName } = TOKEN_TARGETS[type];
  const { id, hash } = accessTokenIds(token, prefix);
  const detailEntry: Record<string, unknown> = {};
  if (audience) detailEntry.audience = audience;
  if (expiresAt !== null) detailEntry.expires = new Date(expiresAt * 1000).toISOString();
  if (subject) detailEntry.subject = subject;
  detailEntry.hash = hash;
  return { id, type, alternateId: null, displayName, detailEntry };
}

/** The user a token was issued for, as OAuth events name it: by id only. */
function tokenSubject(userOktaId: string): LogTarget {
  return { id: userOktaId, type: "User", alternateId: null, displayName: null, detailEntry: null };
}

export function oauthRoutes({ app, store, baseUrl, tokenMap }: RouteContext): void {
  const oktaStore = getOktaStore(store);
  const SERVICE_LABEL = "Okta";

  // OAuth events: `app.oauth2.*` for the org authorization server, `app.oauth2.as.*` for custom servers, whose
  // records also name the server.
  const recordOAuthEvent = (
    c: Context<AppEnv>,
    authServerId: string,
    kind: OAuthEventKind,
    input: {
      clientId: string;
      target: LogTarget[];
      sessionId?: string | null;
      debugData: Record<string, unknown>;
      clientIdOnRecord?: boolean;
    },
  ) => {
    const custom = authServerId !== ORG_AUTH_SERVER_ID;
    const debugData = { ...input.debugData };
    if (custom) {
      debugData.authorizationServer = authServerId;
      debugData.authorizationServerName =
        oktaStore.authorizationServers.findOneBy("server_id", authServerId)?.name ?? authServerId;
    }
    const sessionId = input.sessionId ?? "unknown";
    recordLogEvent(store, c, {
      eventType: (custom ? `app.oauth2.as.${kind}` : `app.oauth2.${kind}`) as LogEventType,
      actor: oauthClientActor(input.clientId, oktaStore.oauthClients.findOneBy("client_id", input.clientId)),
      target: input.target,
      clientId: input.clientIdOnRecord === false ? null : input.clientId,
      externalSessionId: sessionId,
      rootSessionId: sessionId,
      debugData,
    });
  };

  // The tokens one grant issued, one event each, in the order Okta records them.
  const recordUserGrant = (
    c: Context<AppEnv>,
    authServerId: string,
    grant: {
      clientId: string;
      userOktaId: string;
      grantType: "authorization_code" | "refresh_token";
      clientAuthType: string;
      grantedScope: string;
      requestedScope: string;
      accessToken: string;
      expiresAt: number;
      idToken?: string;
      refreshToken?: string;
      redirectUri?: string;
      code?: string;
    },
  ) => {
    const debugData: Record<string, unknown> = {
      grantType: grant.grantType,
      clientAuthType: grant.clientAuthType,
      requestedScopes: parseScope(grant.requestedScope).join(", "),
      grantedScopes: parseScope(grant.grantedScope).join(", "),
    };
    if (grant.redirectUri) debugData.redirectUri = grant.redirectUri;
    if (grant.code) debugData.authCode = accessTokenIds(grant.code).hash;
    const subject = tokenSubject(grant.userOktaId);
    const tokens: Array<[OAuthEventKind, LogTarget]> = [
      ["token.grant.access_token", tokenTarget("access_token", grant.accessToken, grant.expiresAt, grant.userOktaId)],
    ];
    if (grant.idToken) {
      tokens.push([
        "token.grant.id_token",
        tokenTarget("id_token", grant.idToken, grant.expiresAt, grant.userOktaId, grant.clientId),
      ]);
    }
    if (grant.refreshToken) {
      tokens.push([
        "token.grant.refresh_token",
        tokenTarget("refresh_token", grant.refreshToken, null, grant.userOktaId),
      ]);
    }
    for (const [kind, target] of tokens) {
      recordOAuthEvent(c, authServerId, kind, { clientId: grant.clientId, target: [subject, target], debugData });
    }
  };

  app.get("/.well-known/openid-configuration", (c) => {
    const server = resolveServer(ORG_AUTH_SERVER_ID, baseUrl, oktaStore);
    if (!server) return oktaError(c, 404, "E0000007", "Not found: org authorization server");
    return c.json(buildOidcConfiguration(baseUrl, server));
  });

  app.get("/oauth2/:authServerId/.well-known/openid-configuration", (c) => {
    const authServerId = c.req.param("authServerId");
    const server = resolveServer(authServerId, baseUrl, oktaStore);
    if (!server) return oktaError(c, 404, "E0000007", `Not found: authorization server '${authServerId}'`);
    return c.json(buildOidcConfiguration(baseUrl, server));
  });

  app.get("/oauth2/v1/keys", async (c) => {
    const { publicKey } = await keyPairPromise;
    const jwk = await exportJWK(publicKey);
    return c.json({
      keys: [{ ...jwk, kid: KID, use: "sig", alg: "RS256" }],
    });
  });

  app.get("/oauth2/:authServerId/v1/keys", async (c) => {
    const authServerId = c.req.param("authServerId");
    const server = resolveServer(authServerId, baseUrl, oktaStore);
    if (!server) return oktaError(c, 404, "E0000007", `Not found: authorization server '${authServerId}'`);

    const { publicKey } = await keyPairPromise;
    const jwk = await exportJWK(publicKey);
    return c.json({
      keys: [{ ...jwk, kid: KID, use: "sig", alg: "RS256" }],
    });
  });

  const applicationNotFound = (c: Context<AppEnv>, clientId: string): Response =>
    c.html(
      renderErrorPage("Application not found", `The client_id '${clientId}' is not registered.`, SERVICE_LABEL),
      400,
    );

  const renderAuthorizePage = (c: Context<AppEnv>, authServerId: string): Response => {
    const server = resolveServer(authServerId, baseUrl, oktaStore);
    if (!server) return oktaError(c, 404, "E0000007", `Not found: authorization server '${authServerId}'`);

    const clientId = c.req.query("client_id") ?? "";
    const redirectUri = c.req.query("redirect_uri") ?? "";
    const scope = c.req.query("scope") ?? "openid profile email";
    const state = c.req.query("state") ?? "";
    const nonce = c.req.query("nonce") ?? "";
    const responseMode = c.req.query("response_mode") ?? "query";
    const responseType = c.req.query("response_type") ?? "code";
    const codeChallenge = c.req.query("code_challenge") ?? "";
    const codeChallengeMethod = c.req.query("code_challenge_method") ?? "";

    if (responseType !== "code") {
      return c.html(
        renderErrorPage("Unsupported response_type", "Only response_type=code is supported.", SERVICE_LABEL),
        400,
      );
    }

    if (!redirectUri) {
      return c.html(
        renderErrorPage("Missing redirect URI", "The redirect_uri parameter is required.", SERVICE_LABEL),
        400,
      );
    }

    if (isDeactivatedClient(oktaStore, clientId)) return applicationNotFound(c, clientId);

    const configuredClients = getClientsForServer(oktaStore.oauthClients.all(), authServerId);
    let clientName = "";
    if (configuredClients.length > 0) {
      const client = configuredClients.find((entry) => entry.client_id === clientId);
      if (!client) {
        return applicationNotFound(c, clientId);
      }
      if (!matchesRedirectUri(redirectUri, client.redirect_uris)) {
        return c.html(
          renderErrorPage(
            "Redirect URI mismatch",
            "The redirect_uri is not registered for this application.",
            SERVICE_LABEL,
          ),
          400,
        );
      }
      clientName = client.name;
    }

    const request = { redirectUri, scope, state, nonce, clientId, responseMode, codeChallenge, codeChallengeMethod };
    const linkedApp = findLinkedApp(oktaStore, clientId);
    const completion = { kind: "oauth", request: { ...request, authServerId } };

    // An existing Okta session signs the user in silently, unless the client asks to prompt (prompt=login) or the last
    // authentication is older than max_age; prompt=none without one is refused with login_required. A session token
    // from the Authentication API opens the session it was issued for: "The sessionToken parameter serves as the
    // primary credentials."
    const prompts = (c.req.query("prompt") ?? "").split(/\s+/).filter(Boolean);
    const maxAge = Number.parseInt(c.req.query("max_age") ?? "", 10);
    let session: OktaSession | undefined;
    const sessionToken = consumeSessionToken(store, c.req.query("sessionToken") ?? "");
    const tokenUser = sessionToken && oktaStore.users.findOneBy("okta_id", sessionToken.userOktaId);
    if (sessionToken && tokenUser) {
      session = openSession(store, c, tokenUser, { sessionId: sessionToken.sessionId, amr: sessionToken.amr });
    } else if (!prompts.includes("login")) {
      session = cookieSession(store, c);
    }
    const sessionUser = session ? oktaStore.users.findOneBy("okta_id", session.user_okta_id) : undefined;
    const fresh =
      session && (Number.isNaN(maxAge) || Date.now() - Date.parse(session.authenticated_at) <= maxAge * 1000);
    if (session && sessionUser && sessionUser.status === "ACTIVE" && fresh) {
      if (!sessionUser.password_hash) {
        return completeAuthorization(c, authServerId, sessionUser, request, session, "reused");
      }
      // A user who signs in with a password has the sign-in policies applied to the session too: it may be too old
      // for the app's rule, or lack the second factor the rule asks for.
      const decision = evaluateSignOn(store, linkedApp, sessionUser);
      const satisfied = sessionSatisfies(decision, session);
      if (decision.access === "DENY") {
        recordSessionEvaluation(store, c, session, linkedApp, sessionUser, decision, "DENY");
        return c.html(
          renderErrorPage("Access denied", "The sign-in policy does not allow this sign-in.", SERVICE_LABEL),
          403,
        );
      }
      if (satisfied === "yes") {
        recordSessionEvaluation(store, c, session, linkedApp, sessionUser, decision, "ALLOW");
        return completeAuthorization(c, authServerId, sessionUser, request, session, "reused");
      }
      const factors = totpFactors(store, sessionUser);
      if (satisfied === "step-up" && !prompts.includes("none") && factors.length > 0) {
        recordSessionEvaluation(store, c, session, linkedApp, sessionUser, decision, "CHALLENGE");
        const transaction = startTransaction(store, {
          api: "idx",
          completion,
          appOktaId: linkedApp?.okta_id ?? null,
          stepUpSession: session,
        });
        return c.html(renderChallengePage(transaction, factors));
      }
    }
    if (prompts.includes("none")) {
      const denial: Record<string, string> = {
        error: "login_required",
        error_description: "The client specified not to prompt, but the user is not logged in.",
      };
      if (state) denial.state = state;
      if (responseMode === "form_post") return c.html(renderFormPostPage(redirectUri, denial, SERVICE_LABEL));
      const denialUrl = new URL(redirectUri);
      for (const [key, value] of Object.entries(denial)) denialUrl.searchParams.set(key, value);
      return c.redirect(denialUrl.toString(), 302);
    }

    // Users who have a password sign in with it; the others keep the account picker.
    const allUsers = oktaStore.users.all();
    const users = allUsers.filter((user) => !user.password_hash);
    const callbackPath = `${buildOAuthBasePath(authServerId)}/authorize/callback`;
    const buttons = users
      .map((user) =>
        renderUserButton({
          letter: (user.login[0] ?? "?").toUpperCase(),
          login: user.login,
          name: userDisplayName(user),
          email: user.email,
          formAction: callbackPath,
          hiddenFields: {
            user_ref: user.okta_id,
            redirect_uri: redirectUri,
            scope,
            state,
            nonce,
            client_id: clientId,
            response_mode: responseMode,
            code_challenge: codeChallenge,
            code_challenge_method: codeChallengeMethod,
            auth_server_id: authServerId,
          },
        }),
      )
      .join("\n");

    const subtitle = clientName
      ? `Sign in to <strong>${escapeHtml(clientName)}</strong> with your Okta account.`
      : "Choose a seeded user to continue.";

    if (allUsers.some((user) => user.password_hash)) {
      const transaction = startTransaction(store, { api: "idx", completion, appOktaId: linkedApp?.okta_id ?? null });
      return c.html(renderSignInPage(transaction, subtitle, buttons));
    }

    return c.html(
      renderCardPage(
        "Sign in with Okta",
        subtitle,
        users.length > 0 ? buttons : '<p class="empty">No users in the emulator store.</p>',
        SERVICE_LABEL,
      ),
    );
  };

  app.get("/oauth2/v1/authorize", (c) => renderAuthorizePage(c, ORG_AUTH_SERVER_ID));
  app.get("/oauth2/:authServerId/v1/authorize", (c) => renderAuthorizePage(c, c.req.param("authServerId")));

  type AuthorizationRequest = {
    redirectUri: string;
    scope: string;
    state: string;
    nonce: string;
    clientId: string;
    responseMode: string;
    codeChallenge: string;
    codeChallengeMethod: string;
  };

  // Issues the authorization code of a signed-in user: on a new session after the account picker ("picker") or the
  // sign-in pages, whose steps recorded the sign-in ("signed-in"), or silently on the session of the request
  // ("reused").
  const completeAuthorization = (
    c: Context<AppEnv>,
    authServerId: string,
    user: OktaUser,
    request: AuthorizationRequest,
    session: OktaSession,
    mode: "picker" | "signed-in" | "reused",
  ): Response => {
    const { redirectUri, scope, state, nonce, clientId, responseMode, codeChallenge, codeChallengeMethod } = request;
    // Okta only lets users assigned to an app sign in to it. The app is the one whose
    // credentials.oauthClient.client_id is this client; clients without such an app are not checked.
    const linkedApp = findLinkedApp(oktaStore, clientId);

    // A new session is a sign-in to Okta, recorded before access to the app is decided; a reused one is not.
    const signInSession = session.session_id;
    if (mode === "picker") {
      recordLogEvent(store, c, {
        eventType: "user.session.start",
        actor: userEntity(user),
        target: linkedApp ? [appTarget(linkedApp)] : [],
        externalSessionId: signInSession,
        rootSessionId: signInSession,
      });
    } else if (mode === "reused") {
      touchSession(store, session);
    }

    if (
      linkedApp &&
      !oktaStore.appAssignments
        .findBy("app_okta_id", linkedApp.okta_id)
        .some((assignment) => assignment.user_okta_id === user.okta_id)
    ) {
      recordLogEvent(store, c, {
        eventType: "app.generic.unauth_app_access_attempt",
        actor: userEntity(user),
        target: [appTarget(linkedApp)],
        externalSessionId: signInSession,
        rootSessionId: signInSession,
        outcome: { result: "FAILURE" },
        severity: "WARN",
      });
      const denial: Record<string, string> = {
        error: "access_denied",
        error_description: "User is not assigned to the client application.",
      };
      if (state) denial.state = state;
      if (responseMode === "form_post") {
        return c.html(renderFormPostPage(redirectUri, denial, SERVICE_LABEL));
      }
      const denialUrl = new URL(redirectUri);
      for (const [key, value] of Object.entries(denial)) denialUrl.searchParams.set(key, value);
      return c.redirect(denialUrl.toString(), 302);
    }

    const code = randomBytes(20).toString("hex");
    getPendingCodes(store).set(code, {
      userRef: user.okta_id,
      scope,
      redirectUri,
      clientId,
      nonce: nonce || null,
      codeChallenge: codeChallenge || null,
      codeChallengeMethod: codeChallengeMethod || null,
      authServerId,
      createdAt: Date.now(),
      sessionId: signInSession,
    });

    const codeId = accessTokenIds(code).hash;
    recordOAuthEvent(c, authServerId, "authorize.code", {
      clientId,
      target: [
        tokenSubject(user.okta_id),
        { id: codeId, type: "code", alternateId: null, displayName: "Authorization Code", detailEntry: null },
      ],
      sessionId: signInSession,
      debugData: {
        grantType: "authorization_code",
        responseType: "code",
        responseMode,
        redirectUri,
        requestedScopes: parseScope(scope).join(", "),
        grantedScopes: parseScope(scope).join(", "),
        userId: user.okta_id,
      },
    });

    debug("okta.oauth", `[callback] code=${code.slice(0, 8)}... user=${user.login} server=${authServerId}`);

    if (responseMode === "form_post") {
      return c.html(renderFormPostPage(redirectUri, { code, state }, SERVICE_LABEL));
    }

    const url = new URL(redirectUri);
    url.searchParams.set("code", code);
    if (state) url.searchParams.set("state", state);
    return c.redirect(url.toString(), 302);
  };

  const handleAuthorizeCallback = async (c: Context<AppEnv>, authServerId: string): Promise<Response> => {
    const server = resolveServer(authServerId, baseUrl, oktaStore);
    if (!server) return oktaError(c, 404, "E0000007", `Not found: authorization server '${authServerId}'`);

    const body = await c.req.parseBody();
    const userRef = bodyStr(body.user_ref);
    const redirectUri = bodyStr(body.redirect_uri);
    const scope = bodyStr(body.scope) || "openid profile email";
    const state = bodyStr(body.state);
    const nonce = bodyStr(body.nonce);
    const clientId = bodyStr(body.client_id);
    const responseMode = bodyStr(body.response_mode) || "query";
    const codeChallenge = bodyStr(body.code_challenge);
    const codeChallengeMethod = bodyStr(body.code_challenge_method);

    if (!redirectUri) {
      return c.html(
        renderErrorPage("Missing redirect URI", "The redirect_uri parameter is required.", SERVICE_LABEL),
        400,
      );
    }

    const user = findUserByRef(oktaStore, userRef);
    if (!user) {
      return c.html(renderErrorPage("Unknown user", "The selected user is not available.", SERVICE_LABEL), 400);
    }

    // The account picker signs in only the users who have no password; the others sign in with it.
    if (user.password_hash) {
      return c.html(
        renderErrorPage("Password required", "The selected user signs in with a password.", SERVICE_LABEL),
        400,
      );
    }

    // Okta only lets an ACTIVE user sign in; a suspended, deactivated, staged, or provisioned user is refused.
    if (user.status !== "ACTIVE") {
      return c.html(renderErrorPage("User not active", "The selected user cannot sign in.", SERVICE_LABEL), 400);
    }

    if (isDeactivatedClient(oktaStore, clientId)) return applicationNotFound(c, clientId);

    const configuredClients = getClientsForServer(oktaStore.oauthClients.all(), authServerId);
    if (configuredClients.length > 0) {
      const client = configuredClients.find((entry) => entry.client_id === clientId);
      if (!client) {
        return applicationNotFound(c, clientId);
      }
      if (!matchesRedirectUri(redirectUri, client.redirect_uris)) {
        return c.html(
          renderErrorPage(
            "Redirect URI mismatch",
            "The redirect_uri is not registered for this application.",
            SERVICE_LABEL,
          ),
          400,
        );
      }
    }

    const session = openSession(store, c, user);
    return completeAuthorization(
      c,
      authServerId,
      user,
      { redirectUri, scope, state, nonce, clientId, responseMode, codeChallenge, codeChallengeMethod },
      session,
      "picker",
    );
  };

  registerSignInCompletion(store, "oauth", (c, user, session, request) =>
    completeAuthorization(
      c,
      request.authServerId ?? ORG_AUTH_SERVER_ID,
      user,
      {
        redirectUri: request.redirectUri ?? "",
        scope: request.scope ?? "",
        state: request.state ?? "",
        nonce: request.nonce ?? "",
        clientId: request.clientId ?? "",
        responseMode: request.responseMode ?? "query",
        codeChallenge: request.codeChallenge ?? "",
        codeChallengeMethod: request.codeChallengeMethod ?? "",
      },
      session,
      "signed-in",
    ),
  );

  app.post("/oauth2/v1/authorize/callback", (c) => handleAuthorizeCallback(c, ORG_AUTH_SERVER_ID));
  app.post("/oauth2/:authServerId/v1/authorize/callback", (c) =>
    handleAuthorizeCallback(c, c.req.param("authServerId")),
  );

  const handleToken = async (c: Context<AppEnv>, authServerId: string): Promise<Response> => {
    const server = resolveServer(authServerId, baseUrl, oktaStore);
    if (!server) return oktaError(c, 404, "E0000007", `Not found: authorization server '${authServerId}'`);

    const body = await parseTokenLikeBody(c);
    const grantType = body.grant_type ?? "";
    const code = body.code ?? "";
    const redirectUri = body.redirect_uri ?? "";
    const codeVerifier = body.code_verifier;
    const refreshToken = body.refresh_token ?? "";
    const requestedScope = body.scope ?? "";

    const creds = parseClientCredentials(c, body);
    const validation = validateClient(oktaStore.oauthClients.all(), authServerId, creds.clientId, creds.clientSecret);
    if (validation.error) {
      return c.json(validation.error.body, validation.error.status as 401);
    }
    if (isDeactivatedClient(oktaStore, creds.clientId)) {
      return c.json({ error: "invalid_client", error_description: "Unknown client." }, 401);
    }
    const validatedClient = validation.client;

    if (grantType === "authorization_code") {
      const pending = getPendingCodes(store).get(code);
      if (!pending || isCodeExpired(pending)) {
        if (pending) getPendingCodes(store).delete(code);
        return c.json({ error: "invalid_grant", error_description: "Authorization code is invalid or expired." }, 400);
      }
      if (pending.authServerId !== authServerId) {
        return c.json({ error: "invalid_grant", error_description: "Authorization server mismatch." }, 400);
      }
      if (redirectUri && redirectUri !== pending.redirectUri) {
        return c.json({ error: "invalid_grant", error_description: "redirect_uri does not match." }, 400);
      }
      if (validatedClient && validatedClient.client_id !== pending.clientId) {
        return c.json(
          { error: "invalid_grant", error_description: "Authorization code was not issued to this client." },
          400,
        );
      }

      if (pending.codeChallenge !== null) {
        if (!codeVerifier) {
          return c.json({ error: "invalid_grant", error_description: "PKCE verification failed." }, 400);
        }
        const method = (pending.codeChallengeMethod ?? "plain").toLowerCase();
        if (method === "s256") {
          const expected = createHash("sha256").update(codeVerifier).digest("base64url");
          if (expected !== pending.codeChallenge) {
            return c.json({ error: "invalid_grant", error_description: "PKCE verification failed." }, 400);
          }
        } else if (method === "plain") {
          if (codeVerifier !== pending.codeChallenge) {
            return c.json({ error: "invalid_grant", error_description: "PKCE verification failed." }, 400);
          }
        } else {
          return c.json({ error: "invalid_grant", error_description: "PKCE verification failed." }, 400);
        }
      }

      const user = findUserByRef(oktaStore, pending.userRef);
      if (!user) return c.json({ error: "invalid_grant", error_description: "Unknown user." }, 400);
      getPendingCodes(store).delete(code);

      const now = Math.floor(Date.now() / 1000);
      const audienceClient = pending.clientId || creds.clientId || "okta-client";
      const scope = pending.scope || "openid profile email";
      const accessToken = `okta_${randomBytes(20).toString("base64url")}`;
      const newRefreshToken = `r_okta_${randomBytes(20).toString("base64url")}`;

      getAccessTokens(store).set(accessToken, {
        authServerId,
        clientId: audienceClient,
        scope,
        issuedAt: now,
        expiresAt: now + 3600,
        userOktaId: user.okta_id,
        username: user.login,
      });
      getRefreshTokens(store).set(newRefreshToken, {
        authServerId,
        clientId: audienceClient,
        scope,
        userOktaId: user.okta_id,
        username: user.login,
        nonce: pending.nonce,
        sessionId: pending.sessionId,
      });

      tokenMap?.set(accessToken, {
        login: user.login,
        id: user.id,
        scopes: parseScope(scope),
      });

      const idToken = await createIdToken(oktaStore, user, audienceClient, pending.nonce, server.issuer, scope);
      getIdTokenSessions(store).set(idTokenKey(idToken), {
        userOktaId: user.okta_id,
        sessionId: pending.sessionId ?? null,
      });

      const linkedApp = findLinkedApp(oktaStore, pending.clientId);
      if (linkedApp) {
        recordLogEvent(store, c, {
          eventType: "user.authentication.sso",
          actor: userEntity(user),
          target: [appTarget(linkedApp, { signOnModeType: "OPENID_CONNECT" }), appUserTarget(user)],
          clientId: pending.clientId,
          externalSessionId: pending.sessionId ?? null,
          rootSessionId: pending.sessionId,
          debugData: { signOnMode: "OpenID Connect", redirectUri: pending.redirectUri },
        });
      }

      recordUserGrant(c, authServerId, {
        clientId: audienceClient,
        userOktaId: user.okta_id,
        grantType: "authorization_code",
        clientAuthType: clientAuthType(c, validatedClient),
        grantedScope: scope,
        requestedScope: requestedScope,
        accessToken,
        expiresAt: now + 3600,
        idToken,
        refreshToken: newRefreshToken,
        redirectUri: pending.redirectUri,
        code,
      });

      return c.json({
        token_type: "Bearer",
        expires_in: 3600,
        access_token: accessToken,
        refresh_token: newRefreshToken,
        id_token: idToken,
        scope,
      });
    }

    if (grantType === "refresh_token") {
      const existing = getRefreshTokens(store).get(refreshToken);
      if (!existing) {
        return c.json({ error: "invalid_grant", error_description: "Invalid refresh token." }, 400);
      }
      if (existing.authServerId !== authServerId) {
        return c.json({ error: "invalid_grant", error_description: "Authorization server mismatch." }, 400);
      }
      if (validatedClient && validatedClient.client_id !== existing.clientId) {
        return c.json(
          { error: "invalid_grant", error_description: "Refresh token was not issued to this client." },
          400,
        );
      }

      const user = oktaStore.users.findOneBy("okta_id", existing.userOktaId);
      if (!user) return c.json({ error: "invalid_grant", error_description: "Unknown user." }, 400);
      if (ownerIsInactive(oktaStore, user.okta_id)) {
        return c.json({ error: "invalid_grant", error_description: "The refresh token is invalid or expired." }, 400);
      }
      getRefreshTokens(store).delete(refreshToken);

      const now = Math.floor(Date.now() / 1000);
      const nextAccessToken = `okta_${randomBytes(20).toString("base64url")}`;
      const nextRefreshToken = `r_okta_${randomBytes(20).toString("base64url")}`;
      const scope = requestedScope || existing.scope;

      getAccessTokens(store).set(nextAccessToken, {
        authServerId,
        clientId: existing.clientId,
        scope,
        issuedAt: now,
        expiresAt: now + 3600,
        userOktaId: user.okta_id,
        username: user.login,
      });
      getRefreshTokens(store).set(nextRefreshToken, {
        ...existing,
        scope,
      });

      tokenMap?.set(nextAccessToken, {
        login: user.login,
        id: user.id,
        scopes: parseScope(scope),
      });

      const response: Record<string, unknown> = {
        token_type: "Bearer",
        expires_in: 3600,
        access_token: nextAccessToken,
        refresh_token: nextRefreshToken,
        scope,
      };

      if (parseScope(scope).includes("openid")) {
        response.id_token = await createIdToken(
          oktaStore,
          user,
          existing.clientId,
          existing.nonce,
          server.issuer,
          scope,
        );
        getIdTokenSessions(store).set(idTokenKey(response.id_token as string), {
          userOktaId: user.okta_id,
          sessionId: existing.sessionId ?? null,
        });
      }

      recordUserGrant(c, authServerId, {
        clientId: existing.clientId,
        userOktaId: user.okta_id,
        grantType: "refresh_token",
        clientAuthType: clientAuthType(c, validatedClient),
        grantedScope: scope,
        requestedScope,
        accessToken: nextAccessToken,
        expiresAt: now + 3600,
        idToken: response.id_token as string | undefined,
        refreshToken: nextRefreshToken,
      });

      return c.json(response);
    }

    if (grantType === "client_credentials") {
      if (oktaStore.oauthClients.all().length > 0 && !validatedClient) {
        return c.json({ error: "invalid_client", error_description: "Unknown client." }, 401);
      }

      const scope = requestedScope || ".default";
      const now = Math.floor(Date.now() / 1000);
      const accessToken = `okta_${randomBytes(20).toString("base64url")}`;
      const clientId = validatedClient?.client_id ?? creds.clientId;

      if (!clientId) {
        return c.json({ error: "invalid_client", error_description: "client_id is required." }, 401);
      }

      getAccessTokens(store).set(accessToken, {
        authServerId,
        clientId,
        scope,
        issuedAt: now,
        expiresAt: now + 3600,
        userOktaId: null,
        username: null,
      });

      tokenMap?.set(accessToken, {
        login: clientId,
        id: 0,
        scopes: parseScope(scope),
      });

      recordOAuthEvent(c, authServerId, "token.grant.access_token", {
        clientId,
        target: [tokenTarget("access_token", accessToken, now + 3600, null)],
        clientIdOnRecord: false,
        debugData: {
          grantType: "client_credentials",
          clientAuthType: clientAuthType(c, validatedClient),
          requestedScopes: parseScope(requestedScope).join(", "),
          grantedScopes: parseScope(scope).join(", "),
        },
      });

      return c.json({
        token_type: "Bearer",
        expires_in: 3600,
        access_token: accessToken,
        scope,
      });
    }

    return c.json({ error: "unsupported_grant_type" }, 400);
  };

  app.post("/oauth2/v1/token", (c) => handleToken(c, ORG_AUTH_SERVER_ID));
  app.post("/oauth2/:authServerId/v1/token", (c) => handleToken(c, c.req.param("authServerId")));

  const handleUserInfo = (c: Context<AppEnv>, authServerId: string): Response => {
    const server = resolveServer(authServerId, baseUrl, oktaStore);
    if (!server) return oktaError(c, 404, "E0000007", `Not found: authorization server '${authServerId}'`);

    const token = c.get("authToken") ?? "";
    const access = getAccessTokens(store).get(token);
    if (!access || access.authServerId !== authServerId || !access.userOktaId) {
      return unauthorizedOAuthError();
    }

    const user = oktaStore.users.findOneBy("okta_id", access.userOktaId);
    if (!user || ownerIsInactive(oktaStore, user.okta_id)) return unauthorizedOAuthError();

    const claims: Record<string, unknown> = {
      sub: user.okta_id,
      name: userDisplayName(user),
      preferred_username: user.login,
      email: user.email,
      email_verified: true,
      locale: user.locale,
      zoneinfo: user.time_zone,
    };

    if (parseScope(access.scope).includes("groups")) {
      claims.groups = collectUserGroups(oktaStore, user);
    }

    return c.json(claims);
  };

  app.get("/oauth2/v1/userinfo", (c) => handleUserInfo(c, ORG_AUTH_SERVER_ID));
  app.get("/oauth2/:authServerId/v1/userinfo", (c) => handleUserInfo(c, c.req.param("authServerId")));

  const handleRevoke = async (c: Context<AppEnv>, authServerId: string): Promise<Response> => {
    const server = resolveServer(authServerId, baseUrl, oktaStore);
    if (!server) return oktaError(c, 404, "E0000007", `Not found: authorization server '${authServerId}'`);

    const body = await parseTokenLikeBody(c);
    const token = body.token ?? "";
    const access = getAccessTokens(store).get(token);
    const refresh = getRefreshTokens(store).get(token);
    if (access || refresh) {
      const target = access
        ? tokenTarget("access_token", token, access.expiresAt, access.userOktaId ?? access.clientId)
        : tokenTarget("refresh_token", token, null, refresh!.userOktaId);
      recordOAuthEvent(c, authServerId, "token.revoke", {
        clientId: (access ?? refresh)!.clientId,
        target: [target],
        clientIdOnRecord: false,
        debugData: {},
      });
    }
    getAccessTokens(store).delete(token);
    getRefreshTokens(store).delete(token);
    tokenMap?.delete(token);
    return c.body("", 200);
  };

  app.post("/oauth2/v1/revoke", (c) => handleRevoke(c, ORG_AUTH_SERVER_ID));
  app.post("/oauth2/:authServerId/v1/revoke", (c) => handleRevoke(c, c.req.param("authServerId")));

  const handleIntrospect = async (c: Context<AppEnv>, authServerId: string): Promise<Response> => {
    const server = resolveServer(authServerId, baseUrl, oktaStore);
    if (!server) return oktaError(c, 404, "E0000007", `Not found: authorization server '${authServerId}'`);

    const body = await parseTokenLikeBody(c);
    const token = body.token ?? "";
    const creds = parseClientCredentials(c, body);

    const validation = validateClient(oktaStore.oauthClients.all(), authServerId, creds.clientId, creds.clientSecret);
    if (validation.error) {
      return c.json(validation.error.body, validation.error.status as 401);
    }
    if (isDeactivatedClient(oktaStore, creds.clientId)) {
      return c.json({ error: "invalid_client", error_description: "Unknown client." }, 401);
    }

    const now = Math.floor(Date.now() / 1000);
    const access = getAccessTokens(store).get(token);
    if (
      access &&
      access.authServerId === authServerId &&
      access.expiresAt > now &&
      !ownerIsInactive(oktaStore, access.userOktaId)
    ) {
      return c.json({
        active: true,
        token_type: "Bearer",
        scope: access.scope,
        client_id: access.clientId,
        username: access.username,
        sub: access.userOktaId,
        aud: server.audiences,
        iss: server.issuer,
        exp: access.expiresAt,
        iat: access.issuedAt,
      });
    }

    const refresh = getRefreshTokens(store).get(token);
    if (refresh && refresh.authServerId === authServerId && !ownerIsInactive(oktaStore, refresh.userOktaId)) {
      return c.json({
        active: true,
        token_type: "refresh_token",
        scope: refresh.scope,
        client_id: refresh.clientId,
        username: refresh.username,
        sub: refresh.userOktaId,
        aud: server.audiences,
        iss: server.issuer,
      });
    }

    return c.json({ active: false });
  };

  app.post("/oauth2/v1/introspect", (c) => handleIntrospect(c, ORG_AUTH_SERVER_ID));
  app.post("/oauth2/:authServerId/v1/introspect", (c) => handleIntrospect(c, c.req.param("authServerId")));

  const handleLogout = (c: Context<AppEnv>, authServerId: string): Response => {
    const server = resolveServer(authServerId, baseUrl, oktaStore);
    if (!server) return oktaError(c, 404, "E0000007", `Not found: authorization server '${authServerId}'`);

    // The logout ends the Okta session of the request's cookie when the ID token hint names its user ("if the subject
    // matches the current Okta session"); it does not revoke the user's tokens.
    const hint = c.req.query("id_token_hint");
    const signedIn = hint ? getIdTokenSessions(store).get(idTokenKey(hint)) : undefined;
    const session = cookieSession(store, c);
    const sessionUser = session ? oktaStore.users.findOneBy("okta_id", session.user_okta_id) : undefined;
    if (session && sessionUser && signedIn?.userOktaId === sessionUser.okta_id) {
      endSession(store, session);
      clearSessionCookie(c);
      recordLogEvent(store, c, {
        eventType: "user.session.end",
        actor: userEntity(sessionUser),
        target: [userEntity(sessionUser)],
        externalSessionId: session.session_id,
        rootSessionId: session.session_id,
      });
    }

    const postLogoutRedirectUri = c.req.query("post_logout_redirect_uri");
    if (!postLogoutRedirectUri) return c.text("Logged out");

    const scopedClients = getClientsForServer(oktaStore.oauthClients.all(), authServerId);
    if (scopedClients.length > 0) {
      const isAllowed = scopedClients.some((client) => matchesRedirectUri(postLogoutRedirectUri, client.redirect_uris));
      if (!isAllowed) return c.text("Invalid post_logout_redirect_uri", 400);
    }

    return c.redirect(postLogoutRedirectUri, 302);
  };

  app.get("/oauth2/v1/logout", (c) => handleLogout(c, ORG_AUTH_SERVER_ID));
  app.get("/oauth2/:authServerId/v1/logout", (c) => handleLogout(c, c.req.param("authServerId")));
}

export { DEFAULT_AUTH_SERVER_ID };
