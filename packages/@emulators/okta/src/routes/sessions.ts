import type { AppEnv, Context, RouteContext, Store } from "@emulators/core";
import type { OktaSession, OktaUser } from "../entities.js";
import { oktaError, requireManagementAuth } from "../route-helpers.js";
import {
  cookieSession,
  endSession,
  isSessionActive,
  sessionResponse,
  touchSession,
  userSessions,
} from "../sessions.js";
import { getOktaStore } from "../store.js";
import { recordManagementEvent, userEntity } from "../system-log.js";

// The Sessions API's session operations: https://developer.okta.com/docs/api/openapi/okta-management/management/tag/Session/

/**
 * Ends a session an administrator revokes, recorded as user.session.end on the user ("a separate user.session.end
 * ... for each of the user's active sessions"). Recorded session ends carry the request's debug data only.
 */
export function revokeSession(store: Store, c: Context<AppEnv>, auth: { login: string }, session: OktaSession): void {
  const user = getOktaStore(store).users.findOneBy("okta_id", session.user_okta_id);
  endSession(store, session);
  if (user) recordManagementEvent(store, c, auth, "user.session.end", [userEntity(user)]);
}

/**
 * Ends every session of the user, one user.session.end each, then records user.session.clear: what Okta writes when
 * an administrator revokes a user's sessions or deactivates the user. With `keepCurrent`, the session the request is
 * made in stays open when it is the user's own, as the password operations' `revokeSessions` documents.
 */
export function clearUserSessions(
  store: Store,
  c: Context<AppEnv>,
  auth: { login: string },
  user: OktaUser,
  keepCurrent = false,
): void {
  const current = keepCurrent ? cookieSession(store, c) : undefined;
  for (const session of userSessions(store, user.okta_id)) {
    if (session.session_id !== current?.session_id) revokeSession(store, c, auth, session);
  }
  recordManagementEvent(store, c, auth, "user.session.clear", [userEntity(user)]);
}

export function sessionRoutes({ app, store, baseUrl, tokenMap }: RouteContext): void {
  const oktaStore = getOktaStore(store);

  const sessionOf = (c: Context<AppEnv>) => {
    const session = oktaStore.sessions.findOneBy("session_id", c.req.param("sessionId"));
    return session && isSessionActive(session) ? session : undefined;
  };
  const notFound = (c: Context<AppEnv>) =>
    oktaError(c, 404, "E0000007", `Not found: Resource not found: ${c.req.param("sessionId")} (Session)`);
  const respond = (c: Context<AppEnv>, session: OktaSession) => {
    const user = oktaStore.users.findOneBy("okta_id", session.user_okta_id);
    if (!user) return notFound(c);
    return c.json(sessionResponse(store, baseUrl, session, user));
  };

  app.get("/api/v1/sessions/:sessionId", (c) => {
    const auth = requireManagementAuth(c, tokenMap);
    if (auth instanceof Response) return auth;
    const session = sessionOf(c);
    if (!session) return notFound(c);
    return respond(c, session);
  });

  app.post("/api/v1/sessions/:sessionId/lifecycle/refresh", (c) => {
    const auth = requireManagementAuth(c, tokenMap);
    if (auth instanceof Response) return auth;
    const session = sessionOf(c);
    if (!session) return notFound(c);
    // "A successful response contains the refreshed session with an updated expiresAt timestamp."
    return respond(c, touchSession(store, session));
  });

  app.delete("/api/v1/sessions/:sessionId", (c) => {
    const auth = requireManagementAuth(c, tokenMap);
    if (auth instanceof Response) return auth;
    const session = sessionOf(c);
    if (!session) return notFound(c);
    revokeSession(store, c, auth, session);
    return c.body(null, 204);
  });
}
