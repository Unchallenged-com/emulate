import type { AppEnv, Context, RouteContext } from "@emulators/core";
import { bodyStr, escapeAttr, escapeHtml, renderCardPage, renderErrorPage } from "@emulators/core";
import type { OktaFactor, OktaSession, OktaUser } from "../entities.js";
import { oktaError, readJsonObject } from "../route-helpers.js";
import { addSessionMethods, openSession } from "../sessions.js";
import {
  consumeSessionToken,
  endTransaction,
  factorStep,
  findTransaction,
  issueSessionToken,
  passwordStep,
  signInCompletion,
  startTransaction,
  totpFactors,
  transactionUser,
  type SignInTransaction,
} from "../sign-in.js";
import { getOktaStore } from "../store.js";

// The sign-in, through two interfaces: HTML forms posting to the paths of Okta's hosted sign-in page
// (`/idp/idx/identify`, `/idp/idx/challenge/answer`), and the Classic Engine Authentication API (`/api/v1/authn`,
// https://developer.okta.com/docs/reference/api/authn/), which "still works in Identity Engine".

const SERVICE_LABEL = "Okta";
const AUTHENTICATION_FAILED = "Authentication failed";
const INVALID_PASSCODE = "Invalid Passcode/Answer";

function errorLine(error: string | undefined): string {
  return error ? `<p class="error-msg">${escapeHtml(error)}</p>` : "";
}

/** The username and password form; `picker` is the account picker of the users who have no password. */
export function renderSignInPage(transaction: SignInTransaction, subtitle: string, picker: string, error?: string) {
  const formHtml = `${errorLine(error)}
<form method="post" action="/idp/idx/identify" class="checkout-form-section">
<input type="hidden" name="stateHandle" value="${escapeAttr(transaction.handle)}"/>
<label class="checkout-form-label" for="identifier">Username</label>
<input class="checkout-input" id="identifier" name="identifier" type="text" autocomplete="username"/>
<label class="checkout-form-label" for="passcode">Password</label>
<input class="checkout-input" id="passcode" type="password" name="credentials.passcode" autocomplete="current-password"/>
<button type="submit" class="user-btn"><span class="user-text"><span class="user-login">Sign in</span></span></button>
</form>${picker}`;
  return renderCardPage("Sign in with Okta", subtitle, formHtml, SERVICE_LABEL);
}

export function renderChallengePage(transaction: SignInTransaction, factors: OktaFactor[], error?: string) {
  const name = factors[0]?.provider === "OKTA" ? "Okta Verify" : "Google Authenticator";
  const formHtml = `${errorLine(error)}
<form method="post" action="/idp/idx/challenge/answer" class="checkout-form-section">
<input type="hidden" name="stateHandle" value="${escapeAttr(transaction.handle)}"/>
<label class="checkout-form-label" for="passcode">Enter code</label>
<input class="checkout-input" id="passcode" type="text" inputmode="numeric" name="credentials.passcode" autocomplete="one-time-code"/>
<button type="submit" class="user-btn"><span class="user-text"><span class="user-login">Verify</span></span></button>
</form>`;
  return renderCardPage(
    `Verify with ${name}`,
    "Enter the code displayed on your authenticator app.",
    formHtml,
    SERVICE_LABEL,
  );
}

function deniedPage(c: Context<AppEnv>): Response {
  return c.html(
    renderErrorPage("Access denied", "The sign-in policy does not allow this sign-in.", SERVICE_LABEL),
    403,
  );
}

function noFactorPage(c: Context<AppEnv>): Response {
  return c.html(
    renderErrorPage(
      "No factor to verify",
      "The sign-in policy asks for two factors, and the user has no factor the emulator verifies.",
      SERVICE_LABEL,
    ),
    403,
  );
}

function unknownTransactionPage(c: Context<AppEnv>): Response {
  return c.html(renderErrorPage("Sign-in expired", "This sign-in is unknown or already complete.", SERVICE_LABEL), 400);
}

/** The user of an authentication transaction, as the Authentication API embeds it. */
function authnUser(user: OktaUser): Record<string, unknown> {
  return {
    id: user.okta_id,
    passwordChanged: user.password_changed_at,
    profile: {
      login: user.login,
      firstName: user.first_name,
      lastName: user.last_name,
      locale: user.locale,
      timeZone: user.time_zone,
    },
  };
}

export function signInRoutes({ app, store, baseUrl }: RouteContext): void {
  const oktaStore = getOktaStore(store);

  const link = (path: string, name?: string) => ({
    ...(name ? { name } : {}),
    href: `${baseUrl}${path}`,
    hints: { allow: ["POST"] },
  });

  /** Opens the session of a completed sign-in page, or adds the factor to the session a step-up was for. */
  const finishPages = async (c: Context<AppEnv>, transaction: SignInTransaction, user: OktaUser) => {
    endTransaction(store, transaction);
    let session: OktaSession | undefined;
    if (transaction.stepUp) {
      const existing = oktaStore.sessions.findOneBy("session_id", transaction.sessionId);
      if (existing) session = addSessionMethods(store, existing, transaction.amr);
    }
    session ??= openSession(store, c, user, { sessionId: transaction.sessionId, amr: transaction.amr });
    const completion = transaction.completion && signInCompletion(store, transaction.completion.kind);
    if (!completion || !transaction.completion) return unknownTransactionPage(c);
    return completion(c, user, session, transaction.completion.request);
  };

  app.post("/idp/idx/identify", async (c) => {
    const body = await c.req.parseBody();
    const transaction = findTransaction(store, bodyStr(body.stateHandle), "idx");
    if (!transaction || transaction.status !== "IDENTIFY") return unknownTransactionPage(c);

    const step = passwordStep(store, c, transaction, bodyStr(body.identifier), bodyStr(body["credentials.passcode"]));
    switch (step.kind) {
      case "refused":
      case "locked":
        return c.html(renderSignInPage(transaction, "Sign in with your Okta account.", "", AUTHENTICATION_FAILED), 401);
      case "denied":
        endTransaction(store, transaction);
        return deniedPage(c);
      case "no-factor":
        endTransaction(store, transaction);
        return noFactorPage(c);
      case "challenge":
        return c.html(renderChallengePage(transaction, step.factors));
      case "authenticated":
        return finishPages(c, transaction, step.user);
    }
  });

  app.post("/idp/idx/challenge/answer", async (c) => {
    const body = await c.req.parseBody();
    const transaction = findTransaction(store, bodyStr(body.stateHandle), "idx");
    const user = transaction && transactionUser(store, transaction);
    if (!transaction || transaction.status !== "CHALLENGE" || !user) return unknownTransactionPage(c);
    const factors = totpFactors(store, user);
    if (factors.length === 0) return noFactorPage(c);

    const step = factorStep(store, c, transaction, user, factors, bodyStr(body["credentials.passcode"]));
    if (step.kind === "invalid") return c.html(renderChallengePage(transaction, factors, INVALID_PASSCODE), 403);
    return finishPages(c, transaction, step.user);
  });

  // --- The Classic Engine Authentication API ---

  const authenticationFailed = (c: Context<AppEnv>) => oktaError(c, 401, "E0000004", AUTHENTICATION_FAILED);
  const invalidToken = (c: Context<AppEnv>) => oktaError(c, 401, "E0000011", "Invalid token provided");

  const factorsOf = (user: OktaUser) =>
    totpFactors(store, user).map((factor) => ({
      id: factor.factor_id,
      factorType: factor.factor_type,
      provider: factor.provider,
      vendorName: factor.provider,
      profile: { credentialId: user.login },
      _links: { verify: link(`/api/v1/authn/factors/${encodeURIComponent(factor.factor_id)}/verify`) },
    }));

  const mfaRequired = (transaction: SignInTransaction, user: OktaUser) => ({
    stateToken: transaction.handle,
    status: "MFA_REQUIRED",
    _embedded: { user: authnUser(user), factors: factorsOf(user) },
    _links: { cancel: link("/api/v1/authn/cancel") },
  });

  const success = (transaction: SignInTransaction, user: OktaUser) => {
    endTransaction(store, transaction);
    return {
      status: "SUCCESS",
      sessionToken: issueSessionToken(store, transaction),
      _embedded: { user: authnUser(user) },
    };
  };

  app.post("/api/v1/authn", async (c) => {
    const body = await readJsonObject(c);
    const stateToken = typeof body.stateToken === "string" ? body.stateToken : "";
    // With only a state token, the request reads the transaction's current state.
    if (stateToken && body.username === undefined) {
      const transaction = findTransaction(store, stateToken, "authn");
      const user = transaction && transactionUser(store, transaction);
      if (!transaction || !user) return invalidToken(c);
      return c.json(mfaRequired(transaction, user));
    }

    const transaction = startTransaction(store, { api: "authn", completion: null, appOktaId: null });
    const username = typeof body.username === "string" ? body.username : "";
    const password = typeof body.password === "string" ? body.password : "";
    const step = passwordStep(store, c, transaction, username, password);
    if (step.kind !== "challenge") endTransaction(store, transaction);
    switch (step.kind) {
      case "locked":
        // Hidden by default ("hide lockout failures"); shown, the transaction completes with LOCKED_OUT.
        if (!step.showLockoutFailures) return authenticationFailed(c);
        return c.json({ status: "LOCKED_OUT", _links: { next: link("/api/v1/authn/recovery/unlock", "unlock") } });
      case "refused":
      case "denied":
      case "no-factor":
        // "A 401 Unauthorized status code is returned for requests with invalid credentials, locked out accounts, or
        // when access is denied because of a sign-on policy."
        return authenticationFailed(c);
      case "challenge":
        return c.json(mfaRequired(transaction, step.user));
      case "authenticated":
        return c.json(success(transaction, step.user));
    }
  });

  app.post("/api/v1/authn/factors/:factorId/verify", async (c) => {
    const body = await readJsonObject(c);
    const transaction = findTransaction(store, typeof body.stateToken === "string" ? body.stateToken : "", "authn");
    const user = transaction && transactionUser(store, transaction);
    if (!transaction || !user) return invalidToken(c);
    if (transaction.status !== "CHALLENGE") {
      return oktaError(c, 403, "E0000079", "This operation is not allowed in the current authentication state.", [
        { errorSummary: "This operation is not allowed in the current authentication state." },
      ]);
    }
    const factor = totpFactors(store, user).find((entry) => entry.factor_id === c.req.param("factorId"));
    if (!factor) return oktaError(c, 404, "E0000007", "Not found: factor");

    const passCode = typeof body.passCode === "string" ? body.passCode : "";
    const step = factorStep(store, c, transaction, user, [factor], passCode);
    if (step.kind === "invalid") {
      return oktaError(c, 403, "E0000068", INVALID_PASSCODE, [
        { errorSummary: "Your passcode doesn't match our records. Please try again." },
      ]);
    }
    return c.json(success(transaction, step.user));
  });

  app.post("/api/v1/authn/cancel", async (c) => {
    const body = await readJsonObject(c);
    const transaction = findTransaction(store, typeof body.stateToken === "string" ? body.stateToken : "", "authn");
    if (!transaction) return invalidToken(c);
    endTransaction(store, transaction);
    return c.json({});
  });

  // A session token converted to a session cookie, then a redirect to the landing page
  // (https://developer.okta.com/docs/guides/session-cookie/).
  app.get("/login/sessionCookieRedirect", (c) => {
    const entry = consumeSessionToken(store, c.req.query("token") ?? "");
    const user = entry && oktaStore.users.findOneBy("okta_id", entry.userOktaId);
    const redirectUrl = c.req.query("redirectUrl") ?? "";
    if (!entry || !user || !redirectUrl) {
      return c.html(
        renderErrorPage("Invalid session token", "The session token is invalid or expired.", SERVICE_LABEL),
        400,
      );
    }
    openSession(store, c, user, { sessionId: entry.sessionId, amr: entry.amr });
    return c.redirect(redirectUrl, 302);
  });
}
