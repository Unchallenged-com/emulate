import { describe, expect, it } from "vitest";
import { Hono, Store, WebhookDispatcher, authMiddleware } from "@emulators/core";
import type { TokenMap } from "@emulators/core";
import { totpCode } from "../credentials.js";
import { oktaPlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const redirectUri = "http://localhost:3000/callback";
const admin = { Authorization: "SSWS admin-token", "Content-Type": "application/json" };
const portal = { client_id: "portal", client_secret: "portal-secret" };
const payroll = { client_id: "payroll", client_secret: "payroll-secret" };
const PASSWORD = "Correct-Horse-7";
const SECRET = "JBSWY3DPEHPK3PXP";
const form = { "Content-Type": "application/x-www-form-urlencoded" };

function createTestApp() {
  const tokenMap: TokenMap = new Map([["admin-token", { login: "ada@example.com", id: 1, scopes: ["okta.*"] }]]);
  const app = new Hono();
  app.use("*", authMiddleware(tokenMap));
  const store = new Store();
  oktaPlugin.register(app as any, store, new WebhookDispatcher(), base, tokenMap);
  oktaPlugin.seed?.(store, base);
  seedFromConfig(store, base, {
    users: [
      { okta_id: "00u_ada", login: "ada@example.com", first_name: "Ada", last_name: "Admin" },
      { okta_id: "00u_alice", login: "alice@example.com", first_name: "Alice", last_name: "Doe", password: PASSWORD },
      { okta_id: "00u_bob", login: "bob@example.com", first_name: "Bob", last_name: "Roe", password: PASSWORD },
      { okta_id: "00u_carol", login: "carol@example.com", first_name: "Carol", last_name: "Poe" },
    ],
    factors: [{ okta_id: "ost_alice", user_okta_id: "00u_alice", provider: "GOOGLE", shared_secret: SECRET }],
    apps: [
      { okta_id: "0oa_portal", name: "portal", label: "Portal", credentials: { oauthClient: { client_id: "portal" } } },
      {
        okta_id: "0oa_payroll",
        name: "payroll",
        label: "Payroll",
        credentials: { oauthClient: { client_id: "payroll" } },
      },
    ],
    oauth_clients: [
      { ...portal, name: "Portal", redirect_uris: [redirectUri], auth_server_id: "default" },
      { ...payroll, name: "Payroll", redirect_uris: [redirectUri], auth_server_id: "default" },
    ],
    app_assignments: ["00u_alice", "00u_bob", "00u_carol"].flatMap((user) => [
      { app_okta_id: "0oa_portal", user_okta_id: user },
      { app_okta_id: "0oa_payroll", user_okta_id: user },
    ]),
  });
  return app;
}

async function call(app: Hono<any>, method: string, path: string, body?: unknown) {
  const response = await app.request(`${base}${path}`, {
    method,
    headers: admin,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  return { status: response.status, body: text ? JSON.parse(text) : null };
}

async function events(app: Hono<any>): Promise<any[]> {
  return (await call(app, "GET", "/api/v1/logs?limit=1000")).body;
}

function authorize(app: Hono<any>, client = portal, cookie?: string) {
  const query = `client_id=${client.client_id}&redirect_uri=${encodeURIComponent(redirectUri)}&scope=openid&state=s1`;
  return app.request(`${base}/oauth2/default/v1/authorize?${query}`, { headers: cookie ? { Cookie: cookie } : {} });
}

function hiddenField(html: string, name: string): string {
  const match = new RegExp(`name="${name.replace(".", "\\.")}" value="([^"]*)"`).exec(html);
  if (!match) throw new Error(`no ${name} field in the page`);
  return match[1]!;
}

/** Opens the sign-in page and returns its transaction handle. */
async function startSignIn(app: Hono<any>, client = portal, cookie?: string): Promise<string> {
  const page = await authorize(app, client, cookie);
  expect(page.status).toBe(200);
  return hiddenField(await page.text(), "stateHandle");
}

function identify(app: Hono<any>, stateHandle: string, identifier: string, passcode: string) {
  return app.request(`${base}/idp/idx/identify`, {
    method: "POST",
    headers: form,
    body: new URLSearchParams({ stateHandle, identifier, "credentials.passcode": passcode }),
  });
}

function answer(app: Hono<any>, stateHandle: string, passcode: string, cookie?: string) {
  return app.request(`${base}/idp/idx/challenge/answer`, {
    method: "POST",
    headers: cookie ? { ...form, Cookie: cookie } : form,
    body: new URLSearchParams({ stateHandle, "credentials.passcode": passcode }),
  });
}

function authn(app: Hono<any>, path: string, body: Record<string, unknown>) {
  return app.request(`${base}/api/v1/authn${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
  });
}

const codeOf = (response: Response) => new URL(response.headers.get("location") ?? "").searchParams.get("code");
const cookieOf = (response: Response) => (response.headers.get("set-cookie") ?? "").split(";")[0]!;

/** Maps the portal to a stored app sign-in policy with one rule. */
async function mapPolicy(app: Hono<any>, appId: string, appSignOn: Record<string, unknown>, ruleName = "Staff") {
  const policy = await call(app, "POST", "/api/v1/policies", { type: "ACCESS_POLICY", name: `${ruleName} policy` });
  await call(app, "POST", `/api/v1/policies/${policy.body.id}/rules`, {
    name: ruleName,
    type: "ACCESS_POLICY",
    actions: { appSignOn },
  });
  const mapped = await app.request(`${base}/api/v1/apps/${appId}/policies/${policy.body.id}`, {
    method: "PUT",
    headers: admin,
  });
  expect(mapped.status).toBe(204);
  return policy.body.id as string;
}

const oneFactor = { access: "ALLOW", verificationMethod: { factorMode: "1FA", type: "ASSURANCE" } };

describe("Okta sign-in page", () => {
  it("asks users who have a password for it, and keeps the picker for the others", async () => {
    const app = createTestApp();
    const html = await (await authorize(app)).text();
    expect(html).toContain('action="/idp/idx/identify"');
    expect(html).toContain('name="identifier"');
    expect(html).toContain('type="password" name="credentials.passcode"');
    expect(html).toContain("carol@example.com");
    expect(html).not.toContain('value="00u_alice"');

    const picked = await app.request(`${base}/oauth2/default/v1/authorize/callback`, {
      method: "POST",
      headers: form,
      body: new URLSearchParams({ user_ref: "00u_alice", client_id: "portal", redirect_uri: redirectUri }),
    });
    expect(picked.status).toBe(400);
    expect(picked.headers.get("location")).toBeNull();
    expect(picked.headers.get("set-cookie")).toBeNull();
  });

  it("keeps the picker alone when no user has a password", async () => {
    const tokenMap: TokenMap = new Map();
    const app = new Hono();
    app.use("*", authMiddleware(tokenMap));
    const store = new Store();
    oktaPlugin.register(app as any, store, new WebhookDispatcher(), base, tokenMap);
    oktaPlugin.seed?.(store, base);
    const html = await (
      await app.request(
        `${base}/oauth2/default/v1/authorize?client_id=okta-test-client&redirect_uri=${encodeURIComponent("http://localhost:3000/callback")}`,
      )
    ).text();
    expect(html).not.toContain("/idp/idx/identify");
    expect(html).toContain("testuser@okta.local");
  });

  it("signs in with the password then the TOTP code under the default two-factor rule, recording each step", async () => {
    const app = createTestApp();
    const stateHandle = await startSignIn(app);

    const challenged = await identify(app, stateHandle, "alice@example.com", PASSWORD);
    expect(challenged.status).toBe(200);
    expect(challenged.headers.get("set-cookie")).toBeNull();
    const challenge = await challenged.text();
    expect(challenge).toContain('action="/idp/idx/challenge/answer"');
    expect(hiddenField(challenge, "stateHandle")).toBe(stateHandle);

    const done = await answer(app, stateHandle, totpCode(SECRET));
    expect(done.status).toBe(302);
    expect(codeOf(done)).toBeTruthy();
    const cookie = cookieOf(done);
    expect(cookie).toMatch(/^idx=idx/);
    const sessionId = cookie.slice("idx=".length);

    const recorded = (await events(app)).filter((event) => event.actor.id === "00u_alice");
    expect(recorded.map((event) => [event.eventType, event.outcome.result])).toEqual([
      ["user.authentication.auth_via_mfa", "SUCCESS"],
      ["policy.evaluate_sign_on", "CHALLENGE"],
      ["user.session.start", "SUCCESS"],
      ["user.authentication.auth_via_mfa", "SUCCESS"],
      ["policy.evaluate_sign_on", "ALLOW"],
      ["user.authentication.verify", "SUCCESS"],
    ]);
    const [password, challengeEval, start, totp, allow, verify] = recorded;
    const requestIds = new Set(recorded.map((event) => event.debugContext.debugData.authnRequestId));
    expect(requestIds.size).toBe(1);
    for (const event of recorded) expect(event.authenticationContext.externalSessionId).toBe(sessionId);

    expect(password).toMatchObject({
      displayMessage: "Authentication of user via MFA",
      legacyEventType: "core.user.factor.attempt_success",
      authenticationContext: {
        authenticationProvider: "FACTOR_PROVIDER",
        credentialProvider: "OKTA_CREDENTIAL_PROVIDER",
      },
      debugContext: {
        debugData: { requestUri: "/idp/idx/identify", factor: "PASSWORD_AS_FACTOR", factorIntent: "AUTHENTICATION" },
      },
      target: [
        { id: "00u_alice", type: "User", alternateId: "alice@example.com" },
        { type: "AuthenticatorEnrollment", displayName: "Password", detailEntry: { methodTypeUsed: "Password" } },
      ],
    });
    expect(password.target[1].id).toMatch(/^lae/);
    expect(password.target[1].detailEntry).toEqual({
      methodTypeUsed: "Password",
      methodUsedVerifiedProperties: "[USER_PRESENCE]",
    });
    expect(challengeEval).toMatchObject({
      displayMessage: "Evaluation of sign-on policy",
      outcome: { reason: "Sign-on policy evaluation resulted in CHALLENGE" },
      target: [
        {
          id: "0oa_portal",
          type: "AppInstance",
          detailEntry: { signOnModeType: "OPENID_CONNECT", signOnModeEvaluationResult: "CHALLENGE" },
        },
        { type: "Rule", displayName: "Default Rule", detailEntry: { policyRuleFactorMode: "1FA" } },
        { type: "Rule", displayName: "Catch-all Rule", detailEntry: { policyRuleFactorMode: "2FA" } },
      ],
    });
    expect(start).toMatchObject({
      legacyEventType: "core.user_auth.login_success",
      debugContext: { debugData: { requestUri: "/idp/idx/identify" } },
      target: [
        { id: password.target[1].id, type: "AuthenticatorEnrollment", displayName: "Password" },
        { id: "0oa_portal", type: "AppInstance", displayName: "Portal" },
      ],
    });
    expect(totp).toMatchObject({
      authenticationContext: { authenticationProvider: "FACTOR_PROVIDER", credentialProvider: "GOOGLE" },
      debugContext: { debugData: { requestUri: "/idp/idx/challenge/answer", factorIntent: "AUTHENTICATION" } },
      target: [
        { id: "00u_alice", type: "User" },
        { id: "ost_alice", type: "AuthenticatorEnrollment", displayName: "Google Authenticator" },
      ],
    });
    expect(allow).toMatchObject({ outcome: { reason: "Sign-on policy evaluation resulted in AUTHENTICATED" } });
    expect(allow.target[0].detailEntry.signOnModeEvaluationResult).toBe("AUTHENTICATED");
    expect(verify).toMatchObject({
      displayMessage: "Verify user identity",
      debugContext: { debugData: { factorIntent: "LOGIN" } },
      target: [
        {
          type: "AuthenticatorMethod",
          displayName: "Google Authenticator",
          detailEntry: { authenticatorKey: "google_otp" },
        },
        { id: "0oa_portal", type: "AppInstance" },
      ],
    });

    const session = await call(app, "GET", `/api/v1/sessions/${sessionId}`);
    expect(session.body.amr).toEqual(["pwd", "otp", "mfa"]);

    const tokens = await app.request(`${base}/oauth2/default/v1/token`, {
      method: "POST",
      headers: form,
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: codeOf(done)!,
        redirect_uri: redirectUri,
        ...portal,
      }),
    });
    expect(tokens.status).toBe(200);
  });

  it("refuses a wrong TOTP code with a factor failure and no second session start, then accepts the right one", async () => {
    const app = createTestApp();
    const stateHandle = await startSignIn(app);
    await identify(app, stateHandle, "alice@example.com", PASSWORD);

    const refused = await answer(app, stateHandle, "000000" === totpCode(SECRET) ? "111111" : "000000");
    expect(refused.status).toBe(403);
    expect(refused.headers.get("location")).toBeNull();
    expect(await refused.text()).toContain("Invalid Passcode/Answer");

    const [failure] = (await events(app)).filter(
      (event) => event.eventType === "user.authentication.auth_via_mfa" && event.outcome.result === "FAILURE",
    );
    expect(failure).toMatchObject({
      outcome: { reason: "INVALID_CREDENTIALS" },
      legacyEventType: "core.user.factor.attempt_fail",
      target: [{ id: "00u_alice" }, { id: "ost_alice" }],
    });
    expect((await events(app)).filter((event) => event.eventType === "user.session.start")).toHaveLength(1);

    expect((await answer(app, stateHandle, totpCode(SECRET))).status).toBe(302);
  });

  it("refuses a wrong password, an unknown user and a user without a password alike, recording only the wrong password", async () => {
    const app = createTestApp();
    const stateHandle = await startSignIn(app);

    const wrong = await identify(app, stateHandle, "alice@example.com", "not-it");
    expect(wrong.status).toBe(401);
    expect(wrong.headers.get("set-cookie")).toBeNull();
    const wrongPage = await wrong.text();
    expect(wrongPage).toContain("Authentication failed");
    expect(hiddenField(wrongPage, "stateHandle")).toBe(stateHandle);

    const recorded = await events(app);
    const failures = recorded.filter((event) => event.actor.id === "00u_alice");
    expect(
      failures.map((event) => [event.eventType, event.outcome.result, event.outcome.reason, event.severity]),
    ).toEqual([
      ["user.authentication.auth_via_mfa", "FAILURE", "INVALID_CREDENTIALS", "INFO"],
      ["user.session.start", "FAILURE", "INVALID_CREDENTIALS", "WARN"],
    ]);
    // A failed check names the method used, not the properties it verified.
    expect(failures[0].target[1].detailEntry).toEqual({ methodTypeUsed: "Password" });
    expect(failures[1]).toMatchObject({
      legacyEventType: "core.user_auth.login_failed",
      target: [{ type: "AuthenticatorEnrollment", displayName: "Password" }, { id: "0oa_portal" }],
    });
    expect(failures[1].authenticationContext.externalSessionId).toMatch(/^idx/);

    for (const identifier of ["nobody@example.com", "carol@example.com"]) {
      const refused = await identify(app, stateHandle, identifier, PASSWORD);
      expect(refused.status).toBe(401);
      expect(await refused.text()).toContain("Authentication failed");
    }
    expect(await events(app)).toHaveLength(recorded.length);
  });

  it("locks a user out at the tenth wrong password, refuses the right one after, and lets an unlocked user in", async () => {
    const app = createTestApp();
    const stateHandle = await startSignIn(app, payroll);
    for (let attempt = 0; attempt < 9; attempt += 1) await identify(app, stateHandle, "bob@example.com", "nope");
    expect((await call(app, "GET", "/api/v1/users/00u_bob")).body.status).toBe("ACTIVE");

    await identify(app, stateHandle, "bob@example.com", "nope");
    expect((await call(app, "GET", "/api/v1/users/00u_bob")).body.status).toBe("LOCKED_OUT");
    const tenth = (await events(app)).filter((event) => event.actor.id === "00u_bob").slice(-3);
    expect(tenth.map((event) => [event.eventType, event.outcome.result, event.outcome.reason])).toEqual([
      ["user.account.lock", "FAILURE", "LOCKED_OUT"],
      ["user.authentication.auth_via_mfa", "FAILURE", "INVALID_CREDENTIALS"],
      ["user.session.start", "FAILURE", "LOCKED_OUT"],
    ]);
    expect(tenth[0]).toMatchObject({
      displayMessage: "Max sign in attempts exceeded",
      severity: "DEBUG",
      legacyEventType: "core.user_auth.account_locked",
      target: null,
    });

    const locked = await identify(app, stateHandle, "bob@example.com", PASSWORD);
    expect(locked.status).toBe(401);
    const [after] = (await events(app)).filter((event) => event.actor.id === "00u_bob").slice(-1);
    expect([after.eventType, after.outcome.reason]).toEqual(["user.session.start", "LOCKED_OUT"]);

    await call(app, "POST", "/api/v1/users/00u_bob/lifecycle/unlock");
    await identify(app, stateHandle, "bob@example.com", "nope");
    expect((await call(app, "GET", "/api/v1/users/00u_bob")).body.status).toBe("ACTIVE");
  });

  it("locks out at the stored password policy's maxAttempts", async () => {
    const app = createTestApp();
    await call(app, "POST", "/api/v1/policies", {
      type: "PASSWORD",
      name: "Strict",
      settings: { password: { lockout: { maxAttempts: 3, autoUnlockMinutes: 0 } } },
    });
    const stateHandle = await startSignIn(app);
    for (let attempt = 0; attempt < 3; attempt += 1) await identify(app, stateHandle, "alice@example.com", "nope");
    expect((await call(app, "GET", "/api/v1/users/00u_alice")).body.status).toBe("LOCKED_OUT");
  });

  it("signs in with the password alone under a stored one-factor rule mapped to the app", async () => {
    const app = createTestApp();
    const policyId = await mapPolicy(app, "0oa_portal", oneFactor);
    expect((await call(app, "GET", "/api/v1/apps/0oa_portal")).body._links.accessPolicy).toEqual({
      href: `${base}/api/v1/policies/${policyId}`,
    });

    const done = await identify(app, await startSignIn(app), "bob@example.com", PASSWORD);
    expect(done.status).toBe(302);
    expect(codeOf(done)).toBeTruthy();

    const recorded = (await events(app)).filter((event) => event.actor.id === "00u_bob");
    expect(recorded.map((event) => [event.eventType, event.outcome.result])).toEqual([
      ["user.authentication.auth_via_mfa", "SUCCESS"],
      ["policy.evaluate_sign_on", "ALLOW"],
      ["user.session.start", "SUCCESS"],
      ["user.authentication.verify", "SUCCESS"],
    ]);
    expect(recorded[1].target[2]).toMatchObject({
      type: "Rule",
      displayName: "Staff",
      detailEntry: { policyRuleFactorMode: "1FA" },
    });
    expect(recorded[1].target[2].id).toMatch(/^rul/);
    expect(recorded[3].target[0]).toMatchObject({
      type: "AuthenticatorMethod",
      displayName: "Password",
      detailEntry: { authenticatorKey: "okta_password", methodTypeUsed: "password" },
    });
    expect((await call(app, "GET", `/api/v1/sessions/${cookieOf(done).slice(4)}`)).body.amr).toEqual(["pwd"]);
  });

  it("denies the sign-in under a stored deny rule", async () => {
    const app = createTestApp();
    await mapPolicy(app, "0oa_portal", { access: "DENY" }, "Blocked");
    const denied = await identify(app, await startSignIn(app), "bob@example.com", PASSWORD);
    expect(denied.status).toBe(403);
    expect(denied.headers.get("set-cookie")).toBeNull();
    const [evaluation] = (await events(app)).filter((event) => event.eventType === "policy.evaluate_sign_on");
    expect(evaluation.outcome.result).toBe("DENY");
  });

  it("refuses a user who has no factor for a two-factor rule", async () => {
    const app = createTestApp();
    const refused = await identify(app, await startSignIn(app), "bob@example.com", PASSWORD);
    expect(refused.status).toBe(403);
    expect(refused.headers.get("set-cookie")).toBeNull();
    expect(refused.headers.get("location")).toBeNull();
  });

  it("reuses a one-factor session silently where it is enough, and asks for the second factor where it is not", async () => {
    const app = createTestApp();
    await mapPolicy(app, "0oa_portal", oneFactor);
    const cookie = cookieOf(await identify(app, await startSignIn(app), "alice@example.com", PASSWORD));

    const silent = await authorize(app, portal, cookie);
    expect(silent.status).toBe(302);
    const evaluations = (await events(app)).filter((event) => event.eventType === "policy.evaluate_sign_on");
    expect(evaluations.at(-1)).toMatchObject({
      outcome: { result: "ALLOW" },
      debugContext: { debugData: { requestUri: "/oauth2/default/v1/authorize" } },
    });

    const stepUp = await authorize(app, payroll, cookie);
    expect(stepUp.status).toBe(200);
    const page = await stepUp.text();
    expect(page).toContain('action="/idp/idx/challenge/answer"');
    const done = await answer(app, hiddenField(page, "stateHandle"), totpCode(SECRET), cookie);
    expect(done.status).toBe(302);
    expect(codeOf(done)).toBeTruthy();
    const sessions = (await events(app)).filter((event) => event.eventType === "user.session.start");
    expect(sessions).toHaveLength(1);
    expect((await call(app, "GET", `/api/v1/sessions/${cookie.slice(4)}`)).body.amr).toEqual(["pwd", "otp", "mfa"]);
  });
});

describe("Okta Classic Authentication API", () => {
  it("answers SUCCESS with a session token that the authorize endpoint exchanges for a session", async () => {
    const app = createTestApp();
    const response = await authn(app, "", { username: "bob@example.com", password: PASSWORD });
    expect(response.status).toBe(200);
    const body = (await response.json()) as any;
    expect(body).toMatchObject({
      status: "SUCCESS",
      _embedded: {
        user: {
          id: "00u_bob",
          profile: { login: "bob@example.com", firstName: "Bob", lastName: "Roe", locale: "en-US", timeZone: "UTC" },
        },
      },
    });
    expect(body.sessionToken).toEqual(expect.any(String));
    const recorded = (await events(app)).filter((event) => event.actor.id === "00u_bob");
    expect(recorded.map((event) => [event.eventType, event.outcome.result])).toEqual([
      ["user.authentication.auth_via_mfa", "SUCCESS"],
      ["user.session.start", "SUCCESS"],
    ]);
    for (const event of recorded) expect(event.debugContext.debugData.requestUri).toBe("/api/v1/authn");

    await mapPolicy(app, "0oa_portal", oneFactor);
    const query = `client_id=portal&redirect_uri=${encodeURIComponent(redirectUri)}&scope=openid&prompt=none`;
    const exchanged = await app.request(
      `${base}/oauth2/default/v1/authorize?${query}&sessionToken=${body.sessionToken}`,
    );
    expect(exchanged.status).toBe(302);
    expect(codeOf(exchanged)).toBeTruthy();
    expect(cookieOf(exchanged)).toBe(`idx=${recorded[1].authenticationContext.externalSessionId}`);

    const replayed = await app.request(
      `${base}/oauth2/default/v1/authorize?${query}&sessionToken=${body.sessionToken}`,
    );
    expect(new URL(replayed.headers.get("location") ?? "").searchParams.get("error")).toBe("login_required");
  });

  it("sets the session cookie from a session token at sessionCookieRedirect", async () => {
    const app = createTestApp();
    const { sessionToken } = (await (
      await authn(app, "", { username: "bob@example.com", password: PASSWORD })
    ).json()) as any;
    const redirected = await app.request(
      `${base}/login/sessionCookieRedirect?token=${sessionToken}&redirectUrl=${encodeURIComponent("https://portal.example.com/home")}`,
    );
    expect(redirected.status).toBe(302);
    expect(redirected.headers.get("location")).toBe("https://portal.example.com/home");
    expect(cookieOf(redirected)).toMatch(/^idx=idx/);
  });

  it("answers 401 E0000004 for a wrong password, an unknown user and a locked out user", async () => {
    const app = createTestApp();
    for (const body of [
      { username: "bob@example.com", password: "nope" },
      { username: "nobody@example.com", password: PASSWORD },
    ]) {
      const response = await authn(app, "", body);
      expect(response.status).toBe(401);
      expect(await response.json()).toMatchObject({ errorCode: "E0000004", errorSummary: "Authentication failed" });
    }
    for (let attempt = 0; attempt < 9; attempt += 1)
      await authn(app, "", { username: "bob@example.com", password: "x" });
    expect((await call(app, "GET", "/api/v1/users/00u_bob")).body.status).toBe("LOCKED_OUT");
    const locked = await authn(app, "", { username: "bob@example.com", password: PASSWORD });
    expect(locked.status).toBe(401);
    expect(await locked.json()).toMatchObject({ errorCode: "E0000004" });
  });

  it("answers LOCKED_OUT when the password policy shows lockout failures", async () => {
    const app = createTestApp();
    await call(app, "POST", "/api/v1/policies", {
      type: "PASSWORD",
      name: "Shown",
      settings: { password: { lockout: { maxAttempts: 1, showLockoutFailures: true } } },
    });
    await authn(app, "", { username: "bob@example.com", password: "nope" });
    const locked = await authn(app, "", { username: "bob@example.com", password: PASSWORD });
    expect(locked.status).toBe(200);
    expect(await locked.json()).toMatchObject({
      status: "LOCKED_OUT",
      _links: { next: { name: "unlock", href: `${base}/api/v1/authn/recovery/unlock` } },
    });
  });

  it("asks for the TOTP factor when a stored sign-on rule requires a factor, and verifies it", async () => {
    const app = createTestApp();
    const policy = await call(app, "POST", "/api/v1/policies", { type: "OKTA_SIGN_ON", name: "MFA" });
    await call(app, "POST", `/api/v1/policies/${policy.body.id}/rules`, {
      name: "Require MFA",
      actions: { signon: { access: "ALLOW", requireFactor: true } },
    });

    const first = (await (await authn(app, "", { username: "alice@example.com", password: PASSWORD })).json()) as any;
    expect(first).toMatchObject({
      status: "MFA_REQUIRED",
      _embedded: {
        factors: [
          {
            id: "ost_alice",
            factorType: "token:software:totp",
            provider: "GOOGLE",
            profile: { credentialId: "alice@example.com" },
            _links: { verify: { href: `${base}/api/v1/authn/factors/ost_alice/verify`, hints: { allow: ["POST"] } } },
          },
        ],
      },
      _links: { cancel: { href: `${base}/api/v1/authn/cancel` } },
    });
    expect(first.sessionToken).toBeUndefined();

    const wrong = await authn(app, "/factors/ost_alice/verify", { stateToken: first.stateToken, passCode: "12" });
    expect(wrong.status).toBe(403);
    expect(await wrong.json()).toMatchObject({
      errorCode: "E0000068",
      errorSummary: "Invalid Passcode/Answer",
      errorCauses: [{ errorSummary: "Your passcode doesn't match our records. Please try again." }],
    });

    const ok = await authn(app, "/factors/ost_alice/verify", {
      stateToken: first.stateToken,
      passCode: totpCode(SECRET),
    });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toMatchObject({ status: "SUCCESS", sessionToken: expect.any(String) });

    const factorEvents = (await events(app)).filter(
      (event) => event.eventType === "user.authentication.auth_via_mfa" && event.target[1].id === "ost_alice",
    );
    expect(factorEvents.map((event) => [event.outcome.result, event.debugContext.debugData.requestUri])).toEqual([
      ["FAILURE", "/api/v1/authn/factors/ost_alice/verify"],
      ["SUCCESS", "/api/v1/authn/factors/ost_alice/verify"],
    ]);
  });

  it("refuses a cancelled or unknown state token with 401 E0000011", async () => {
    const app = createTestApp();
    const policy = await call(app, "POST", "/api/v1/policies", { type: "OKTA_SIGN_ON", name: "MFA" });
    await call(app, "POST", `/api/v1/policies/${policy.body.id}/rules`, {
      name: "Require MFA",
      actions: { signon: { access: "ALLOW", requireFactor: true } },
    });
    const { stateToken } = (await (
      await authn(app, "", { username: "alice@example.com", password: PASSWORD })
    ).json()) as any;
    expect((await authn(app, "/cancel", { stateToken })).status).toBe(200);
    const after = await authn(app, "/factors/ost_alice/verify", { stateToken, passCode: totpCode(SECRET) });
    expect(after.status).toBe(401);
    expect(await after.json()).toMatchObject({ errorCode: "E0000011", errorSummary: "Invalid token provided" });
  });
});
