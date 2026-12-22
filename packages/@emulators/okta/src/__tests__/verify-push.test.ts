import { afterEach, describe, expect, it, vi } from "vitest";
import { Hono, Store, WebhookDispatcher, authMiddleware } from "@emulators/core";
import type { TokenMap } from "@emulators/core";
import { oktaPlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const redirectUri = "http://localhost:3000/callback";
const admin = { Authorization: "SSWS admin-token", "Content-Type": "application/json" };
const portal = { client_id: "portal", client_secret: "portal-secret" };
const PASSWORD = "Correct-Horse-7";
const DEVICE_SECRET = "alice-phone-key";
const form = { "Content-Type": "application/x-www-form-urlencoded" };
const browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0";
const okta_verify = "com.okta.mobile/9.8.0 OktaDeviceSDK/0.0.1 iOS/18.0 Apple/iPhone15,2";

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
    ],
    factors: [
      {
        okta_id: "opf_alice",
        user_okta_id: "00u_alice",
        factor_type: "push",
        provider: "OKTA",
        shared_secret: DEVICE_SECRET,
        profile: { name: "Alice's iPhone", platform: "IOS", deviceType: "SmartPhone_IPhone", version: "18.0" },
      },
    ],
    apps: [
      { okta_id: "0oa_portal", name: "portal", label: "Portal", credentials: { oauthClient: { client_id: "portal" } } },
    ],
    oauth_clients: [{ ...portal, name: "Portal", redirect_uris: [redirectUri], auth_server_id: "default" }],
    app_assignments: [{ app_okta_id: "0oa_portal", user_okta_id: "00u_alice" }],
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

async function aliceEvents(app: Hono<any>): Promise<any[]> {
  return (await events(app)).filter((event) => event.actor.id === "00u_alice");
}

function hiddenField(html: string, name: string): string {
  const match = new RegExp(`name="${name.replace(".", "\\.")}" value="([^"]*)"`).exec(html);
  if (!match) throw new Error(`no ${name} field in the page`);
  return match[1]!;
}

function post(app: Hono<any>, path: string, fields: Record<string, string>) {
  return app.request(`${base}${path}`, {
    method: "POST",
    headers: { ...form, "User-Agent": browser },
    body: new URLSearchParams(fields),
  });
}

async function startSignIn(app: Hono<any>): Promise<string> {
  const query = `client_id=portal&redirect_uri=${encodeURIComponent(redirectUri)}&scope=openid&state=s1`;
  const page = await app.request(`${base}/oauth2/default/v1/authorize?${query}`);
  expect(page.status).toBe(200);
  return hiddenField(await page.text(), "stateHandle");
}

/** Signs in with the password on the hosted pages, then asks for a push: the page the browser waits on. */
async function pushFromPages(app: Hono<any>): Promise<{ stateHandle: string; waiting: Response }> {
  const stateHandle = await startSignIn(app);
  const challenged = await post(app, "/idp/idx/identify", {
    stateHandle,
    identifier: "alice@example.com",
    "credentials.passcode": PASSWORD,
  });
  expect(challenged.status).toBe(200);
  const page = await challenged.text();
  expect(page).toContain('action="/idp/idx/challenge"');
  expect(page).toContain("Send push");
  const waiting = await post(app, "/idp/idx/challenge", { stateHandle, authenticator: "okta_verify", method: "push" });
  return { stateHandle, waiting };
}

function authn(app: Hono<any>, path: string, body: Record<string, unknown>) {
  return app.request(`${base}/api/v1/authn${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json", "User-Agent": browser },
    body: JSON.stringify(body),
  });
}

/** What the phone sees: the pushes waiting for its answer. */
function pendingPushes(app: Hono<any>, secret = DEVICE_SECRET) {
  return app.request(`${base}/_okta/simulate/push-challenges`, {
    headers: { Authorization: `Bearer ${secret}`, "User-Agent": okta_verify },
  });
}

/** The phone's answer, at the verify URL the challenge names. */
function answerPush(app: Hono<any>, verifyUrl: string, response: "APPROVE" | "DENY", secret = DEVICE_SECRET) {
  return app.request(verifyUrl, {
    method: "POST",
    headers: { Authorization: `Bearer ${secret}`, "Content-Type": "application/json", "User-Agent": okta_verify },
    body: JSON.stringify({ response }),
  });
}

async function onlyPending(app: Hono<any>) {
  const listed = await pendingPushes(app);
  expect(listed.status).toBe(200);
  const body = (await listed.json()) as any[];
  expect(body).toHaveLength(1);
  return body[0];
}

const codeOf = (response: Response) => new URL(response.headers.get("location") ?? "").searchParams.get("code");

afterEach(() => {
  vi.useRealTimers();
});

describe("Okta Verify push factors", () => {
  it("lists a seeded push factor in the Factors API", async () => {
    const app = createTestApp();
    const factors = await call(app, "GET", "/api/v1/users/00u_alice/factors");
    expect(factors.status).toBe(200);
    expect(factors.body).toHaveLength(1);
    expect(factors.body[0]).toMatchObject({
      id: "opf_alice",
      factorType: "push",
      provider: "OKTA",
      vendorName: "OKTA",
      status: "ACTIVE",
      profile: { name: "Alice's iPhone", platform: "IOS", deviceType: "SmartPhone_IPhone", version: "18.0" },
    });
    expect(JSON.stringify(factors.body)).not.toContain(DEVICE_SECRET);
  });
});

describe("Okta Verify push through the Authentication API", () => {
  /** The Authentication API applies the global session policy: a rule requiring a factor asks for the push. */
  async function createMfaApp() {
    const app = createTestApp();
    const policy = await call(app, "POST", "/api/v1/policies", { type: "OKTA_SIGN_ON", name: "MFA" });
    await call(app, "POST", `/api/v1/policies/${policy.body.id}/rules`, {
      name: "Require MFA",
      actions: { signon: { access: "ALLOW", requireFactor: true } },
    });
    return app;
  }

  async function challenge(app: Hono<any>) {
    const started = await authn(app, "", { username: "alice@example.com", password: PASSWORD });
    expect(started.status).toBe(200);
    const body = (await started.json()) as any;
    expect(body.status).toBe("MFA_REQUIRED");
    expect(body._embedded.factors).toEqual([
      expect.objectContaining({ id: "opf_alice", factorType: "push", provider: "OKTA" }),
    ]);
    return body.stateToken as string;
  }

  it("sends a push, answers WAITING until the phone approves, then SUCCESS with a session token", async () => {
    const app = await createMfaApp();
    const stateToken = await challenge(app);

    const sent = await authn(app, "/factors/opf_alice/verify", { stateToken });
    expect(sent.status).toBe(200);
    const waiting = (await sent.json()) as any;
    expect(waiting).toMatchObject({
      stateToken,
      status: "MFA_CHALLENGE",
      factorResult: "WAITING",
      _embedded: {
        user: { id: "00u_alice" },
        factor: { id: "opf_alice", factorType: "push", provider: "OKTA", profile: { name: "Alice's iPhone" } },
      },
      _links: {
        next: { name: "poll", href: `${base}/api/v1/authn/factors/opf_alice/verify` },
        cancel: { href: `${base}/api/v1/authn/cancel` },
        resend: [{ name: "push", href: `${base}/api/v1/authn/factors/opf_alice/verify/resend` }],
      },
    });

    // Polling again does not send another push.
    const polled = (await (await authn(app, "/factors/opf_alice/verify", { stateToken })).json()) as any;
    expect(polled.factorResult).toBe("WAITING");
    expect((await aliceEvents(app)).filter((e) => e.eventType === "system.push.send_factor_verify_push")).toHaveLength(
      1,
    );

    const pending = await onlyPending(app);
    expect(pending).toMatchObject({ factorId: "opf_alice", user: { login: "alice@example.com" } });
    expect(pending.verifyUrl).toMatch(
      new RegExp(`^${base}/idp/authenticators/aut\\w+/transactions/ft[\\w-]{32}/verify$`),
    );
    const approved = await answerPush(app, pending.verifyUrl, "APPROVE");
    expect(approved.status).toBe(204);

    const done = (await (await authn(app, "/factors/opf_alice/verify", { stateToken })).json()) as any;
    expect(done.status).toBe("SUCCESS");
    expect(done.sessionToken).toBeTruthy();
    expect(done.stateToken).toBeUndefined();

    const recorded = await aliceEvents(app);
    expect(recorded.map((event) => [event.eventType, event.outcome.result])).toEqual([
      ["user.authentication.auth_via_mfa", "SUCCESS"],
      ["user.session.start", "SUCCESS"],
      ["system.push.send_factor_verify_push", "SUCCESS"],
      ["user.authentication.auth_via_mfa", "SUCCESS"],
    ]);
    const [, , push, verified] = recorded;
    expect(push).toMatchObject({
      displayMessage: "A push was sent to a user for verification",
      legacyEventType: null,
      client: { userAgent: { rawUserAgent: browser } },
      debugContext: { debugData: { requestUri: "/api/v1/authn/factors/opf_alice/verify" } },
      target: [{ id: "00u_alice", type: "User", alternateId: "alice@example.com" }],
    });
    expect(push.target).toHaveLength(1);
    expect(verified).toMatchObject({
      displayMessage: "Authentication of user via MFA",
      legacyEventType: "core.user.factor.attempt_success",
      client: { userAgent: { rawUserAgent: okta_verify } },
      authenticationContext: {
        authenticationProvider: "FACTOR_PROVIDER",
        credentialProvider: "OKTA_CREDENTIAL_PROVIDER",
        externalSessionId: push.authenticationContext.externalSessionId,
      },
      debugContext: {
        debugData: {
          authnRequestId: push.debugContext.debugData.authnRequestId,
          factor: "OKTA_VERIFY_PUSH",
          factorIntent: "AUTHENTICATION",
          pushOnlyResponseType: "OV_RESPONSE_APPROVE",
          pushWithNumberChallengeResponseType: "OV_WITH_CHALLENGE_RESPONSE_NOT_APPLICABLE",
          requestUri: new URL(pending.verifyUrl).pathname,
        },
      },
      target: [
        { id: "00u_alice", type: "User" },
        {
          type: "AuthenticatorEnrollment",
          alternateId: "unknown",
          displayName: "Okta Verify",
          detailEntry: {
            methodTypeUsed: "Get a push notification",
            methodUsedVerifiedProperties: "[USER_PRESENCE, DEVICE_BOUND, USER_VERIFYING, HARDWARE_PROTECTED]",
          },
        },
      ],
    });
    expect(verified.target[1].id).toMatch(/^pfd/);
    expect(Date.parse(verified.debugContext.debugData.authenticatorMethodChallengeTime)).toBe(
      Date.parse(push.published),
    );

    const authorize = await app.request(
      `${base}/oauth2/default/v1/authorize?client_id=portal&redirect_uri=${encodeURIComponent(redirectUri)}&scope=openid&state=s1&sessionToken=${done.sessionToken}`,
    );
    expect(authorize.status).toBe(302);
    expect(codeOf(authorize)).toBeTruthy();
  });

  it("answers REJECTED once the phone denies, records the failure, and sends a new push on the next verify", async () => {
    const app = await createMfaApp();
    const stateToken = await challenge(app);
    await authn(app, "/factors/opf_alice/verify", { stateToken });
    const denied = await answerPush(app, (await onlyPending(app)).verifyUrl, "DENY");
    expect(denied.status).toBe(204);

    const rejected = (await (await authn(app, "/factors/opf_alice/verify/resend", { stateToken })).json()) as any;
    // A resend is a new push even after a denial; the denial itself is read by polling.
    expect(rejected.factorResult).toBe("WAITING");

    const failure = (await aliceEvents(app)).find(
      (event) => event.eventType === "user.authentication.auth_via_mfa" && event.outcome.result === "FAILURE",
    );
    expect(failure).toMatchObject({
      outcome: { result: "FAILURE", reason: "INVALID_CREDENTIALS" },
      legacyEventType: "core.user.factor.attempt_fail",
      debugContext: { debugData: { factor: "OKTA_VERIFY_PUSH", pushOnlyResponseType: "OV_RESPONSE_DENY" } },
      target: [
        { id: "00u_alice" },
        { displayName: "Okta Verify", detailEntry: { methodTypeUsed: "Get a push notification" } },
      ],
    });
    expect(failure.target[1].detailEntry.methodUsedVerifiedProperties).toBeUndefined();

    // Deny the resent push, then poll: REJECTED, and the next verify sends a new one.
    await answerPush(app, (await onlyPending(app)).verifyUrl, "DENY");
    const polled = (await (await authn(app, "/factors/opf_alice/verify", { stateToken })).json()) as any;
    expect(polled).toMatchObject({
      status: "MFA_CHALLENGE",
      factorResult: "REJECTED",
      _links: { next: { name: "verify", href: `${base}/api/v1/authn/factors/opf_alice/verify` } },
    });
    const again = (await (await authn(app, "/factors/opf_alice/verify", { stateToken })).json()) as any;
    expect(again.factorResult).toBe("WAITING");

    const pushes = (await aliceEvents(app)).filter((e) => e.eventType === "system.push.send_factor_verify_push");
    expect(pushes).toHaveLength(3);
  });

  it("answers TIMEOUT after five minutes without an answer, and refuses the phone's late answer", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const app = await createMfaApp();
    const stateToken = await challenge(app);
    await authn(app, "/factors/opf_alice/verify", { stateToken });
    const { verifyUrl } = await onlyPending(app);

    vi.setSystemTime(Date.now() + 4 * 60 * 1000);
    expect(((await (await authn(app, "/factors/opf_alice/verify", { stateToken })).json()) as any).factorResult).toBe(
      "WAITING",
    );
    vi.setSystemTime(Date.now() + 61 * 1000);
    expect(await (await pendingPushes(app)).json()).toEqual([]);
    expect((await answerPush(app, verifyUrl, "APPROVE")).status).toBe(404);
    const timedOut = (await (await authn(app, "/factors/opf_alice/verify", { stateToken })).json()) as any;
    expect(timedOut).toMatchObject({ status: "MFA_CHALLENGE", factorResult: "TIMEOUT" });

    const answers = (await aliceEvents(app)).filter(
      (event) =>
        event.eventType === "user.authentication.auth_via_mfa" &&
        event.debugContext.debugData.factor === "OKTA_VERIFY_PUSH",
    );
    expect(answers).toEqual([]);
  });

  it("keeps the push from anyone without the phone's key", async () => {
    const app = await createMfaApp();
    const stateToken = await challenge(app);
    await authn(app, "/factors/opf_alice/verify", { stateToken });
    const { verifyUrl } = await onlyPending(app);

    expect((await pendingPushes(app, "guess")).status).toBe(401);
    expect((await answerPush(app, verifyUrl, "APPROVE", "guess")).status).toBe(401);
    const noKey = await app.request(verifyUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ response: "APPROVE" }),
    });
    expect(noKey.status).toBe(401);
    expect(((await (await authn(app, "/factors/opf_alice/verify", { stateToken })).json()) as any).factorResult).toBe(
      "WAITING",
    );
  });

  it("records every push of a push fatigue attack and every denial", async () => {
    const app = await createMfaApp();
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const stateToken = await challenge(app);
      await authn(app, "/factors/opf_alice/verify", { stateToken });
      await answerPush(app, (await onlyPending(app)).verifyUrl, "DENY");
      expect(((await (await authn(app, "/factors/opf_alice/verify", { stateToken })).json()) as any).factorResult).toBe(
        "REJECTED",
      );
    }
    const recorded = (await aliceEvents(app)).filter(
      (event) => event.debugContext.debugData.factor !== "PASSWORD_AS_FACTOR",
    );
    const pushes = recorded.filter((event) => event.eventType === "system.push.send_factor_verify_push");
    const denials = recorded.filter(
      (event) => event.eventType === "user.authentication.auth_via_mfa" && event.outcome.result === "FAILURE",
    );
    expect(pushes).toHaveLength(3);
    expect(denials).toHaveLength(3);
    // Each attempt is its own sign-in: a push and its answer share the attempt's session and request ids.
    expect(new Set(pushes.map((e) => e.authenticationContext.externalSessionId)).size).toBe(3);
    for (let index = 0; index < 3; index += 1) {
      expect(denials[index].debugContext.debugData.authnRequestId).toBe(
        pushes[index].debugContext.debugData.authnRequestId,
      );
    }
  });
});

describe("Okta Verify push on the sign-in pages", () => {
  it("waits on the phone, then completes the sign-in once it approves", async () => {
    const app = createTestApp();
    const { stateHandle, waiting } = await pushFromPages(app);
    expect(waiting.status).toBe(200);
    const page = await waiting.text();
    expect(page).toContain('action="/idp/idx/authenticators/poll"');
    expect(page).toContain('action="/idp/idx/challenge/resend"');

    const stillWaiting = await post(app, "/idp/idx/authenticators/poll", { stateHandle });
    expect(stillWaiting.status).toBe(200);
    expect(await stillWaiting.text()).toContain('action="/idp/idx/authenticators/poll"');

    await answerPush(app, (await onlyPending(app)).verifyUrl, "APPROVE");
    const done = await post(app, "/idp/idx/authenticators/poll", { stateHandle });
    expect(done.status).toBe(302);
    expect(codeOf(done)).toBeTruthy();
    const sessionId = (done.headers.get("set-cookie") ?? "").split(";")[0]!.slice("idx=".length);

    const recorded = await aliceEvents(app);
    expect(recorded.map((event) => [event.eventType, event.outcome.result])).toEqual([
      ["user.authentication.auth_via_mfa", "SUCCESS"],
      ["policy.evaluate_sign_on", "CHALLENGE"],
      ["user.session.start", "SUCCESS"],
      ["system.push.send_factor_verify_push", "SUCCESS"],
      ["user.authentication.auth_via_mfa", "SUCCESS"],
      ["policy.evaluate_sign_on", "ALLOW"],
      ["user.authentication.verify", "SUCCESS"],
    ]);
    for (const event of recorded) expect(event.authenticationContext.externalSessionId).toBe(sessionId);
    const [, , , push, approved, allow, verify] = recorded;
    expect(push.debugContext.debugData.requestUri).toBe("/idp/idx/challenge");
    expect(approved.client.userAgent.rawUserAgent).toBe(okta_verify);
    expect(allow.debugContext.debugData.requestUri).toBe("/idp/idx/authenticators/poll");
    expect(verify).toMatchObject({
      target: [
        {
          type: "AuthenticatorMethod",
          displayName: "Okta Verify",
          detailEntry: { authenticatorKey: "okta_verify", methodTypeUsed: "push" },
        },
        { id: "0oa_portal", type: "AppInstance" },
      ],
    });
    // The challenge URL names the Okta Verify authenticator, as the user.authentication.verify target does.
    expect(
      new URL(
        (await call(app, "GET", "/api/v1/logs?limit=1000")).body.find(
          (e: any) =>
            e.eventType === "user.authentication.auth_via_mfa" &&
            e.debugContext.debugData.factor === "OKTA_VERIFY_PUSH",
        ).debugContext.debugData.url,
        base,
      ).pathname,
    ).toContain(`/idp/authenticators/${verify.target[0].id}/transactions/`);

    const session = await call(app, "GET", `/api/v1/sessions/${sessionId}`);
    expect(session.body.amr).toEqual(["pwd", "mfa"]);
  });

  it("shows the rejection, and sends a new push on resend", async () => {
    const app = createTestApp();
    const { stateHandle } = await pushFromPages(app);
    await answerPush(app, (await onlyPending(app)).verifyUrl, "DENY");

    const rejected = await post(app, "/idp/idx/authenticators/poll", { stateHandle });
    expect(rejected.status).toBe(403);
    const page = await rejected.text();
    expect(page).toContain("You have chosen to reject this login.");
    expect(page).toContain('action="/idp/idx/challenge/resend"');

    const resent = await post(app, "/idp/idx/challenge/resend", { stateHandle });
    expect(resent.status).toBe(200);
    expect(await resent.text()).toContain('action="/idp/idx/authenticators/poll"');
    await answerPush(app, (await onlyPending(app)).verifyUrl, "APPROVE");
    const done = await post(app, "/idp/idx/authenticators/poll", { stateHandle });
    expect(done.status).toBe(302);

    const pushes = (await aliceEvents(app)).filter((e) => e.eventType === "system.push.send_factor_verify_push");
    expect(pushes.map((e) => e.debugContext.debugData.requestUri)).toEqual([
      "/idp/idx/challenge",
      "/idp/idx/challenge/resend",
    ]);
  });

  it("shows the expiry after five minutes", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const app = createTestApp();
    const { stateHandle } = await pushFromPages(app);
    vi.setSystemTime(Date.now() + 5 * 60 * 1000 + 1000);
    const expired = await post(app, "/idp/idx/authenticators/poll", { stateHandle });
    expect(expired.status).toBe(403);
    expect(await expired.text()).toContain("Your push notification has expired.");
  });

  it("refuses a poll before any push was sent", async () => {
    const app = createTestApp();
    const stateHandle = await startSignIn(app);
    await post(app, "/idp/idx/identify", {
      stateHandle,
      identifier: "alice@example.com",
      "credentials.passcode": PASSWORD,
    });
    const polled = await post(app, "/idp/idx/authenticators/poll", { stateHandle });
    expect(polled.status).toBe(400);
  });
});
