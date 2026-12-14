import { describe, expect, it } from "vitest";
import { Hono, Store, WebhookDispatcher, authMiddleware } from "@emulators/core";
import type { TokenMap } from "@emulators/core";
import { totpCode } from "../credentials.js";
import { oktaPlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const redirectUri = "http://localhost:3000/callback";
const client = { client_id: "portal", client_secret: "portal-secret" };
const admin = { Authorization: "SSWS admin-token" };
const form = { "Content-Type": "application/x-www-form-urlencoded" };
const SECRETS: Record<string, string> = { "00u_alice": "JBSWY3DPEHPK3PXP", "00u_bob": "KRSXG5CTMVRXEZLU" };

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
      { okta_id: "00u_alice", login: "alice@example.com", password: "Old-pass-1" },
      { okta_id: "00u_bob", login: "bob@example.com", password: "Old-pass-1" },
    ],
    factors: Object.entries(SECRETS).map(([user, secret]) => ({
      okta_id: `ost${user}`,
      user_okta_id: user,
      provider: "GOOGLE",
      shared_secret: secret,
    })),
    oauth_clients: [{ ...client, name: "Portal", redirect_uris: [redirectUri], auth_server_id: "default" }],
  });
  return app;
}

/** Signs the user in with the password and TOTP code and returns the session cookie and the access token. */
async function signIn(
  app: Hono<any>,
  userRef: string,
  password = "Old-pass-1",
): Promise<{ cookie: string; access: string }> {
  const query = new URLSearchParams({ client_id: client.client_id, redirect_uri: redirectUri, scope: "openid" });
  const page = await (await app.request(`${base}/oauth2/default/v1/authorize?${query}`)).text();
  const stateHandle = /name="stateHandle" value="([^"]*)"/.exec(page)![1]!;
  const identifier = userRef === "00u_alice" ? "alice@example.com" : "bob@example.com";
  await app.request(`${base}/idp/idx/identify`, {
    method: "POST",
    headers: form,
    body: new URLSearchParams({ stateHandle, identifier, "credentials.passcode": password }),
  });
  const callback = await app.request(`${base}/idp/idx/challenge/answer`, {
    method: "POST",
    headers: form,
    body: new URLSearchParams({ stateHandle, "credentials.passcode": totpCode(SECRETS[userRef]!) }),
  });
  const cookie = (callback.headers.get("set-cookie") ?? "").split(";")[0]!;
  const code = new URL(callback.headers.get("location") ?? "").searchParams.get("code") ?? "";
  const token = await app.request(`${base}/oauth2/default/v1/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ ...client, grant_type: "authorization_code", code, redirect_uri: redirectUri }),
  });
  return { cookie, access: ((await token.json()) as { access_token: string }).access_token };
}

async function sessionOpen(app: Hono<any>, cookie: string): Promise<boolean> {
  const id = cookie.slice("idx=".length);
  return (await app.request(`${base}/api/v1/sessions/${id}`, { headers: admin })).status === 200;
}

async function sessionEvents(app: Hono<any>): Promise<string[]> {
  const events = (await (await app.request(`${base}/api/v1/logs`, { headers: admin })).json()) as any[];
  return events.map((event) => event.eventType).filter((type) => /^user\.(session\.(end|clear)|account\.)/.test(type));
}

function resetPassword(app: Hono<any>, userId: string, query: string, cookie?: string) {
  return app.request(`${base}/api/v1/users/${userId}/lifecycle/reset_password?sendEmail=false${query}`, {
    method: "POST",
    headers: cookie ? { ...admin, Cookie: cookie } : admin,
  });
}

function changePassword(app: Hono<any>, userId: string, revokeSessions: boolean | undefined, cookie?: string) {
  return app.request(`${base}/api/v1/users/${userId}/credentials/change_password`, {
    method: "POST",
    headers: { ...admin, "Content-Type": "application/json", ...(cookie ? { Cookie: cookie } : {}) },
    body: JSON.stringify({
      oldPassword: { value: "Old-pass-1" },
      newPassword: { value: "New-pass-2" },
      ...(revokeSessions === undefined ? {} : { revokeSessions }),
    }),
  });
}

describe("Okta password changes with revokeSessions", () => {
  it("ends the user's sessions on reset_password, one session end each, then the clear", async () => {
    const app = createTestApp();
    const first = await signIn(app, "00u_alice");
    const second = await signIn(app, "00u_alice");
    const bob = await signIn(app, "00u_bob");

    expect((await resetPassword(app, "00u_alice", "&revokeSessions=true")).status).toBe(200);
    expect(await sessionOpen(app, first.cookie)).toBe(false);
    expect(await sessionOpen(app, second.cookie)).toBe(false);
    expect(await sessionOpen(app, bob.cookie)).toBe(true);
    expect(await sessionEvents(app)).toEqual([
      "user.account.reset_password",
      "user.session.end",
      "user.session.end",
      "user.session.clear",
    ]);
  });

  it("ends the user's sessions on change_password", async () => {
    const app = createTestApp();
    const alice = await signIn(app, "00u_alice");

    expect((await changePassword(app, "00u_alice", true)).status).toBe(200);
    expect(await sessionOpen(app, alice.cookie)).toBe(false);
    expect(await sessionEvents(app)).toEqual([
      "user.account.update_password",
      "user.session.end",
      "user.session.clear",
    ]);
  });

  it("keeps the session the request is made in", async () => {
    const app = createTestApp();
    const current = await signIn(app, "00u_alice");
    const other = await signIn(app, "00u_alice");

    expect((await changePassword(app, "00u_alice", true, current.cookie)).status).toBe(200);
    expect(await sessionOpen(app, current.cookie)).toBe(true);
    expect(await sessionOpen(app, other.cookie)).toBe(false);

    const again = await signIn(app, "00u_alice", "New-pass-2");
    expect((await resetPassword(app, "00u_alice", "&revokeSessions=true", again.cookie)).status).toBe(200);
    expect(await sessionOpen(app, again.cookie)).toBe(true);
    expect(await sessionOpen(app, current.cookie)).toBe(false);
  });

  it("keeps the sessions without revokeSessions, and the tokens either way", async () => {
    const app = createTestApp();
    const alice = await signIn(app, "00u_alice");

    expect((await resetPassword(app, "00u_alice", "")).status).toBe(200);
    expect((await changePassword(app, "00u_alice", undefined)).status).toBe(200);
    expect(await sessionOpen(app, alice.cookie)).toBe(true);

    await resetPassword(app, "00u_alice", "&revokeSessions=true");
    const userinfo = await app.request(`${base}/oauth2/default/v1/userinfo`, {
      headers: { Authorization: `Bearer ${alice.access}` },
    });
    expect(userinfo.status).toBe(200);
  });
});
