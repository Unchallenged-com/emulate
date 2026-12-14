import { describe, expect, it } from "vitest";
import { Hono, Store, WebhookDispatcher, authMiddleware } from "@emulators/core";
import type { TokenMap } from "@emulators/core";
import { oktaPlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const client = { client_id: "portal", client_secret: "portal-secret" };
const redirectUri = "http://localhost:3000/callback";
const admin = { Authorization: "SSWS ssws-token" };

function createTestApp() {
  const tokenMap: TokenMap = new Map([["ssws-token", { login: "admin@okta.local", id: 1, scopes: ["okta.*"] }]]);
  const app = new Hono();
  app.use("*", authMiddleware(tokenMap));
  const store = new Store();
  oktaPlugin.register(app as any, store, new WebhookDispatcher(), base, tokenMap);
  oktaPlugin.seed?.(store, base);
  seedFromConfig(store, base, {
    users: [
      { okta_id: "00u_alice", login: "alice@example.com" },
      { okta_id: "00u_bob", login: "bob@example.com" },
    ],
    oauth_clients: [{ ...client, name: "Portal", redirect_uris: [redirectUri], auth_server_id: "default" }],
  });
  return app;
}

function form(body: Record<string, string>) {
  return {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(body),
  };
}

async function issue(app: Hono<any>, userRef: string): Promise<{ access: string; refresh: string }> {
  const callback = await app.request(
    `${base}/oauth2/default/v1/authorize/callback`,
    form({ user_ref: userRef, client_id: client.client_id, redirect_uri: redirectUri, scope: "openid offline_access" }),
  );
  const code = new URL(callback.headers.get("location") ?? "").searchParams.get("code") ?? "";
  const response = await app.request(
    `${base}/oauth2/default/v1/token`,
    form({ ...client, grant_type: "authorization_code", code, redirect_uri: redirectUri }),
  );
  const tokens = (await response.json()) as { access_token: string; refresh_token: string };
  return { access: tokens.access_token, refresh: tokens.refresh_token };
}

function lifecycle(app: Hono<any>, userId: string, action: string) {
  return app.request(`${base}/api/v1/users/${userId}/lifecycle/${action}`, { method: "POST", headers: admin });
}

function userinfo(app: Hono<any>, token: string) {
  return app.request(`${base}/oauth2/default/v1/userinfo`, { headers: { Authorization: `Bearer ${token}` } });
}

function refresh(app: Hono<any>, token: string) {
  return app.request(
    `${base}/oauth2/default/v1/token`,
    form({ ...client, grant_type: "refresh_token", refresh_token: token, scope: "openid offline_access" }),
  );
}

async function introspect(app: Hono<any>, token: string): Promise<boolean> {
  const response = await app.request(`${base}/oauth2/default/v1/introspect`, form({ ...client, token }));
  return ((await response.json()) as { active: boolean }).active;
}

describe("Okta tokens of suspended and deactivated users", () => {
  for (const action of ["suspend", "deactivate"]) {
    it(`refuses the user's existing tokens after ${action}`, async () => {
      const app = createTestApp();
      const alice = await issue(app, "00u_alice");
      expect((await lifecycle(app, "00u_alice", action)).status).toBe(200);

      expect(await introspect(app, alice.access)).toBe(false);
      expect(await introspect(app, alice.refresh)).toBe(false);
      expect((await userinfo(app, alice.access)).status).toBe(401);

      const refused = await refresh(app, alice.refresh);
      expect(refused.status).toBe(400);
      expect(await refused.json()).toEqual({
        error: "invalid_grant",
        error_description: "The refresh token is invalid or expired.",
      });
    });

    it(`keeps other users' tokens working after ${action}`, async () => {
      const app = createTestApp();
      await issue(app, "00u_alice");
      const bob = await issue(app, "00u_bob");
      await lifecycle(app, "00u_alice", action);

      expect(await introspect(app, bob.access)).toBe(true);
      expect(await introspect(app, bob.refresh)).toBe(true);
      expect((await userinfo(app, bob.access)).status).toBe(200);
      expect((await refresh(app, bob.refresh)).status).toBe(200);
    });
  }

  it("keeps an active user's tokens working", async () => {
    const app = createTestApp();
    const alice = await issue(app, "00u_alice");

    expect(await introspect(app, alice.access)).toBe(true);
    expect((await userinfo(app, alice.access)).status).toBe(200);
    expect((await refresh(app, alice.refresh)).status).toBe(200);
  });
});
