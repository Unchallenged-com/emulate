import { describe, expect, it } from "vitest";
import { Hono, Store, WebhookDispatcher, authMiddleware } from "@emulators/core";
import type { TokenMap } from "@emulators/core";
import { oktaPlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const portal = { client_id: "portal", client_secret: "portal-secret" };
const other = { client_id: "other", client_secret: "other-secret" };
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
    users: [{ okta_id: "00u_alice", login: "alice@example.com" }],
    oauth_clients: [
      { ...portal, name: "Portal", redirect_uris: [redirectUri], auth_server_id: "default" },
      { ...other, name: "Other", redirect_uris: [redirectUri], auth_server_id: "default" },
    ],
    apps: [
      { okta_id: "0oa_portal", name: "portal", credentials: { oauthClient: { client_id: "portal" } } },
      { okta_id: "0oa_other", name: "other", credentials: { oauthClient: { client_id: "other" } } },
    ],
    app_assignments: [
      { app_okta_id: "0oa_portal", user_okta_id: "00u_alice" },
      { app_okta_id: "0oa_other", user_okta_id: "00u_alice" },
    ],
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

function authorizePage(app: Hono<any>, clientId: string) {
  const query = new URLSearchParams({ client_id: clientId, redirect_uri: redirectUri, response_type: "code" });
  return app.request(`${base}/oauth2/default/v1/authorize?${query}`);
}

function callback(app: Hono<any>, clientId: string) {
  return app.request(
    `${base}/oauth2/default/v1/authorize/callback`,
    form({ user_ref: "00u_alice", client_id: clientId, redirect_uri: redirectUri, scope: "openid offline_access" }),
  );
}

async function authorize(app: Hono<any>, clientId: string): Promise<string> {
  const response = await callback(app, clientId);
  expect(response.status).toBe(302);
  return new URL(response.headers.get("location") ?? "").searchParams.get("code") ?? "";
}

function exchange(app: Hono<any>, client: typeof portal, code: string) {
  return app.request(
    `${base}/oauth2/default/v1/token`,
    form({ ...client, grant_type: "authorization_code", code, redirect_uri: redirectUri }),
  );
}

async function issue(app: Hono<any>, client: typeof portal): Promise<{ access: string; refresh: string }> {
  const response = await exchange(app, client, await authorize(app, client.client_id));
  expect(response.status).toBe(200);
  const tokens = (await response.json()) as { access_token: string; refresh_token: string };
  return { access: tokens.access_token, refresh: tokens.refresh_token };
}

async function userinfo(app: Hono<any>, token: string): Promise<number> {
  return (await app.request(`${base}/oauth2/default/v1/userinfo`, { headers: { Authorization: `Bearer ${token}` } }))
    .status;
}

function refresh(app: Hono<any>, client: typeof portal, token: string) {
  return app.request(
    `${base}/oauth2/default/v1/token`,
    form({ ...client, grant_type: "refresh_token", refresh_token: token }),
  );
}

function lifecycle(app: Hono<any>, appId: string, action: "activate" | "deactivate") {
  return app.request(`${base}/api/v1/apps/${appId}/lifecycle/${action}`, { method: "POST", headers: admin });
}

describe("Okta deactivated OIDC apps", () => {
  it("refuses the authorize page and the sign-in of a deactivated app as for an unknown client", async () => {
    const app = createTestApp();
    expect((await lifecycle(app, "0oa_portal", "deactivate")).status).toBe(200);

    const page = await authorizePage(app, "portal");
    expect(page.status).toBe(400);
    expect(await page.text()).toContain("Application not found");

    const signIn = await callback(app, "portal");
    expect(signIn.status).toBe(400);
    expect(signIn.headers.get("location")).toBeNull();

    expect((await authorizePage(app, "other")).status).toBe(200);
    expect(await authorize(app, "other")).toBeTruthy();
  });

  it("invalidates the app's access tokens, refresh tokens and unexchanged codes", async () => {
    const app = createTestApp();
    const tokens = await issue(app, portal);
    const otherTokens = await issue(app, other);
    const code = await authorize(app, "portal");

    expect((await lifecycle(app, "0oa_portal", "deactivate")).status).toBe(200);

    expect(await userinfo(app, tokens.access)).toBe(401);
    const introspection = await app.request(
      `${base}/oauth2/default/v1/introspect`,
      form({ ...other, token: tokens.refresh }),
    );
    expect(await introspection.json()).toEqual({ active: false });
    expect(await userinfo(app, otherTokens.access)).toBe(200);

    const refreshed = await refresh(app, portal, tokens.refresh);
    expect(refreshed.status).toBe(401);
    expect(await refreshed.json()).toMatchObject({ error: "invalid_client" });
    expect((await exchange(app, portal, code)).status).toBe(401);
  });

  it("does not revive the tokens when the app is reactivated", async () => {
    const app = createTestApp();
    const tokens = await issue(app, portal);
    const code = await authorize(app, "portal");
    expect((await lifecycle(app, "0oa_portal", "deactivate")).status).toBe(200);
    expect((await lifecycle(app, "0oa_portal", "activate")).status).toBe(200);

    expect(await userinfo(app, tokens.access)).toBe(401);
    const refreshed = await refresh(app, portal, tokens.refresh);
    expect(refreshed.status).toBe(400);
    expect(await refreshed.json()).toMatchObject({ error: "invalid_grant" });
    expect((await exchange(app, portal, code)).status).toBe(400);

    const renewed = await issue(app, portal);
    expect(await userinfo(app, renewed.access)).toBe(200);
  });

  it("refuses client credentials for a deactivated app", async () => {
    const app = createTestApp();
    expect((await lifecycle(app, "0oa_portal", "deactivate")).status).toBe(200);
    const response = await app.request(
      `${base}/oauth2/default/v1/token`,
      form({ ...portal, grant_type: "client_credentials", scope: "api" }),
    );
    expect(response.status).toBe(401);
    expect(await response.json()).toMatchObject({ error: "invalid_client" });
  });
});
