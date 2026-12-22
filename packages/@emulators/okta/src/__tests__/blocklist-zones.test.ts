import { describe, expect, it } from "vitest";
import { Hono, Store, WebhookDispatcher, authMiddleware, setClientAddress } from "@emulators/core";
import type { TokenMap } from "@emulators/core";
import { oktaPlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const redirectUri = "http://localhost:3000/callback";
const admin = { Authorization: "SSWS admin-token", "Content-Type": "application/json" };
const PASSWORD = "Correct-Horse-7";

const OFFICE = "198.51.100.14";
const BLOCKED = "203.0.113.9";
const PROXY = "192.0.2.5";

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
      { okta_id: "00u_bob", login: "bob@example.com", first_name: "Bob", last_name: "Roe", password: PASSWORD },
    ],
  });
  // The emulator's own routes, such as its control API, are not the org's.
  app.get("/_emulate/health", (c) => c.text("ok"));
  return app;
}

/** A request from the given client address, as the HTTP listener records it. */
function from(address: string, path: string, init: RequestInit = {}): Request {
  const request = new Request(`${base}${path}`, init);
  setClientAddress(request, address);
  return request;
}

async function call(app: Hono<any>, address: string, method: string, path: string, body?: unknown) {
  const response = await app.request(
    from(address, path, { method, headers: admin, body: body === undefined ? undefined : JSON.stringify(body) }),
  );
  const text = await response.text();
  return { status: response.status, body: text ? JSON.parse(text) : null };
}

function authn(app: Hono<any>, address: string, headers: Record<string, string> = {}) {
  return app.request(
    from(address, "/api/v1/authn", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json", ...headers },
      body: JSON.stringify({ username: "bob@example.com", password: PASSWORD }),
    }),
  );
}

async function blocklist(app: Hono<any>, fields: Record<string, unknown> = {}): Promise<string> {
  const zone = await call(app, OFFICE, "POST", "/api/v1/zones", {
    type: "IP",
    name: "Blocked addresses",
    usage: "BLOCKLIST",
    gateways: [{ type: "CIDR", value: "203.0.113.0/24" }],
    proxies: [{ type: "CIDR", value: "192.0.2.0/24" }],
    ...fields,
  });
  expect(zone.status).toBe(200);
  return zone.body.id;
}

describe("Okta blocklist network zones", () => {
  it("refuses every org URL from a blocked address with 403, before any policy, and records nothing", async () => {
    const app = createTestApp();
    await blocklist(app);
    const logged = (await call(app, OFFICE, "GET", "/api/v1/logs")).body.length;

    const query = `client_id=okta-test-client&redirect_uri=${encodeURIComponent(redirectUri)}&scope=openid&state=s1`;
    for (const [method, path] of [
      ["GET", `/oauth2/default/v1/authorize?${query}`],
      ["GET", "/oauth2/default/.well-known/openid-configuration"],
      ["GET", "/api/v1/users"],
      ["POST", "/api/v1/authn"],
    ]) {
      const refused = await call(app, BLOCKED, method!, path!, method === "POST" ? {} : undefined);
      expect(refused.status, path).toBe(403);
      expect(refused.body).toMatchObject({
        errorCode: "E0000006",
        errorSummary: "You do not have permission to perform the requested action",
      });
    }
    expect((await authn(app, BLOCKED)).status).toBe(403);
    // Through a proxy the zone trusts, the address it forwards is the one blocked.
    expect((await authn(app, PROXY, { "X-Forwarded-For": BLOCKED })).status).toBe(403);
    expect((await authn(app, PROXY, { "X-Forwarded-For": OFFICE })).status).toBe(200);

    expect((await authn(app, OFFICE)).status).toBe(200);
    expect((await app.request(from(BLOCKED, "/_emulate/health"))).status).toBe(200);
    const events = (await call(app, OFFICE, "GET", "/api/v1/logs")).body;
    expect(events.slice(logged).map((event: any) => event.client.ipAddress)).not.toContain(BLOCKED);
  });

  it("blocks nothing with an inactive blocklist zone or a policy zone", async () => {
    const app = createTestApp();
    const zoneId = await blocklist(app);
    expect((await call(app, OFFICE, "POST", `/api/v1/zones/${zoneId}/lifecycle/deactivate`)).status).toBe(200);
    expect((await authn(app, BLOCKED)).status).toBe(200);

    const other = createTestApp();
    await blocklist(other, { usage: "POLICY" });
    expect((await authn(other, BLOCKED)).status).toBe(200);
  });
});
