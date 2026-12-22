import { describe, expect, it } from "vitest";
import { Hono, Store, WebhookDispatcher, authMiddleware, setClientAddress } from "@emulators/core";
import type { TokenMap } from "@emulators/core";
import { totpCode } from "../credentials.js";
import { oktaPlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const redirectUri = "http://localhost:3000/callback";
const admin = { Authorization: "SSWS admin-token", "Content-Type": "application/json" };
const PASSWORD = "Correct-Horse-7";
const SECRET = "JBSWY3DPEHPK3PXP";
const form = { "Content-Type": "application/x-www-form-urlencoded" };

const OFFICE = "198.51.100.14";
const BRANCH = "2001:db8:5::20";
const OUTSIDE = "203.0.113.9";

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
    ],
    factors: [{ okta_id: "ost_alice", user_okta_id: "00u_alice", provider: "GOOGLE", shared_secret: SECRET }],
    apps: [
      { okta_id: "0oa_portal", name: "portal", label: "Portal", credentials: { oauthClient: { client_id: "portal" } } },
    ],
    oauth_clients: [
      {
        client_id: "portal",
        client_secret: "portal-secret",
        name: "Portal",
        redirect_uris: [redirectUri],
        auth_server_id: "default",
      },
    ],
    app_assignments: [
      { app_okta_id: "0oa_portal", user_okta_id: "00u_alice" },
      { app_okta_id: "0oa_portal", user_okta_id: "00u_bob" },
    ],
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

/** A request from the given client address, as the HTTP listener records it. */
function from(address: string, path: string, init: RequestInit = {}): Request {
  const request = new Request(`${base}${path}`, init);
  setClientAddress(request, address);
  return request;
}

async function startSignIn(app: Hono<any>, address: string, cookie?: string): Promise<string> {
  const query = `client_id=portal&redirect_uri=${encodeURIComponent(redirectUri)}&scope=openid&state=s1`;
  const page = await app.request(
    from(address, `/oauth2/default/v1/authorize?${query}`, { headers: cookie ? { Cookie: cookie } : {} }),
  );
  expect(page.status).toBe(200);
  return /name="stateHandle" value="([^"]*)"/.exec(await page.text())![1]!;
}

function identify(app: Hono<any>, address: string, stateHandle: string, identifier: string) {
  return app.request(
    from(address, "/idp/idx/identify", {
      method: "POST",
      headers: form,
      body: new URLSearchParams({ stateHandle, identifier, "credentials.passcode": PASSWORD }),
    }),
  );
}

function answer(app: Hono<any>, address: string, stateHandle: string) {
  return app.request(
    from(address, "/idp/idx/challenge/answer", {
      method: "POST",
      headers: form,
      body: new URLSearchParams({ stateHandle, "credentials.passcode": totpCode(SECRET) }),
    }),
  );
}

function authn(app: Hono<any>, address: string, username: string) {
  return app.request(
    from(address, "/api/v1/authn", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ username, password: PASSWORD }),
    }),
  );
}

async function evaluations(app: Hono<any>): Promise<any[]> {
  const filter = encodeURIComponent('eventType eq "policy.evaluate_sign_on"');
  return (await call(app, "GET", `/api/v1/logs?filter=${filter}`)).body;
}

/** The offices: an IP zone with a range and an IPv6 CIDR gateway. */
async function officeZone(app: Hono<any>): Promise<string> {
  const zone = await call(app, "POST", "/api/v1/zones", {
    type: "IP",
    name: "Offices",
    gateways: [
      { type: "RANGE", value: "198.51.100.10-198.51.100.20" },
      { type: "CIDR", value: "2001:db8:5::/48" },
    ],
  });
  expect(zone.status).toBe(200);
  return zone.body.id;
}

/** A global session policy whose first rule denies sign-ins from outside the given zone. */
async function denyOutside(app: Hono<any>, zoneId: string): Promise<string> {
  const policy = await call(app, "POST", "/api/v1/policies", { type: "OKTA_SIGN_ON", name: "Office only" });
  const rule = await call(app, "POST", `/api/v1/policies/${policy.body.id}/rules`, {
    name: "Outside the offices",
    priority: 1,
    conditions: { network: { connection: "ZONE", exclude: [zoneId] } },
    actions: { signon: { access: "DENY" } },
  });
  await call(app, "POST", `/api/v1/policies/${policy.body.id}/rules`, {
    name: "Anywhere else",
    priority: 2,
    conditions: { network: { connection: "ANYWHERE" } },
    actions: { signon: { access: "ALLOW", requireFactor: false } },
  });
  return rule.body.id;
}

/** An app sign-in policy for the portal: one factor from the given zone, two elsewhere. */
async function oneFactorInside(app: Hono<any>, zoneId: string): Promise<string> {
  const policy = await call(app, "POST", "/api/v1/policies", { type: "ACCESS_POLICY", name: "Portal policy" });
  const rule = await call(app, "POST", `/api/v1/policies/${policy.body.id}/rules`, {
    name: "From the offices",
    type: "ACCESS_POLICY",
    priority: 1,
    conditions: { network: { connection: "ZONE", include: [zoneId] } },
    actions: { appSignOn: { access: "ALLOW", verificationMethod: { factorMode: "1FA", type: "ASSURANCE" } } },
  });
  await call(app, "POST", `/api/v1/policies/${policy.body.id}/rules`, {
    name: "Elsewhere",
    type: "ACCESS_POLICY",
    priority: 2,
    actions: { appSignOn: { access: "ALLOW", verificationMethod: { factorMode: "2FA", type: "ASSURANCE" } } },
  });
  const mapped = await app.request(`${base}/api/v1/apps/0oa_portal/policies/${policy.body.id}`, {
    method: "PUT",
    headers: admin,
  });
  expect(mapped.status).toBe(204);
  return rule.body.id;
}

describe("Okta network zone conditions in sign-in rules", () => {
  it("denies a sign-in from outside the zone a global session rule excludes, and allows one from inside", async () => {
    const app = createTestApp();
    const zoneId = await officeZone(app);
    const ruleId = await denyOutside(app, zoneId);
    await oneFactorInside(app, zoneId);

    const denied = await identify(app, OUTSIDE, await startSignIn(app, OUTSIDE), "bob@example.com");
    expect(denied.status).toBe(403);
    expect(denied.headers.get("set-cookie")).toBeNull();

    const allowed = await identify(app, OFFICE, await startSignIn(app, OFFICE), "bob@example.com");
    expect(allowed.status).toBe(302);
    expect(new URL(allowed.headers.get("location")!).searchParams.get("code")).toBeTruthy();

    const [deny, allow] = await evaluations(app);
    expect(deny).toMatchObject({
      outcome: { result: "DENY" },
      client: { ipAddress: OUTSIDE },
      actor: { id: "00u_bob" },
    });
    expect(deny.target.find((target: any) => target.type === "Rule")).toMatchObject({
      id: ruleId,
      displayName: "Outside the offices",
    });
    expect(allow).toMatchObject({ outcome: { result: "ALLOW" }, client: { ipAddress: OFFICE } });
    expect(allow.target.find((target: any) => target.type === "Rule").displayName).toBe("Anywhere else");
  });

  it("applies an app sign-in rule to the addresses of the zone it includes, IPv6 included", async () => {
    const app = createTestApp();
    const ruleId = await oneFactorInside(app, await officeZone(app));

    // Alice has a TOTP factor: the two-factor rule asks for it outside, the one-factor rule does not inside.
    const outside = await startSignIn(app, OUTSIDE);
    const challenged = await identify(app, OUTSIDE, outside, "alice@example.com");
    expect(challenged.status).toBe(200);
    expect(await challenged.text()).toContain('action="/idp/idx/challenge/answer"');
    expect((await answer(app, OUTSIDE, outside)).status).toBe(302);

    for (const address of [OFFICE, BRANCH]) {
      const done = await identify(app, address, await startSignIn(app, address), "alice@example.com");
      expect(done.status).toBe(302);
    }

    const rules = (await evaluations(app)).map((event) => [
      event.client.ipAddress,
      event.outcome.result,
      event.target.filter((target: any) => target.type === "Rule").at(-1).id === ruleId,
    ]);
    expect(rules).toEqual([
      [OUTSIDE, "CHALLENGE", false],
      [OUTSIDE, "ALLOW", false],
      [OFFICE, "ALLOW", true],
      [BRANCH, "ALLOW", true],
    ]);
  });

  it("denies a session reused from outside the zone at the authorize endpoint", async () => {
    const app = createTestApp();
    const zoneId = await officeZone(app);
    await denyOutside(app, zoneId);
    await oneFactorInside(app, zoneId);
    const signedIn = await identify(app, OFFICE, await startSignIn(app, OFFICE), "bob@example.com");
    const cookie = (signedIn.headers.get("set-cookie") ?? "").split(";")[0]!;
    expect(cookie).toMatch(/^idx=/);

    const query = `client_id=portal&redirect_uri=${encodeURIComponent(redirectUri)}&scope=openid&state=s2`;
    const reused = await app.request(
      from(OUTSIDE, `/oauth2/default/v1/authorize?${query}`, { headers: { Cookie: cookie } }),
    );
    expect(reused.status).toBe(403);
    expect((await evaluations(app)).at(-1)).toMatchObject({
      outcome: { result: "DENY" },
      client: { ipAddress: OUTSIDE },
    });
  });

  it("refuses the Authentication API from outside the zone with 401 E0000004", async () => {
    const app = createTestApp();
    await denyOutside(app, await officeZone(app));

    const refused = await authn(app, OUTSIDE, "bob@example.com");
    expect(refused.status).toBe(401);
    expect(((await refused.json()) as any).errorCode).toBe("E0000004");
    const accepted = await authn(app, OFFICE, "bob@example.com");
    expect(accepted.status).toBe(200);
    expect(((await accepted.json()) as any).status).toBe("SUCCESS");
  });

  it("matches no address in an inactive zone or a dynamic zone", async () => {
    const app = createTestApp();
    const zoneId = await officeZone(app);
    await denyOutside(app, zoneId);
    expect((await authn(app, OFFICE, "bob@example.com")).status).toBe(200);

    expect((await call(app, "POST", `/api/v1/zones/${zoneId}/lifecycle/deactivate`)).status).toBe(200);
    expect((await authn(app, OFFICE, "bob@example.com")).status).toBe(401);
    expect((await call(app, "POST", `/api/v1/zones/${zoneId}/lifecycle/activate`)).status).toBe(200);
    expect((await authn(app, OFFICE, "bob@example.com")).status).toBe(200);

    // The emulator knows no address's location: a dynamic zone holds none.
    const other = createTestApp();
    const dynamic = await call(other, "POST", "/api/v1/zones", {
      type: "DYNAMIC",
      name: "Home country",
      locations: [{ country: "US", region: null }],
    });
    expect(dynamic.status).toBe(200);
    await denyOutside(other, dynamic.body.id);
    expect((await authn(other, OFFICE, "bob@example.com")).status).toBe(401);
  });

  it("walks the IP chain back through the zone's trusted proxies, at most five addresses, to find a gateway", async () => {
    const app = createTestApp();
    const zone = await call(app, "POST", "/api/v1/zones", {
      type: "IP",
      name: "Offices behind the proxies",
      gateways: [{ type: "RANGE", value: "198.51.100.10-198.51.100.20" }],
      proxies: [{ type: "CIDR", value: "192.0.2.0/24" }],
    });
    const other = await call(app, "POST", "/api/v1/zones", {
      type: "IP",
      name: "Another zone's proxy",
      proxies: [{ type: "CIDR", value: "203.0.113.200/32" }],
    });
    expect(other.status).toBe(200);
    await denyOutside(app, zone.body.id);
    const status = async (peer: string, forwardedFor: string) =>
      (
        await app.request(
          from(peer, "/api/v1/authn", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Accept: "application/json",
              "X-Forwarded-For": forwardedFor,
            },
            body: JSON.stringify({ username: "bob@example.com", password: PASSWORD }),
          }),
        )
      ).status;

    // The last address before Okta is a trusted proxy: the chain is walked back to the office gateway.
    expect(await status("192.0.2.5", OFFICE)).toBe(200);
    expect(await status("192.0.2.5", `${OFFICE}, 192.0.2.6`)).toBe(200);
    expect(await status("192.0.2.5", OUTSIDE)).toBe(401);
    // A proxy on the loopback interface hands over the last address, a trusted proxy here.
    expect(await status("127.0.0.1", `${OFFICE}, 192.0.2.5`)).toBe(200);
    // An address that is not a proxy of the zone is not walked through.
    expect(await status(OUTSIDE, OFFICE)).toBe(401);
    // The gateway and the proxy must be in the same zone.
    expect(await status("203.0.113.200", OFFICE)).toBe(401);
    // Five addresses are checked, the last one included.
    expect(await status("192.0.2.5", `${OFFICE}, 192.0.2.2, 192.0.2.3, 192.0.2.4`)).toBe(200);
    expect(await status("192.0.2.5", `${OFFICE}, 192.0.2.1, 192.0.2.2, 192.0.2.3, 192.0.2.4`)).toBe(401);
  });

  it("keeps rules without a network condition, or with ANYWHERE, applying to requests with no recorded address", async () => {
    const app = createTestApp();
    const policy = await call(app, "POST", "/api/v1/policies", { type: "OKTA_SIGN_ON", name: "Everyone" });
    await call(app, "POST", `/api/v1/policies/${policy.body.id}/rules`, {
      name: "Deny everywhere",
      conditions: { network: { connection: "ANYWHERE" } },
      actions: { signon: { access: "DENY" } },
    });
    const refused = await app.request(`${base}/api/v1/authn`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ username: "bob@example.com", password: PASSWORD }),
    });
    expect(refused.status).toBe(401);
  });
});
