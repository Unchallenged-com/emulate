import { describe, expect, it } from "vitest";
import { Hono, Store, WebhookDispatcher, authMiddleware, setClientAddress } from "@emulators/core";
import type { TokenMap } from "@emulators/core";
import { oktaPlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const admin = { Authorization: "SSWS admin-token", "Content-Type": "application/json" };

const CLIENT = "198.51.100.14";
const SPOOFED = "203.0.113.9";
const UNTRUSTED = "203.0.113.200";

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
      { okta_id: "00u_bob", login: "bob@example.com", first_name: "Bob", last_name: "Roe" },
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

async function zone(app: Hono<any>, definition: Record<string, unknown>): Promise<string> {
  const created = await call(app, "POST", "/api/v1/zones", { type: "IP", ...definition });
  expect(created.status).toBe(200);
  return created.body.id;
}

/** Suspends and unsuspends Bob from a peer address, with an optional X-Forwarded-For, and returns the event recorded. */
async function eventFrom(app: Hono<any>, peer: string | undefined, forwardedFor?: string): Promise<any> {
  const headers: Record<string, string> = { ...admin };
  if (forwardedFor !== undefined) headers["X-Forwarded-For"] = forwardedFor;
  const request = new Request(`${base}/api/v1/users/00u_bob/lifecycle/suspend`, { method: "POST", headers });
  if (peer) setClientAddress(request, peer);
  expect((await app.request(request)).status).toBe(200);
  await call(app, "POST", "/api/v1/users/00u_bob/lifecycle/unsuspend");
  const filter = encodeURIComponent('eventType eq "user.lifecycle.suspend"');
  const events = (await call(app, "GET", `/api/v1/logs?filter=${filter}`)).body as any[];
  return events.at(-1);
}

const chain = (...ips: string[]) =>
  ips.map((ip) => ({ ip, geographicalContext: null, version: ip.includes(":") ? "V6" : "V4", source: null }));

describe("Okta System Log client address and IP chain", () => {
  it("records the first address that is not a trusted proxy, and the whole chain from the client to Okta", async () => {
    const app = createTestApp();
    await zone(app, {
      name: "Offices",
      gateways: [{ type: "CIDR", value: "198.51.100.0/24" }],
      proxies: [{ type: "CIDR", value: "192.0.2.0/24" }],
    });

    const event = await eventFrom(app, "192.0.2.5", `${CLIENT}, 192.0.2.6`);
    expect(event.client.ipAddress).toBe(CLIENT);
    expect(event.request.ipChain).toEqual(chain(CLIENT, "192.0.2.6", "192.0.2.5"));
  });

  it("stops at the first address that is not a trusted proxy, so an address forwarded before it is not the client", async () => {
    const app = createTestApp();
    await zone(app, { name: "Proxies", proxies: [{ type: "CIDR", value: "192.0.2.0/24" }] });

    const event = await eventFrom(app, "192.0.2.5", `${SPOOFED}, ${CLIENT}, 192.0.2.6`);
    expect(event.client.ipAddress).toBe(CLIENT);
    expect(event.request.ipChain).toEqual(chain(SPOOFED, CLIENT, "192.0.2.6", "192.0.2.5"));
  });

  it("trusts the proxies of every active IP zone, with or without gateways", async () => {
    const app = createTestApp();
    await zone(app, { name: "Offices", gateways: [{ type: "CIDR", value: "198.51.100.0/24" }] });
    await zone(app, { name: "Edge", proxies: [{ type: "RANGE", value: "2001:db8::1-2001:db8::ff" }] });

    const event = await eventFrom(app, "2001:db8::10", CLIENT);
    expect(event.client.ipAddress).toBe(CLIENT);
    expect(event.request.ipChain).toEqual(chain(CLIENT, "2001:db8::10"));
  });

  it("takes the last address for the client when it is not a trusted proxy, and keeps every address in the chain", async () => {
    const app = createTestApp();
    const id = await zone(app, { name: "Proxies", proxies: [{ type: "CIDR", value: "192.0.2.0/24" }] });

    const untrusted = await eventFrom(app, UNTRUSTED, CLIENT);
    expect(untrusted.client.ipAddress).toBe(UNTRUSTED);
    expect(untrusted.request.ipChain).toEqual(chain(CLIENT, UNTRUSTED));

    expect((await call(app, "POST", `/api/v1/zones/${id}/lifecycle/deactivate`)).status).toBe(200);
    const inactive = await eventFrom(app, "192.0.2.5", CLIENT);
    expect(inactive.client.ipAddress).toBe("192.0.2.5");
    expect(inactive.request.ipChain).toEqual(chain(CLIENT, "192.0.2.5"));

    const direct = await eventFrom(app, CLIENT);
    expect(direct.client.ipAddress).toBe(CLIENT);
    expect(direct.request.ipChain).toEqual(chain(CLIENT));

    const unrecorded = await eventFrom(app, undefined, CLIENT);
    expect(unrecorded.client.ipAddress).toBeNull();
    expect(unrecorded.request.ipChain).toEqual([]);
  });

  it("builds the chain from a proxy on the loopback interface without the loopback address", async () => {
    const app = createTestApp();
    await zone(app, { name: "Proxies", proxies: [{ type: "CIDR", value: "192.0.2.0/24" }] });

    const event = await eventFrom(app, "127.0.0.1", `${CLIENT}, 192.0.2.5`);
    expect(event.client.ipAddress).toBe(CLIENT);
    expect(event.request.ipChain).toEqual(chain(CLIENT, "192.0.2.5"));
  });

  it("filters events by an address anywhere in the chain", async () => {
    const app = createTestApp();
    await zone(app, { name: "Proxies", proxies: [{ type: "CIDR", value: "192.0.2.0/24" }] });
    await eventFrom(app, "192.0.2.5", CLIENT);

    for (const expression of [`client.ipAddress eq "${CLIENT}"`, 'request.ipChain.ip eq "192.0.2.5"']) {
      const events = (await call(app, "GET", `/api/v1/logs?filter=${encodeURIComponent(expression)}`)).body;
      expect(events.map((event: any) => event.eventType)).toEqual(["user.lifecycle.suspend", "user.session.clear"]);
    }
  });
});
