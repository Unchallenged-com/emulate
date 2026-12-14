import { describe, expect, it } from "vitest";
import { Hono, Store, WebhookDispatcher, authMiddleware, type AppEnv, type TokenMap } from "@emulators/core";
import { googlePlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const alice = "alice@example.com";
const bob = "bob@example.com";
const outside = "drop@elsewhere.test";
const settings = "/gmail/v1/users/me/settings";

function fixture(strict = false) {
  const app = new Hono<AppEnv>();
  const store = new Store();
  const tokens: TokenMap = new Map([["bob", { login: bob, id: 3, scopes: [] }]]);
  const fallback = { login: alice, id: 2, scopes: [] };
  tokens.set("alice", fallback);
  app.use("*", authMiddleware(tokens, undefined, fallback));
  googlePlugin.register(app, store, new WebhookDispatcher(), base, tokens);
  googlePlugin.seed?.(store, base);
  seedFromConfig(store, base, {
    strict_scopes: strict,
    users: [
      { email: alice, name: "Alice Example" },
      { email: bob, name: "Bob Example" },
      { email: "carol@other.test", name: "Carol Other" },
      { email: "dan@gmail.com", name: "Dan Consumer" },
    ],
    oauth_clients: [{ client_id: "client", client_secret: "secret", redirect_uris: ["http://localhost/cb"] }],
    forwarding_addresses: [{ user_email: bob, forwarding_email: "archive@elsewhere.test" }],
  });

  function request(path: string, method = "GET", body?: unknown, token = "alice") {
    return app.request(`${base}${path}`, {
      method,
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
  }

  async function grant(scope: string) {
    const form = (path: string, fields: Record<string, string>) =>
      app.request(`${base}${path}`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams(fields).toString(),
      });
    const authorize = await form("/o/oauth2/v2/auth/callback", {
      email: alice,
      redirect_uri: "http://localhost/cb",
      scope,
      client_id: "client",
    });
    const code = new URL(authorize.headers.get("Location")!).searchParams.get("code")!;
    const exchange = await form("/oauth2/token", {
      client_id: "client",
      client_secret: "secret",
      grant_type: "authorization_code",
      code,
      redirect_uri: "http://localhost/cb",
    });
    return ((await exchange.json()) as { access_token: string }).access_token;
  }

  return { request, grant };
}

async function errorOf(response: Response) {
  return ((await response.json()) as { error: { code: number; status: string; errors: Array<{ reason: string }> } })
    .error;
}

describe("Gmail forwarding addresses", () => {
  it("accepts addresses in the account's domain and leaves others pending verification", async () => {
    const { request } = fixture();
    const own = await request(`${settings}/forwardingAddresses`, "POST", { forwardingEmail: "Team@Example.com" });
    expect(own.status).toBe(200);
    expect(await own.json()).toEqual({ forwardingEmail: "Team@Example.com", verificationStatus: "accepted" });

    const sub = await request(`${settings}/forwardingAddresses`, "POST", { forwardingEmail: "ops@mail.example.com" });
    expect(await sub.json()).toEqual({ forwardingEmail: "ops@mail.example.com", verificationStatus: "accepted" });

    const external = await request(`${settings}/forwardingAddresses`, "POST", { forwardingEmail: outside });
    expect(external.status).toBe(200);
    expect(await external.json()).toEqual({ forwardingEmail: outside, verificationStatus: "pending" });

    const listed = await request(`${settings}/forwardingAddresses`);
    expect(await listed.json()).toEqual({
      forwardingAddresses: [
        { forwardingEmail: outside, verificationStatus: "pending" },
        { forwardingEmail: "ops@mail.example.com", verificationStatus: "accepted" },
        { forwardingEmail: "Team@Example.com", verificationStatus: "accepted" },
      ],
    });

    const got = await request(`${settings}/forwardingAddresses/${encodeURIComponent(outside)}`);
    expect(got.status).toBe(200);
    expect(await got.json()).toEqual({ forwardingEmail: outside, verificationStatus: "pending" });
  });

  it("refuses a duplicate or empty address and deletes an address", async () => {
    const { request } = fixture();
    await request(`${settings}/forwardingAddresses`, "POST", { forwardingEmail: outside });
    const duplicate = await request(`${settings}/forwardingAddresses`, "POST", { forwardingEmail: outside });
    expect(duplicate.status).toBe(409);
    expect(await errorOf(duplicate)).toMatchObject({ status: "ALREADY_EXISTS", errors: [{ reason: "alreadyExists" }] });
    expect((await request(`${settings}/forwardingAddresses`, "POST", {})).status).toBe(400);

    const deleted = await request(`${settings}/forwardingAddresses/${outside}`, "DELETE");
    expect(deleted.status).toBe(204);
    expect((await request(`${settings}/forwardingAddresses/${outside}`)).status).toBe(404);
    expect((await request(`${settings}/forwardingAddresses/${outside}`, "DELETE")).status).toBe(404);
  });

  it("serves seeded addresses as verified to their user only", async () => {
    const { request } = fixture();
    expect(await (await request(`${settings}/forwardingAddresses`, "GET", undefined, "bob")).json()).toEqual({
      forwardingAddresses: [{ forwardingEmail: "archive@elsewhere.test", verificationStatus: "accepted" }],
    });
    expect(await (await request(`${settings}/forwardingAddresses`)).json()).toEqual({ forwardingAddresses: [] });
  });
});

describe("Gmail auto-forwarding", () => {
  it("is disabled until enabled with a verified address and a disposition", async () => {
    const { request } = fixture();
    const initial = await request(`${settings}/autoForwarding`);
    expect(initial.status).toBe(200);
    expect(await initial.json()).toEqual({ enabled: false });

    await request(`${settings}/forwardingAddresses`, "POST", { forwardingEmail: "team@example.com" });
    const enabled = await request(`${settings}/autoForwarding`, "PUT", {
      enabled: true,
      emailAddress: "team@example.com",
      disposition: "archive",
    });
    expect(enabled.status).toBe(200);
    expect(await enabled.json()).toEqual({ enabled: true, emailAddress: "team@example.com", disposition: "archive" });
    expect(await (await request(`${settings}/autoForwarding`)).json()).toEqual({
      enabled: true,
      emailAddress: "team@example.com",
      disposition: "archive",
    });

    const disabled = await request(`${settings}/autoForwarding`, "PUT", { enabled: false });
    expect(await disabled.json()).toEqual({ enabled: false });
    expect(await (await request(`${settings}/autoForwarding`)).json()).toEqual({ enabled: false });
  });

  it("refuses an unverified or unknown address and an unspecified disposition", async () => {
    const { request } = fixture();
    await request(`${settings}/forwardingAddresses`, "POST", { forwardingEmail: outside });
    await request(`${settings}/forwardingAddresses`, "POST", { forwardingEmail: "team@example.com" });
    for (const body of [
      { enabled: true, emailAddress: outside, disposition: "leaveInInbox" },
      { enabled: true, emailAddress: "unknown@example.com", disposition: "leaveInInbox" },
      { enabled: true, disposition: "leaveInInbox" },
    ]) {
      const response = await request(`${settings}/autoForwarding`, "PUT", body);
      expect(response.status, JSON.stringify(body)).toBe(400);
      expect(await errorOf(response)).toMatchObject({ errors: [{ reason: "failedPrecondition" }] });
    }
    for (const disposition of [undefined, "dispositionUnspecified", "forward"]) {
      const response = await request(`${settings}/autoForwarding`, "PUT", {
        enabled: true,
        emailAddress: "team@example.com",
        ...(disposition ? { disposition } : {}),
      });
      expect(response.status, String(disposition)).toBe(400);
      expect(await errorOf(response)).toMatchObject({ errors: [{ reason: "invalidArgument" }] });
    }
    expect(await (await request(`${settings}/autoForwarding`)).json()).toEqual({ enabled: false });
  });
});

describe("Gmail filters that forward", () => {
  it("creates, gets, lists and deletes a filter forwarding to a verified address", async () => {
    const { request } = fixture();
    await request(`${settings}/forwardingAddresses`, "POST", { forwardingEmail: "team@example.com" });
    const created = await request(`${settings}/filters`, "POST", {
      criteria: { from: "billing@vendor.test" },
      action: { forward: "team@example.com" },
    });
    expect(created.status).toBe(200);
    const filter = (await created.json()) as { id: string };
    expect(filter).toEqual({
      id: filter.id,
      criteria: { from: "billing@vendor.test" },
      action: { forward: "team@example.com" },
    });

    const got = await request(`${settings}/filters/${filter.id}`);
    expect(got.status).toBe(200);
    expect(await got.json()).toEqual(filter);
    expect(await (await request(`${settings}/filters`)).json()).toEqual({ filter: [filter] });

    const duplicate = await request(`${settings}/filters`, "POST", {
      criteria: { from: "billing@vendor.test" },
      action: { forward: "team@example.com" },
    });
    expect(duplicate.status).toBe(400);

    expect((await request(`${settings}/filters/${filter.id}`, "DELETE")).status).toBe(204);
    expect((await request(`${settings}/filters/${filter.id}`)).status).toBe(404);
  });

  it("refuses to forward to an address that is not verified", async () => {
    const { request } = fixture();
    await request(`${settings}/forwardingAddresses`, "POST", { forwardingEmail: outside });
    for (const forward of [outside, "unknown@example.com"]) {
      const response = await request(`${settings}/filters`, "POST", {
        criteria: { from: "billing@vendor.test" },
        action: { forward },
      });
      expect(response.status, forward).toBe(400);
      expect(await errorOf(response)).toMatchObject({ errors: [{ reason: "failedPrecondition" }] });
    }
    expect(await (await request(`${settings}/filters`)).json()).toEqual({ filter: [] });
  });
});

describe("Gmail delegates", () => {
  it("adds a delegate of the same organization as accepted, then lists, gets and removes it", async () => {
    const { request } = fixture();
    expect(await (await request(`${settings}/delegates`)).json()).toEqual({});

    const created = await request(`${settings}/delegates`, "POST", { delegateEmail: bob });
    expect(created.status).toBe(200);
    expect(await created.json()).toEqual({ delegateEmail: bob, verificationStatus: "accepted" });
    expect(await (await request(`${settings}/delegates`)).json()).toEqual({
      delegates: [{ delegateEmail: bob, verificationStatus: "accepted" }],
    });
    expect(await (await request(`${settings}/delegates/${bob}`)).json()).toEqual({
      delegateEmail: bob,
      verificationStatus: "accepted",
    });

    const duplicate = await request(`${settings}/delegates`, "POST", { delegateEmail: bob });
    expect(duplicate.status).toBe(409);
    expect(await errorOf(duplicate)).toMatchObject({ status: "ALREADY_EXISTS", errors: [{ reason: "alreadyExists" }] });

    expect((await request(`${settings}/delegates/${bob}`, "DELETE")).status).toBe(204);
    expect((await request(`${settings}/delegates/${bob}`)).status).toBe(404);
    expect((await request(`${settings}/delegates/${bob}`, "DELETE")).status).toBe(404);
    expect(await (await request(`${settings}/delegates`)).json()).toEqual({});
  });

  it("refuses delegates outside the organization, unknown users, and the user themself", async () => {
    const { request } = fixture();
    for (const delegateEmail of ["carol@other.test", "dan@gmail.com", "nobody@example.com", alice, undefined]) {
      const response = await request(`${settings}/delegates`, "POST", delegateEmail ? { delegateEmail } : {});
      expect(response.status, String(delegateEmail)).toBe(400);
      expect(await errorOf(response)).toMatchObject({ errors: [{ reason: "invalidArgument" }] });
    }
    expect(await (await request(`${settings}/delegates`)).json()).toEqual({});
  });
});

describe("Gmail forwarding and delegation scopes in strict mode", () => {
  it("requires gmail.settings.sharing to change them and a settings read scope to read them", async () => {
    const { request, grant } = fixture(true);
    const basic = await grant("https://www.googleapis.com/auth/gmail.settings.basic");
    const sharing = await grant("https://www.googleapis.com/auth/gmail.settings.sharing");
    const changes: Array<[string, string, unknown]> = [
      [`${settings}/forwardingAddresses`, "POST", { forwardingEmail: "team@example.com" }],
      [`${settings}/autoForwarding`, "PUT", { enabled: false }],
      [`${settings}/delegates`, "POST", { delegateEmail: bob }],
      [`${settings}/delegates/${bob}`, "DELETE", undefined],
      [`${settings}/forwardingAddresses/team@example.com`, "DELETE", undefined],
    ];
    for (const [path, method, body] of changes) {
      expect((await request(path, method, body, basic)).status, `${method} ${path}`).toBe(403);
      expect((await request(path, method, body, sharing)).status, `${method} ${path}`).toBeLessThan(300);
    }
    for (const path of [`${settings}/autoForwarding`, `${settings}/delegates`, `${settings}/forwardingAddresses`]) {
      expect((await request(path, "GET", undefined, basic)).status, path).toBe(200);
      expect((await request(path, "GET", undefined, sharing)).status, path).toBe(403);
    }
  });
});
