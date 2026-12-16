import { afterEach, describe, expect, it, vi } from "vitest";
import { Hono, Store, WebhookDispatcher, authMiddleware } from "@emulators/core";
import type { TokenMap } from "@emulators/core";
import { oktaPlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const admin = { Authorization: "SSWS admin-token", "Content-Type": "application/json" };
const PASSWORD = "Correct-Horse-7";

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
    apps: [{ okta_id: "0oa_portal", name: "portal", label: "Portal" }],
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

function authn(app: Hono<any>, username: string, password: string) {
  return app.request(`${base}/api/v1/authn`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ username, password }),
  });
}

const status = async (app: Hono<any>) => (await call(app, "GET", "/api/v1/users/00u_alice")).body.status;

async function lockAlice(app: Hono<any>, autoUnlockMinutes?: number) {
  await call(app, "POST", "/api/v1/policies", {
    type: "PASSWORD",
    name: "Strict",
    settings: {
      password: { lockout: { maxAttempts: 3, ...(autoUnlockMinutes === undefined ? {} : { autoUnlockMinutes }) } },
    },
  });
  for (let attempt = 0; attempt < 3; attempt += 1) {
    expect((await authn(app, "alice@example.com", "nope")).status).toBe(401);
  }
  expect(await status(app)).toBe("LOCKED_OUT");
}

afterEach(() => {
  vi.useRealTimers();
});

describe("Okta lockout auto-unlock", () => {
  it("unlocks a locked out user once the password policy's autoUnlockMinutes have passed", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const app = createTestApp();
    await lockAlice(app, 15);
    const lockedAt = Date.now();

    vi.setSystemTime(lockedAt + 14 * 60 * 1000);
    expect(await status(app)).toBe("LOCKED_OUT");
    expect((await authn(app, "alice@example.com", PASSWORD)).status).toBe(401);

    vi.setSystemTime(lockedAt + 15 * 60 * 1000 + 1000);
    const user = (await call(app, "GET", "/api/v1/users/00u_alice")).body;
    expect(user.status).toBe("ACTIVE");
    expect(Date.parse(user.statusChanged)).toBe(lockedAt + 15 * 60 * 1000);
    const signedIn = (await (await authn(app, "alice@example.com", PASSWORD)).json()) as any;
    expect(signedIn.status).toBe("SUCCESS");
  });

  it("starts the wrong password count over after an auto-unlock", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const app = createTestApp();
    await lockAlice(app, 5);
    vi.setSystemTime(Date.now() + 6 * 60 * 1000);
    expect((await authn(app, "alice@example.com", "nope")).status).toBe(401);
    expect(await status(app)).toBe("ACTIVE");
  });

  it("keeps the user locked out when autoUnlockMinutes is 0 or unset", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    for (const minutes of [0, undefined]) {
      const app = createTestApp();
      await lockAlice(app, minutes);
      vi.setSystemTime(Date.now() + 24 * 60 * 60 * 1000);
      expect(await status(app)).toBe("LOCKED_OUT");
    }
  });

  it("applies the minutes in force when the user was locked out", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const app = createTestApp();
    await lockAlice(app, 60);
    const policy = (await call(app, "GET", "/api/v1/policies?type=PASSWORD")).body.find(
      (p: any) => p.name === "Strict",
    );
    await call(app, "PUT", `/api/v1/policies/${policy.id}`, {
      ...policy,
      settings: { password: { lockout: { maxAttempts: 3, autoUnlockMinutes: 1 } } },
    });
    vi.setSystemTime(Date.now() + 2 * 60 * 1000);
    expect(await status(app)).toBe("LOCKED_OUT");
  });
});

describe("Okta policy mapping events", () => {
  it("records policy.mapping.create when an app sign-in policy is assigned to an app", async () => {
    const app = createTestApp();
    const policy = await call(app, "POST", "/api/v1/policies", { type: "ACCESS_POLICY", name: "Staff policy" });
    const mapped = await app.request(`${base}/api/v1/apps/0oa_portal/policies/${policy.body.id}`, {
      method: "PUT",
      headers: admin,
    });
    expect(mapped.status).toBe(204);

    const logs = (await call(app, "GET", "/api/v1/logs?limit=1000")).body as any[];
    const mappings = logs.filter((event) => event.eventType === "policy.mapping.create");
    expect(mappings).toHaveLength(1);
    expect(mappings[0]).toMatchObject({
      displayMessage: "Create policy mapping",
      outcome: { result: "SUCCESS", reason: null },
      severity: "INFO",
      legacyEventType: null,
      actor: { id: "00u_ada", type: "User", alternateId: "ada@example.com" },
      target: [
        {
          id: policy.body.id,
          type: "RuleSetEntity",
          alternateId: "unknown",
          displayName: "Staff policy",
          detailEntry: { policyType: "Okta:SignOn", previousPolicy: "false" },
        },
        { id: "0oa_portal", type: "AppInstance", alternateId: "Portal", displayName: "Portal", detailEntry: null },
      ],
    });
  });

  it("records nothing for a refused assignment", async () => {
    const app = createTestApp();
    const password = await call(app, "POST", "/api/v1/policies", { type: "PASSWORD", name: "Strict" });
    const refused = await app.request(`${base}/api/v1/apps/0oa_portal/policies/${password.body.id}`, {
      method: "PUT",
      headers: admin,
    });
    expect(refused.status).toBe(404);
    const logs = (await call(app, "GET", "/api/v1/logs?limit=1000")).body as any[];
    expect(logs.filter((event) => event.eventType === "policy.mapping.create")).toEqual([]);
  });
});
