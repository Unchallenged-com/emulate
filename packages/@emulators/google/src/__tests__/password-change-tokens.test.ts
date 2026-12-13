import { describe, expect, it } from "vitest";
import { Hono, Store, WebhookDispatcher, authMiddleware, type AppEnv, type TokenMap } from "@emulators/core";
import { googlePlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const directory = "/admin/directory/v1";
const scope = (name: string) => `https://www.googleapis.com/auth/${name}`;
const client = { client_id: "password-client", client_secret: "password-secret" };
const redirectUri = "http://127.0.0.1:8080/";
const admin = "admin@example.com";
const staff = "staff@example.com";
const colleague = "colleague@example.com";

function fixture() {
  const app = new Hono<AppEnv>();
  const store = new Store();
  const tokens: TokenMap = new Map();
  app.use("*", authMiddleware(tokens, undefined, { login: admin, id: 1, scopes: [] }));
  googlePlugin.register(app, store, new WebhookDispatcher(), base, tokens);
  googlePlugin.seed?.(store, base);
  seedFromConfig(store, base, {
    users: [
      { email: admin, name: "Ada Admin", is_admin: true },
      { email: staff, name: "Sam Staff" },
      { email: colleague, name: "Cleo Colleague" },
    ],
    oauth_clients: [{ ...client, redirect_uris: [redirectUri] }],
  });

  const form = (path: string, body: Record<string, string>) =>
    app.request(`${base}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(body).toString(),
    });

  async function grant(email: string, scopes: string[]) {
    const authorize = await form("/o/oauth2/v2/auth/callback", {
      email,
      redirect_uri: redirectUri,
      scope: scopes.join(" "),
      client_id: client.client_id,
    });
    const code = new URL(authorize.headers.get("Location")!).searchParams.get("code")!;
    const exchange = await form("/oauth2/token", {
      ...client,
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
    });
    expect(exchange.status).toBe(200);
    return (await exchange.json()) as { access_token: string; refresh_token: string };
  }

  const refresh = (token: string) =>
    form("/oauth2/token", { ...client, grant_type: "refresh_token", refresh_token: token });

  async function updateUser(email: string, body: Record<string, unknown>, method = "PATCH") {
    const auth = (await grant(admin, [scope("admin.directory.user")])).access_token;
    return app.request(`${base}${directory}/users/${email}`, {
      method,
      headers: { Authorization: `Bearer ${auth}`, "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  }

  return { grant, refresh, updateUser };
}

const gmailScopeSets = [
  ["https://mail.google.com/"],
  [scope("gmail.readonly")],
  ["openid", "email", scope("gmail.send")],
];

describe("Google refresh tokens after a password change", () => {
  it.each(["PATCH", "PUT"])("ends the user's refresh tokens with Gmail scopes (%s)", async (method) => {
    const { grant, refresh, updateUser } = fixture();
    const issued = await Promise.all(gmailScopeSets.map((scopes) => grant(staff, scopes)));

    expect((await updateUser(staff, { password: "a new password" }, method)).status).toBe(200);

    for (const { refresh_token } of issued) {
      const response = await refresh(refresh_token);
      expect(response.status).toBe(400);
      expect(await response.json()).toMatchObject({ error: "invalid_grant" });
    }
  });

  it("keeps the user's refresh tokens without Gmail scopes", async () => {
    const { grant, refresh, updateUser } = fixture();
    const drive = await grant(staff, ["openid", "email", scope("drive")]);
    await updateUser(staff, { password: "a new password" });
    expect((await refresh(drive.refresh_token)).status).toBe(200);
  });

  it("keeps other users' refresh tokens", async () => {
    const { grant, refresh, updateUser } = fixture();
    const other = await grant(colleague, ["https://mail.google.com/"]);
    await updateUser(staff, { password: "a new password" });
    expect((await refresh(other.refresh_token)).status).toBe(200);
  });

  it("keeps the refresh tokens when the update changes no password", async () => {
    const { grant, refresh, updateUser } = fixture();
    const issued = await grant(staff, ["https://mail.google.com/"]);
    await updateUser(staff, { name: { givenName: "Samuel", familyName: "Staff" }, changePasswordAtNextLogin: true });
    expect((await updateUser(staff, { password: "short" })).status).toBe(400);
    expect((await refresh(issued.refresh_token)).status).toBe(200);
  });
});
