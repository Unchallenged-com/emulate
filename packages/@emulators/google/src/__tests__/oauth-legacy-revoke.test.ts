import { describe, expect, it } from "vitest";
import { Hono, Store, WebhookDispatcher, authMiddleware, type AppEnv, type TokenMap } from "@emulators/core";
import { googlePlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const client = { client_id: "google-client", client_secret: "google-secret" };
const redirectUri = "http://localhost/callback";
const email = "alice@example.com";

function fixture(strict: boolean) {
  const app = new Hono<AppEnv>();
  const store = new Store();
  const tokens: TokenMap = new Map();
  const fallback = { login: email, id: 2, scopes: [] };
  app.use("*", authMiddleware(tokens, undefined, fallback));
  googlePlugin.register(app, store, new WebhookDispatcher(), base, tokens);
  googlePlugin.seed?.(store, base);
  seedFromConfig(store, base, {
    strict_scopes: strict,
    users: [{ email, name: "Alice Example" }],
    oauth_clients: [{ ...client, redirect_uris: [redirectUri] }],
  });

  function form(path: string, body: Record<string, string>) {
    return app.request(`${base}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(body).toString(),
    });
  }

  async function grant() {
    const authorize = await form("/o/oauth2/v2/auth/callback", {
      email,
      redirect_uri: redirectUri,
      scope: "openid email",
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
  const userinfo = (token: string) =>
    app.request(`${base}/oauth2/v2/userinfo`, { headers: { Authorization: `Bearer ${token}` } });
  const legacy = (method: string, query: string, body?: { type: string; text: string }) =>
    app.request(`${base}/o/oauth2/revoke${query}`, {
      method,
      ...(body ? { headers: { "Content-Type": body.type }, body: body.text } : {}),
    });
  return { app, form, grant, refresh, userinfo, legacy };
}

const query = (token: string) => `?token=${encodeURIComponent(token)}`;

describe("Google legacy revocation endpoint", () => {
  it("revokes a refresh token sent with GET in the query string, as clients of the legacy endpoint do", async () => {
    const { grant, refresh, legacy } = fixture(false);
    const issued = await grant();
    expect((await refresh(issued.refresh_token)).status).toBe(200);

    const revoked = await legacy("GET", query(issued.refresh_token));
    expect(revoked.status).toBe(200);

    const after = await refresh(issued.refresh_token);
    expect(after.status).toBe(400);
    expect(await after.json()).toMatchObject({ error: "invalid_grant" });
  });

  it.each([
    ["GET with a query token", "GET", true, undefined],
    ["POST with a query token", "POST", true, undefined],
    ["POST with a form body", "POST", false, "application/x-www-form-urlencoded"],
    ["POST with a JSON body", "POST", false, "application/json"],
  ])("in strict mode, %s revokes an access token and its refresh token", async (_name, method, inQuery, type) => {
    const { grant, refresh, userinfo, legacy } = fixture(true);
    const issued = await grant();
    expect((await userinfo(issued.access_token)).status).toBe(200);

    const token = issued.access_token;
    const body =
      type === "application/json"
        ? { type, text: JSON.stringify({ token }) }
        : type
          ? { type, text: new URLSearchParams({ token }).toString() }
          : undefined;
    const revoked = await legacy(method, inQuery ? query(token) : "", body);
    expect(revoked.status).toBe(200);

    expect((await userinfo(issued.access_token)).status).toBe(401);
    expect((await refresh(issued.refresh_token)).status).toBe(400);
  });

  it("answers unknown and missing tokens as the current revocation endpoint does", async () => {
    const { form, legacy } = fixture(true);
    for (const token of ["unknown", ""]) {
      const current = await form("/oauth2/revoke", { token });
      for (const method of ["GET", "POST"]) {
        const answer = await legacy(method, query(token));
        expect(answer.status).toBe(current.status);
        expect(await answer.text()).toBe(await current.clone().text());
      }
    }
  });

  it("keeps the current revocation endpoint POST only", async () => {
    const { grant, refresh, app } = fixture(false);
    const issued = await grant();
    const get = await app.request(`${base}/oauth2/revoke${query(issued.refresh_token)}`);
    expect(get.status).toBe(404);
    expect((await refresh(issued.refresh_token)).status).toBe(200);
  });
});
