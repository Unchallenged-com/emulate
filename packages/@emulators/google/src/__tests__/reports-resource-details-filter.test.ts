import { describe, expect, it } from "vitest";
import { Hono, Store, WebhookDispatcher, authMiddleware, type AppEnv, type TokenMap } from "@emulators/core";
import { googlePlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const reports = "/admin/reports/v1/activity/users/all/applications";
const admin = "admin@example.com";
const staff = "staff@example.com";
const scopes = ["admin.directory.user", "admin.reports.audit.readonly"]
  .map((name) => `https://www.googleapis.com/auth/${name}`)
  .join(" ");
const client = { client_id: "it-console", client_secret: "it-secret", redirect: "http://127.0.0.1:8080/" };

type Resource = { id: string; title: string; type: string };
type Report = {
  items?: Array<{ actor: { email: string }; resourceDetails?: Resource[]; events: Array<{ name: string }> }>;
};

async function fixture() {
  const app = new Hono<AppEnv>();
  const store = new Store();
  const tokens: TokenMap = new Map();
  app.use("*", authMiddleware(tokens, undefined, { login: admin, id: 1, scopes: [] }));
  googlePlugin.register(app, store, new WebhookDispatcher(), base, tokens);
  googlePlugin.seed?.(store, base);
  seedFromConfig(store, base, {
    strict_scopes: true,
    customer_id: "C0example",
    users: [
      { email: admin, name: "Ada Admin", is_admin: true },
      { email: staff, name: "Sam Staff" },
    ],
    oauth_clients: [
      {
        client_id: client.client_id,
        client_secret: client.client_secret,
        name: "IT console",
        redirect_uris: [client.redirect],
      },
    ],
  });

  const form = (path: string, fields: Record<string, string>) =>
    app.request(path, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(fields),
    });
  // Each sign-in records a login_success naming the user in resourceDetails.
  async function signIn(email: string) {
    const authorize = await form("/o/oauth2/v2/auth/callback", {
      email,
      redirect_uri: client.redirect,
      scope: scopes,
      client_id: client.client_id,
    });
    const code = new URL(authorize.headers.get("Location")!).searchParams.get("code")!;
    const exchange = await form("/oauth2/token", {
      client_id: client.client_id,
      client_secret: client.client_secret,
      grant_type: "authorization_code",
      code,
      redirect_uri: client.redirect,
    });
    return ((await exchange.json()) as { access_token: string }).access_token;
  }
  const token = await signIn(admin);
  await signIn(staff);
  const request = (path: string, method = "GET", body?: unknown) =>
    app.request(path, {
      method,
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
  const filtered = (application: string, filter: string) =>
    request(`${reports}/${application}?resourceDetailsFilter=${encodeURIComponent(filter)}`);
  async function list(application: string, filter: string) {
    const response = await filtered(application, filter);
    expect(response.status).toBe(200);
    return (await response.json()) as Report;
  }
  const logins = (await (await request(`${reports}/login`)).json()) as Report;
  const resourceOf = (email: string) => logins.items!.find((a) => a.actor.email === email)!.resourceDetails![0];
  return { request, filtered, list, resourceOf };
}

const actors = (report: Report) => (report.items ?? []).map((activity) => activity.actor.email);

describe("Google Reports API resourceDetailsFilter", () => {
  it("lists only the activities with a resource whose field equals the value", async () => {
    const { list, resourceOf } = await fixture();
    expect(actors(await list("login", `resourceDetails.id = "${resourceOf(staff).id}"`))).toEqual([staff]);
    expect(actors(await list("login", `resourceDetails.title = "${admin}"`))).toEqual([admin]);
    expect((await list("login", 'resourceDetails.title = "nobody@example.com"')).items).toBeUndefined();
  });

  it("accepts the URL-encoded form Google shows, without spaces around the operator", async () => {
    const { request, resourceOf } = await fixture();
    const id = resourceOf(admin).id;
    const response = await request(`${reports}/login?resourceDetailsFilter=resourceDetails.id=%22${id}%22`);
    expect(response.status).toBe(200);
    expect(actors((await response.json()) as Report)).toEqual([admin]);
  });

  it("joins conditions with AND, on the same resource, with = and !=", async () => {
    const { list, resourceOf } = await fixture();
    expect(
      actors(await list("login", `resourceDetails.type = "USER" AND resourceDetails.title != "${admin}"`)),
    ).toEqual([staff]);
    const mismatched = `resourceDetails.id = "${resourceOf(admin).id}" AND resourceDetails.title = "${staff}"`;
    expect((await list("login", mismatched)).items).toBeUndefined();
  });

  it("traverses inner fields with . and checks repeated fields with :", async () => {
    const { list } = await fixture();
    const both = await list("login", 'resourceDetails.ownerDetails.ownerType = "CUSTOMER"');
    expect(actors(both).sort()).toEqual([admin, staff]);
    const owned = await list("login", 'resourceDetails.ownerDetails.ownerIdentity.customerIdentity.id: "0example"');
    expect(actors(owned).sort()).toEqual([admin, staff]);
    expect((await list("login", 'resourceDetails.appliedLabels.id = "label"')).items).toBeUndefined();
  });

  it("leaves out activities without resource details", async () => {
    const { list } = await fixture();
    expect((await list("token", 'resourceDetails.type != "USER"')).items).toBeUndefined();
  });

  it("refuses more than 5 fields and expressions outside the documented grammar", async () => {
    const { filtered } = await fixture();
    const six = Array.from({ length: 6 }, () => 'resourceDetails.type = "USER"').join(" AND ");
    const five = Array.from({ length: 5 }, () => 'resourceDetails.type = "USER"').join(" AND ");
    expect((await filtered("login", five)).status).toBe(200);
    for (const filter of [
      six,
      "resourceDetails.type = USER",
      'type = "USER"',
      'resourceDetails.type = "USER" OR resourceDetails.type = "GROUP"',
      'resourceDetails.type > "USER"',
      "",
    ]) {
      const response = await filtered("login", filter);
      expect(response.status, filter).toBe(400);
      expect(((await response.json()) as { error: { message: string } }).error.message).toBe(
        "Invalid Input: resourceDetailsFilter",
      );
    }
  });

  it("keeps the filters it does not model refused", async () => {
    const { request } = await fixture();
    const response = await request(`${reports}/login?networkInfoFilter=${encodeURIComponent('regionCode="FR"')}`);
    expect(response.status).toBe(400);
  });
});
