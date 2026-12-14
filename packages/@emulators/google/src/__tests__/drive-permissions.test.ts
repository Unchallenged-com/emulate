import { describe, expect, it } from "vitest";
import { Hono, Store, WebhookDispatcher, authMiddleware, type AppEnv, type TokenMap } from "@emulators/core";
import { googlePlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const owner = "owner@example.com";
const colleague = "colleague@example.com";
const outsider = "outsider@other.test";
const folderMime = "application/vnd.google-apps.folder";

function fixture(strict = false) {
  const app = new Hono<AppEnv>();
  const store = new Store();
  const tokens: TokenMap = new Map([
    ["colleague", { login: colleague, id: 3, scopes: [] }],
    ["outsider", { login: outsider, id: 4, scopes: [] }],
  ]);
  const fallback = { login: owner, id: 2, scopes: [] };
  tokens.set("owner", fallback);
  app.use("*", authMiddleware(tokens, undefined, fallback));
  googlePlugin.register(app, store, new WebhookDispatcher(), base, tokens);
  googlePlugin.seed?.(store, base);
  seedFromConfig(store, base, {
    strict_scopes: strict,
    users: [
      { email: owner, name: "Olive Owner" },
      { email: colleague, name: "Cole League" },
      { email: outsider, name: "Otto Outsider" },
    ],
    oauth_clients: [{ client_id: "client", client_secret: "secret", redirect_uris: ["http://localhost/cb"] }],
    drive_items: [
      { id: "fld", user_email: owner, name: "Finance", mime_type: folderMime },
      { id: "pay", user_email: owner, name: "Payroll.csv", mime_type: "text/csv", parent_ids: ["fld"], data: "a,b" },
      { id: "notes", user_email: owner, name: "Notes", mime_type: "text/plain", data: "notes" },
    ],
  });

  async function call(token: string, path: string, method = "GET", body?: unknown) {
    const response = await app.request(`${base}/drive/v3${path}`, {
      method,
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const text = await response.text();
    let json: any = text;
    try {
      json = JSON.parse(text);
    } catch {
      // a downloaded file's content
    }
    return { status: response.status, body: json };
  }

  const share = (fileId: string, permission: Record<string, unknown>, query = "", token = "owner") =>
    call(token, `/files/${fileId}/permissions${query}`, "POST", permission);

  async function grant(scope: string) {
    const form = (path: string, fields: Record<string, string>) =>
      app.request(`${base}${path}`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams(fields).toString(),
      });
    const authorize = await form("/o/oauth2/v2/auth/callback", {
      email: owner,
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

  return { call, share, grant };
}

const listedIds = async (call: ReturnType<typeof fixture>["call"], token: string) =>
  ((await call(token, "/files")).body.files as Array<{ id: string }>).map((file) => file.id).sort();

describe("Drive permissions", () => {
  it("keeps an unshared file to its owner", async () => {
    const { call } = fixture();
    expect((await call("colleague", "/files/pay")).status).toBe(404);
    expect((await call("colleague", "/files/pay?alt=media")).status).toBe(404);
    expect((await call("colleague", "/files/pay", "PATCH", { name: "Mine" })).status).toBe(404);
    expect(await listedIds(call, "colleague")).toEqual([]);
    expect((await call("owner", "/files/pay")).body.shared).toBeUndefined();
  });

  it("shares a file with a user as reader, who can read it but not change it", async () => {
    const { call, share } = fixture();
    const created = await share("pay", { type: "user", role: "reader", emailAddress: colleague });
    expect(created.status).toBe(200);
    expect(created.body).toEqual({
      kind: "drive#permission",
      id: created.body.id,
      type: "user",
      role: "reader",
      emailAddress: colleague,
      displayName: "Cole League",
    });
    expect(created.body.id).toMatch(/^\d+$/);

    expect((await call("colleague", "/files/pay")).body).toMatchObject({ id: "pay", name: "Payroll.csv" });
    expect((await call("colleague", "/files/pay?alt=media")).body).toBe("a,b");
    expect(await listedIds(call, "colleague")).toEqual(["pay"]);
    expect((await call("owner", "/files/pay")).body.shared).toBe(true);

    const rename = await call("colleague", "/files/pay", "PATCH", { name: "Mine" });
    expect(rename.status).toBe(403);
    expect(rename.body.error).toMatchObject({
      code: 403,
      message: "The user does not have sufficient permissions for file pay.",
      errors: [{ reason: "insufficientFilePermissions", domain: "global" }],
    });
    const reshare = await share("pay", { type: "user", role: "reader", emailAddress: outsider }, "", "colleague");
    expect(reshare.status).toBe(403);
    expect(reshare.body.error.errors[0].reason).toBe("insufficientFilePermissions");
  });

  it("lists, gets, updates and deletes permissions, the owner's included in lists", async () => {
    const { call, share } = fixture();
    const reader = (await share("pay", { type: "user", role: "reader", emailAddress: colleague })).body;

    const listed = await call("owner", "/files/pay/permissions");
    expect(listed.status).toBe(200);
    expect(listed.body.kind).toBe("drive#permissionList");
    expect(listed.body.permissions).toEqual([
      expect.objectContaining({ kind: "drive#permission", type: "user", role: "owner", emailAddress: owner }),
      reader,
    ]);
    const ownerPermission = listed.body.permissions[0];
    expect((await call("owner", `/files/pay/permissions/${ownerPermission.id}`)).body).toEqual(ownerPermission);
    expect((await call("owner", `/files/pay/permissions/${reader.id}`)).body).toEqual(reader);

    const updated = await call("owner", `/files/pay/permissions/${reader.id}`, "PATCH", { role: "writer" });
    expect(updated.status).toBe(200);
    expect(updated.body).toEqual({ ...reader, role: "writer" });
    expect((await call("colleague", "/files/pay", "PATCH", { name: "Payroll 2026.csv" })).status).toBe(200);

    // The ID identifies the grantee: sharing again with the same user changes that permission.
    const again = await share("pay", { type: "user", role: "commenter", emailAddress: colleague });
    expect(again.body).toEqual({ ...reader, role: "commenter" });
    expect((await call("owner", "/files/pay/permissions")).body.permissions).toHaveLength(2);

    expect((await call("owner", `/files/pay/permissions/${reader.id}`, "DELETE")).status).toBe(204);
    expect((await call("colleague", "/files/pay")).status).toBe(404);
    expect((await call("owner", `/files/pay/permissions/${reader.id}`)).status).toBe(404);
    expect((await call("owner", "/files/pay")).body.shared).toBeUndefined();
  });

  it("lets a writer share the file further", async () => {
    const { call, share } = fixture();
    await share("pay", { type: "user", role: "writer", emailAddress: colleague });
    const shared = await share("pay", { type: "user", role: "reader", emailAddress: outsider }, "", "colleague");
    expect(shared.status).toBe(200);
    expect((await call("outsider", "/files/pay")).status).toBe(200);
  });

  it("gives a folder's permissions to the items in it", async () => {
    const { call, share } = fixture();
    await share("fld", { type: "user", role: "reader", emailAddress: colleague });
    expect((await call("colleague", "/files/pay?alt=media")).body).toBe("a,b");
    expect((await call("colleague", "/files?q='fld' in parents")).body.files.map((f: { id: string }) => f.id)).toEqual([
      "pay",
    ]);
    expect((await call("colleague", "/files/notes")).status).toBe(404);
    expect((await call("owner", "/files/pay/permissions")).body.permissions).toHaveLength(1);
  });

  it("opens a file to the owner's domain, or to anyone with the link, without listing it", async () => {
    const { call, share } = fixture();
    const domain = await share("notes", { type: "domain", role: "reader", domain: "example.com" });
    expect(domain.body).toEqual({
      kind: "drive#permission",
      id: domain.body.id,
      type: "domain",
      role: "reader",
      domain: "example.com",
      displayName: "example.com",
      allowFileDiscovery: false,
    });
    expect((await call("colleague", "/files/notes")).status).toBe(200);
    expect((await call("outsider", "/files/notes")).status).toBe(404);

    const anyone = await share("notes", { type: "anyone", role: "reader", allowFileDiscovery: true });
    expect(anyone.body).toEqual({
      kind: "drive#permission",
      id: anyone.body.id,
      type: "anyone",
      role: "reader",
      allowFileDiscovery: true,
    });
    expect((await call("outsider", "/files/notes?alt=media")).body).toBe("notes");
    expect(await listedIds(call, "outsider")).toEqual([]);
    expect(await listedIds(call, "colleague")).toEqual([]);
  });

  it("refuses malformed permissions and the options Drive refuses", async () => {
    const { call, share } = fixture();
    for (const permission of [
      { type: "user", emailAddress: colleague },
      { role: "reader", emailAddress: colleague },
      { type: "user", role: "reader" },
      { type: "domain", role: "reader" },
      { type: "robot", role: "reader" },
      { type: "user", role: "boss", emailAddress: colleague },
    ]) {
      const response = await share("pay", permission);
      expect(response.status, JSON.stringify(permission)).toBe(400);
    }

    const notification = await share("pay", { type: "anyone", role: "reader" }, "?sendNotificationEmail=false");
    expect(notification.status).toBe(403);
    expect(notification.body.error).toMatchObject({
      message:
        "The sendNotificationEmail parameter is only applicable for permissions of type 'user' or 'group', and must not be disabled for ownership transfers.",
      errors: [{ reason: "sendNotificationEmail" }],
    });
    const message = await share(
      "pay",
      { type: "user", role: "reader", emailAddress: colleague },
      "?sendNotificationEmail=false&emailMessage=hi",
    );
    expect(message.status).toBe(403);
    expect(message.body.error.errors[0].reason).toBe("emailMessage");

    expect((await share("nope", { type: "user", role: "reader", emailAddress: colleague })).status).toBe(404);
    expect((await call("owner", "/files/pay/permissions/123")).status).toBe(404);
    expect((await call("colleague", "/files/pay/permissions")).status).toBe(404);
    expect((await call("owner", "/files/pay/permissions")).body.permissions).toHaveLength(1);
  });

  it("keeps the owner's permission", async () => {
    const { call } = fixture();
    const [ownerPermission] = (await call("owner", "/files/pay/permissions")).body.permissions;
    expect((await call("owner", `/files/pay/permissions/${ownerPermission.id}`, "DELETE")).status).toBe(403);
    expect(
      (await call("owner", `/files/pay/permissions/${ownerPermission.id}`, "PATCH", { role: "reader" })).status,
    ).toBe(403);
    expect((await call("owner", "/files/pay")).status).toBe(200);
  });

  it("requires a Drive write scope to change permissions in strict mode", async () => {
    const { call, grant } = fixture(true);
    const readonly = await grant("https://www.googleapis.com/auth/drive.readonly");
    const full = await grant("https://www.googleapis.com/auth/drive");
    const permission = { type: "user", role: "reader", emailAddress: colleague };
    expect((await call(readonly, "/files/pay/permissions")).status).toBe(200);
    expect((await call(readonly, "/files/pay/permissions", "POST", permission)).status).toBe(403);
    const created = await call(full, "/files/pay/permissions", "POST", permission);
    expect(created.status).toBe(200);
    expect((await call(readonly, `/files/pay/permissions/${created.body.id}`)).status).toBe(200);
    expect((await call(readonly, `/files/pay/permissions/${created.body.id}`, "DELETE")).status).toBe(403);
    expect((await call(full, `/files/pay/permissions/${created.body.id}`, "DELETE")).status).toBe(204);
  });
});
