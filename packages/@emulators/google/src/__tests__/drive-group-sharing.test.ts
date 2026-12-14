import { describe, expect, it } from "vitest";
import { Hono, Store, WebhookDispatcher, authMiddleware, type AppEnv, type TokenMap } from "@emulators/core";
import { googlePlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const owner = "owner@example.com";
const nurse = "nurse@example.com";
const doctor = "doctor@example.com";
const guest = "guest@gmail.com";
const visitor = "visitor@gmail.com";
const folderMime = "application/vnd.google-apps.folder";

function fixture() {
  const app = new Hono<AppEnv>();
  const store = new Store();
  const tokens: TokenMap = new Map([
    ["nurse", { login: nurse, id: 3, scopes: [] }],
    ["doctor", { login: doctor, id: 4, scopes: [] }],
    ["guest", { login: guest, id: 5, scopes: [] }],
    ["visitor", { login: visitor, id: 6, scopes: [] }],
  ]);
  const fallback = { login: owner, id: 2, scopes: [] };
  tokens.set("owner", fallback);
  app.use("*", authMiddleware(tokens, undefined, fallback));
  googlePlugin.register(app, store, new WebhookDispatcher(), base, tokens);
  googlePlugin.seed?.(store, base);
  seedFromConfig(store, base, {
    users: [
      { email: owner, name: "Olive Owner" },
      { email: nurse, name: "Nina Nurse" },
      { email: doctor, name: "Dan Doctor" },
    ],
    drive_items: [
      { id: "fld", user_email: owner, name: "Ward", mime_type: folderMime },
      { id: "chart", user_email: owner, name: "Chart.txt", mime_type: "text/plain", parent_ids: ["fld"], data: "c" },
      { id: "notes", user_email: owner, name: "Notes", mime_type: "text/plain", data: "notes" },
    ],
  });

  async function call(token: string, path: string, method = "GET", body?: unknown) {
    const response = await app.request(`${base}${path}`, {
      method,
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const text = await response.text();
    let json: any = text;
    try {
      json = JSON.parse(text);
    } catch {
      // a downloaded file's content, or an empty body
    }
    return { status: response.status, body: json };
  }

  const drive = (token: string, path: string, method = "GET", body?: unknown) =>
    call(token, `/drive/v3${path}`, method, body);
  const share = (fileId: string, permission: Record<string, unknown>, token = "owner") =>
    drive(token, `/files/${fileId}/permissions`, "POST", permission);
  const group = (email: string, name: string) => call("owner", "/admin/directory/v1/groups", "POST", { email, name });
  const addMember = (groupEmail: string, email: string) =>
    call("owner", `/admin/directory/v1/groups/${groupEmail}/members`, "POST", { email });
  const removeMember = (groupEmail: string, email: string) =>
    call("owner", `/admin/directory/v1/groups/${groupEmail}/members/${email}`, "DELETE");

  return { drive, share, group, addMember, removeMember };
}

describe("Drive sharing with groups", () => {
  it("gives a group's members the group's role on the file", async () => {
    const { drive, share, group, addMember } = fixture();
    await group("nurses@example.com", "Nurses");
    await addMember("nurses@example.com", nurse);

    const created = await share("notes", { type: "group", role: "reader", emailAddress: "nurses@example.com" });
    expect(created.status).toBe(200);
    expect(created.body).toEqual({
      kind: "drive#permission",
      id: created.body.id,
      type: "group",
      role: "reader",
      emailAddress: "nurses@example.com",
      displayName: "Nurses",
    });

    expect((await drive("nurse", "/files/notes")).body).toMatchObject({ id: "notes", name: "Notes" });
    expect((await drive("doctor", "/files/notes")).status).toBe(404);
    const rename = await drive("nurse", "/files/notes", "PATCH", { name: "Mine" });
    expect(rename.status).toBe(403);
    expect(rename.body.error.errors[0].reason).toBe("insufficientFilePermissions");
  });

  it("lets a writer group's members edit and share the file", async () => {
    const { drive, share, group, addMember } = fixture();
    await group("nurses@example.com", "Nurses");
    await addMember("nurses@example.com", nurse);
    await share("notes", { type: "group", role: "writer", emailAddress: "nurses@example.com" });

    expect((await drive("nurse", "/files/notes", "PATCH", { name: "Shift notes" })).status).toBe(200);
    expect((await share("notes", { type: "user", role: "reader", emailAddress: doctor }, "nurse")).status).toBe(200);
    expect((await drive("doctor", "/files/notes")).status).toBe(200);
  });

  it("follows the group's membership as it changes", async () => {
    const { drive, share, group, addMember, removeMember } = fixture();
    await group("nurses@example.com", "Nurses");
    await share("notes", { type: "group", role: "reader", emailAddress: "nurses@example.com" });
    expect((await drive("nurse", "/files/notes")).status).toBe(404);

    await addMember("nurses@example.com", nurse);
    expect((await drive("nurse", "/files/notes")).status).toBe(200);

    expect((await removeMember("nurses@example.com", nurse)).status).toBe(200);
    expect((await drive("nurse", "/files/notes")).status).toBe(404);
  });

  it("gives a folder shared with a group to its members, with the items in it", async () => {
    const { drive, share, group, addMember } = fixture();
    await group("nurses@example.com", "Nurses");
    await addMember("nurses@example.com", nurse);
    await share("fld", { type: "group", role: "reader", emailAddress: "nurses@example.com" });

    expect((await drive("nurse", "/files/chart?alt=media")).body).toBe("c");
    expect((await drive("nurse", "/files/notes")).status).toBe(404);
  });

  it("reaches nested groups' members, but not external members of a nested group", async () => {
    const { drive, share, group, addMember } = fixture();
    await group("staff@example.com", "Staff");
    await group("doctors@example.com", "Doctors");
    await addMember("staff@example.com", "doctors@example.com");
    await addMember("doctors@example.com", doctor);
    await addMember("doctors@example.com", visitor);
    await addMember("staff@example.com", guest);
    await share("notes", { type: "group", role: "reader", emailAddress: "staff@example.com" });

    expect((await drive("doctor", "/files/notes")).status).toBe(200);
    expect((await drive("guest", "/files/notes")).status).toBe(200);
    expect((await drive("visitor", "/files/notes")).status).toBe(404);
    expect((await drive("nurse", "/files/notes")).status).toBe(404);
  });

  it("gives nothing through a group the account does not have", async () => {
    const { drive, share } = fixture();
    const created = await share("notes", { type: "group", role: "reader", emailAddress: "ghosts@example.com" });
    expect(created.status).toBe(200);
    expect(created.body.displayName).toBeUndefined();
    expect((await drive("nurse", "/files/notes")).status).toBe(404);
  });
});
