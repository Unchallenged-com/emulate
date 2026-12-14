import { describe, expect, it } from "vitest";
import {
  Hono,
  Store,
  WebhookDispatcher,
  authMiddleware,
  setClientAddress,
  type AppEnv,
  type TokenMap,
} from "@emulators/core";
import { googlePlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const driveReport = "/admin/reports/v1/activity/users/all/applications/drive";
const admin = "admin@example.com";
const staff = "staff@example.com";
const colleague = "colleague@example.com";
const partner = "partner@elsewhere.test";
const staffIp = "198.51.100.8";
const auditScope = "https://www.googleapis.com/auth/admin.reports.audit.readonly";
const driveScope = "https://www.googleapis.com/auth/drive";
const client = {
  client_id: "drive-app",
  client_secret: "drive-secret",
  redirect: "https://drive.example.net/callback",
};

type Parameter = { name: string; value?: string; boolValue?: boolean; multiValue?: string[] };
type Activity = {
  actor: Record<string, unknown>;
  ipAddress?: string;
  events: Array<{ type: string; name: string; parameters: Parameter[] }>;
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
    users: [
      { email: admin, name: "Ada Admin", is_admin: true },
      { email: staff, name: "Sam Staff" },
      { email: colleague, name: "Cole League" },
    ],
    oauth_clients: [{ ...client, name: "Drive app", redirect_uris: [client.redirect] }],
  });

  const send = (path: string, init: RequestInit = {}, token?: string, contentType = "application/json") => {
    const request = new Request(`${base}${path}`, {
      ...init,
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), "Content-Type": contentType },
    });
    setClientAddress(request, staffIp);
    return app.fetch(request);
  };
  async function grant(email: string, scope: string) {
    const form = "application/x-www-form-urlencoded";
    const authorize = await send(
      "/o/oauth2/v2/auth/callback",
      {
        method: "POST",
        body: new URLSearchParams({ email, redirect_uri: client.redirect, scope, client_id: client.client_id }),
      },
      undefined,
      form,
    );
    const code = new URL(authorize.headers.get("Location")!).searchParams.get("code")!;
    const exchange = await send(
      "/oauth2/token",
      {
        method: "POST",
        body: new URLSearchParams({
          client_id: client.client_id,
          client_secret: client.client_secret,
          grant_type: "authorization_code",
          code,
          redirect_uri: client.redirect,
        }),
      },
      undefined,
      form,
    );
    return ((await exchange.json()) as { access_token: string }).access_token;
  }
  const staffToken = await grant(staff, driveScope);
  const adminToken = await grant(admin, auditScope);
  const drive = (path: string, method = "GET", body?: unknown) =>
    send(path, { method, ...(body ? { body: JSON.stringify(body) } : {}) }, staffToken);
  const upload = (name: string, content: string) => {
    const boundary = "b1";
    const body = [
      `--${boundary}`,
      "Content-Type: application/json; charset=UTF-8",
      "",
      JSON.stringify({ name }),
      `--${boundary}`,
      "Content-Type: application/pdf",
      "",
      content,
      `--${boundary}--`,
      "",
    ].join("\r\n");
    return send(
      "/upload/drive/v3/files?uploadType=multipart",
      { method: "POST", body },
      staffToken,
      `multipart/related; boundary=${boundary}`,
    );
  };

  /** The Drive activities, oldest first. */
  async function report(query = ""): Promise<Activity[]> {
    const response = await send(`${driveReport}${query}`, {}, adminToken);
    expect(response.status).toBe(200);
    return (((await response.json()) as { items?: Activity[] }).items ?? []).reverse();
  }
  const share = (fileId: string, permission: Record<string, unknown>) =>
    drive(`/drive/v3/files/${fileId}/permissions`, "POST", permission);
  return { drive, upload, share, report };
}

const event = (activity: Activity, name: string) => activity.events.find((e) => e.name === name)!;
const param = (activity: Activity, eventName: string, name: string) => {
  const parameter = event(activity, eventName).parameters.find((p) => p.name === name);
  return parameter?.multiValue ?? parameter?.value ?? parameter?.boolValue;
};

async function sharedFile(drive: (path: string, method?: string, body?: unknown) => Promise<Response>) {
  const response = await drive("/drive/v3/files", "POST", { name: "Payroll", mimeType: "text/csv" });
  return ((await response.json()) as { id: string }).id;
}

describe("Google Reports API Drive sharing events", () => {
  it("records sharing with a user as change_user_access, in the order of a recorded activity", async () => {
    const { drive, share, report } = await fixture();
    const id = await sharedFile(drive);
    expect((await share(id, { type: "user", role: "reader", emailAddress: colleague })).status).toBe(200);

    const activity = (await report()).at(-1)!;
    expect(activity.actor).toEqual({ email: staff, profileId: expect.any(String) });
    expect(activity.ipAddress).toBe(staffIp);
    expect(activity.events.map((e) => [e.type, e.name])).toEqual([
      ["access", "edit"],
      ["acl_change", "change_user_access"],
    ]);
    expect(event(activity, "edit").parameters).toEqual([
      { name: "primary_event", boolValue: false },
      { name: "billable", boolValue: true },
      { name: "owner_is_shared_drive", boolValue: false },
      { name: "owner", value: staff },
      { name: "doc_id", value: id },
      { name: "doc_type", value: "unknown" },
      { name: "is_encrypted", boolValue: false },
      { name: "doc_title", value: "Payroll" },
      { name: "visibility", value: "shared_internally" },
      { name: "actor_is_collaborator_account", boolValue: false },
      { name: "owner_is_team_drive", boolValue: false },
    ]);
    expect(event(activity, "change_user_access").parameters).toEqual([
      { name: "primary_event", boolValue: true },
      { name: "billable", boolValue: true },
      { name: "visibility_change", value: "none" },
      { name: "target_user", value: colleague },
      { name: "old_value", multiValue: ["none"] },
      { name: "new_value", multiValue: ["can_view"] },
      { name: "old_visibility", value: "private" },
      { name: "owner_is_shared_drive", boolValue: false },
      { name: "owner", value: staff },
      { name: "doc_id", value: id },
      { name: "doc_type", value: "unknown" },
      { name: "is_encrypted", boolValue: false },
      { name: "doc_title", value: "Payroll" },
      { name: "visibility", value: "shared_internally" },
      { name: "actor_is_collaborator_account", boolValue: false },
      { name: "owner_is_team_drive", boolValue: false },
    ]);
    expect((event(activity, "change_user_access") as { resourceIds?: string[] }).resourceIds).toEqual([id]);
  });

  it("records role changes and removals, and when the file's visibility crosses the domain", async () => {
    const { drive, share, report } = await fixture();
    const id = await sharedFile(drive);
    await share(id, { type: "user", role: "reader", emailAddress: colleague });
    const external = (await (await share(id, { type: "user", role: "writer", emailAddress: partner })).json()) as {
      id: string;
    };
    const internal = (await (await drive(`/drive/v3/files/${id}/permissions`)).json()) as {
      permissions: Array<{ id: string; emailAddress: string }>;
    };
    const colleagueId = internal.permissions.find((p) => p.emailAddress === colleague)!.id;
    await drive(`/drive/v3/files/${id}/permissions/${colleagueId}`, "PATCH", { role: "commenter" });
    await drive(`/drive/v3/files/${id}/permissions/${external.id}`, "DELETE");

    const changes = (await report()).filter((a) => a.events.some((e) => e.name === "change_user_access"));
    const summary = (a: Activity) =>
      ["target_user", "old_value", "new_value", "old_visibility", "visibility", "visibility_change"].map((name) =>
        param(a, "change_user_access", name),
      );
    expect(changes.map(summary)).toEqual([
      [colleague, ["none"], ["can_view"], "private", "shared_internally", "none"],
      [partner, ["none"], ["can_edit"], "shared_internally", "shared_externally", "external"],
      [colleague, ["can_view"], ["can_comment"], "shared_externally", "shared_externally", "none"],
      [partner, ["can_edit"], ["none"], "shared_externally", "shared_internally", "internal"],
    ]);
  });

  it("records link sharing as change_document_visibility and change_document_access_scope", async () => {
    const { drive, share, report } = await fixture();
    const id = await sharedFile(drive);
    await share(id, { type: "anyone", role: "reader" });
    await share(id, { type: "domain", role: "commenter", domain: "example.com", allowFileDiscovery: true });

    const [anyone, domain] = (await report()).filter((a) => a.events.some((e) => e.type === "acl_change"));
    expect(anyone.events.map((e) => e.name)).toEqual([
      "edit",
      "change_document_visibility",
      "change_document_access_scope",
    ]);
    const summary = (a: Activity, name: string) =>
      ["target_domain", "old_value", "new_value", "old_visibility", "visibility", "visibility_change"].map((p) =>
        param(a, name, p),
      );
    expect(summary(anyone, "change_document_visibility")).toEqual([
      "all",
      ["private"],
      ["people_with_link"],
      "private",
      "people_with_link",
      "external",
    ]);
    expect(summary(anyone, "change_document_access_scope")).toEqual([
      "all",
      ["none"],
      ["can_view"],
      "private",
      "people_with_link",
      "external",
    ]);
    expect(summary(domain, "change_document_visibility")).toEqual([
      "example.com",
      ["private"],
      ["public_in_the_domain"],
      "people_with_link",
      "people_with_link",
      "none",
    ]);
    expect(summary(domain, "change_document_access_scope")).toEqual([
      "example.com",
      ["none"],
      ["can_comment"],
      "people_with_link",
      "people_with_link",
      "none",
    ]);
  });

  it("gives later events the file's visibility and records nothing for a refused share", async () => {
    const { drive, share, report } = await fixture();
    const id = await sharedFile(drive);
    await share(id, { type: "user", role: "reader", emailAddress: partner });
    await drive(`/drive/v3/files/${id}`, "PATCH", { name: "Payroll 2026" });
    const before = (await report()).length;
    expect((await share(id, { type: "user", role: "owner", emailAddress: colleague })).status).toBe(400);
    expect((await share(id, { type: "user", emailAddress: colleague })).status).toBe(400);

    const activities = await report();
    expect(activities).toHaveLength(before);
    expect(param(activities.at(-1)!, "rename", "visibility")).toBe("shared_externally");
  });
});
