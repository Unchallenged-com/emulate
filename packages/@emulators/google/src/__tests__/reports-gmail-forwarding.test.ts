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
const reports = "/admin/reports/v1/activity/users/all/applications";
const admin = "admin@example.com";
const staff = "staff@example.com";
const colleague = "colleague@example.com";
const outside = "drop@elsewhere.test";
const staffIp = "198.51.100.7";
const auditScope = "https://www.googleapis.com/auth/admin.reports.audit.readonly";
const staffScopes = [
  "https://mail.google.com/",
  "https://www.googleapis.com/auth/gmail.settings.basic",
  "https://www.googleapis.com/auth/gmail.settings.sharing",
].join(" ");
const client = { client_id: "mail-app", client_secret: "mail-secret", redirect: "https://mail.example.net/callback" };

type Parameter = {
  name: string;
  value?: string;
  intValue?: string;
  messageValue?: { parameter: Parameter[] };
  multiMessageValue?: Array<{ parameter: Parameter[] }>;
};
type Activity = {
  id: { applicationName: string };
  actor: { callerType?: string; email: string; profileId: string };
  ipAddress?: string;
  events: Array<{ type: string; name: string; parameters: Parameter[] }>;
};

const nested = (activity: Activity, name: string) =>
  activity.events[0].parameters.find((p) => p.name === name)?.messageValue?.parameter ?? [];
const field = (parameters: Parameter[], name: string) => parameters.find((p) => p.name === name);
const mailEventType = (activity: Activity) => field(nested(activity, "event_info"), "mail_event_type")?.intValue;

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
    oauth_clients: [{ ...client, name: "Mail app", redirect_uris: [client.redirect] }],
    forwarding_addresses: [{ user_email: staff, forwarding_email: outside }],
  });

  const send = (path: string, init: RequestInit = {}, token?: string) => {
    const request = new Request(`${base}${path}`, {
      ...init,
      headers: {
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        "Content-Type": init.body instanceof URLSearchParams ? "application/x-www-form-urlencoded" : "application/json",
      },
    });
    setClientAddress(request, staffIp);
    return app.fetch(request);
  };
  async function grant(email: string, scope: string) {
    const authorize = await send("/o/oauth2/v2/auth/callback", {
      method: "POST",
      body: new URLSearchParams({ email, redirect_uri: client.redirect, scope, client_id: client.client_id }),
    });
    const code = new URL(authorize.headers.get("Location")!).searchParams.get("code")!;
    const exchange = await send("/oauth2/token", {
      method: "POST",
      body: new URLSearchParams({
        client_id: client.client_id,
        client_secret: client.client_secret,
        grant_type: "authorization_code",
        code,
        redirect_uri: client.redirect,
      }),
    });
    return ((await exchange.json()) as { access_token: string }).access_token;
  }
  const tokensByUser: Record<string, string> = {
    [staff]: await grant(staff, staffScopes),
    [admin]: await grant(admin, `${staffScopes} ${auditScope}`),
  };
  const mail = async (user: string, path: string, method = "GET", body?: unknown) => {
    const response = await send(
      `/gmail/v1/users/me${path}`,
      { method, ...(body ? { body: JSON.stringify(body) } : {}) },
      tokensByUser[user],
    );
    expect(response.status, `${method} ${path}`).toBeLessThan(300);
    return response;
  };

  /** The application's activities, oldest first. */
  async function report(application: string): Promise<Activity[]> {
    const now = Date.now();
    const window = `startTime=${new Date(now - 60_000).toISOString()}&endTime=${new Date(now + 60_000).toISOString()}`;
    const response = await send(`${reports}/${application}?${window}`, {}, tokensByUser[admin]);
    expect(response.status).toBe(200);
    return (((await response.json()) as { items?: Activity[] }).items ?? []).reverse();
  }
  return { mail, report };
}

const enable = (emailAddress: string) => ({ enabled: true, emailAddress, disposition: "leaveInInbox" });

describe("Google Reports API forwarding events", () => {
  it("records enabling auto-forwarding out of the domain as a User Accounts event", async () => {
    const { mail, report } = await fixture();
    await mail(staff, "/settings/autoForwarding", "PUT", enable(outside));

    const [activity, ...others] = await report("user_accounts");
    expect(others).toEqual([]);
    expect(activity.id.applicationName).toBe("user_accounts");
    expect(activity.actor).toMatchObject({ callerType: "USER", email: staff });
    expect(activity.ipAddress).toBe(staffIp);
    expect(activity.events).toEqual([
      {
        type: "email_forwarding_change",
        name: "email_forwarding_out_of_domain",
        parameters: [{ name: "email_forwarding_destination_address", value: outside }],
      },
    ]);
  });

  it("records nothing for forwarding within the domain, an unchanged setting, or disabling", async () => {
    const { mail, report } = await fixture();
    await mail(staff, "/settings/forwardingAddresses", "POST", { forwardingEmail: colleague });
    await mail(staff, "/settings/autoForwarding", "PUT", enable(colleague));
    expect(await report("user_accounts")).toEqual([]);

    await mail(staff, "/settings/autoForwarding", "PUT", enable(outside));
    await mail(staff, "/settings/autoForwarding", "PUT", enable(outside));
    await mail(staff, "/settings/autoForwarding", "PUT", { enabled: false });
    expect(await report("user_accounts")).toHaveLength(1);
  });

  it("records each auto-forwarded message as a Gmail log event of the forwarding user", async () => {
    const { mail, report } = await fixture();
    await mail(staff, "/settings/forwardingAddresses", "POST", { forwardingEmail: colleague });
    await mail(staff, "/settings/autoForwarding", "PUT", enable(colleague));
    await mail(admin, "/messages/send", "POST", { to: staff, subject: "Payroll", body_text: "Attached." });

    const forwarded = (await report("gmail")).filter((activity) => mailEventType(activity) === "11");
    expect(forwarded).toHaveLength(1);
    expect(forwarded[0].actor).toMatchObject({ callerType: "USER", email: staff });
    const info = nested(forwarded[0], "message_info");
    expect(field(info, "subject")?.value).toBe("Payroll");
    expect(field(info, "source")?.messageValue?.parameter[0]).toEqual({ name: "address", value: admin });
    expect(field(info, "destination")?.multiMessageValue).toEqual([
      { parameter: [{ name: "address", value: colleague }] },
    ]);
  });

  it("records no auto-forwarding event for a message a filter forwards", async () => {
    const { mail, report } = await fixture();
    await mail(staff, "/settings/forwardingAddresses", "POST", { forwardingEmail: colleague });
    await mail(staff, "/settings/filters", "POST", { criteria: { from: admin }, action: { forward: colleague } });
    await mail(admin, "/messages/send", "POST", { to: staff, subject: "Payroll", body_text: "Attached." });
    expect((await report("gmail")).map(mailEventType)).not.toContain("11");
  });
});
