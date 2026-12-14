import { deflateRawSync } from "node:zlib";
import { createServer } from "@emulators/core";
import { describe, expect, it } from "vitest";
import { oktaPlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const EXTERNAL_KEY = "exkSAMLTEST1234567";
const SSO_PATH = `/app/example_saml/${EXTERNAL_KEY}/sso/saml`;
const ACS = "https://sp.example.com/saml/acs";
const SP_ENTITY_ID = "https://sp.example.com/metadata";
const admin = { Authorization: "SSWS ssws-token" };

function setup(signOn: Record<string, unknown> = {}) {
  const server = createServer(oktaPlugin, {
    tokens: { "ssws-token": { login: "admin@okta.local", id: 1, scopes: ["okta.*"] } },
    fallbackUser: { login: "testuser@okta.local", id: 1, scopes: ["openid", "profile", "email", "groups"] },
  });
  oktaPlugin.seed?.(server.store, base);
  seedFromConfig(server.store, base, {
    users: [
      { okta_id: "00ualice", login: "alice@example.com", first_name: "Alice", last_name: "Example" },
      { okta_id: "00ubob", login: "bob@example.com", status: "SUSPENDED" },
      { okta_id: "00ucarol", login: "carol@example.com" },
    ],
    apps: [
      {
        okta_id: "0oasaml",
        name: "example_saml",
        label: "Example SP",
        sign_on_mode: "SAML_2_0",
        external_key: EXTERNAL_KEY,
        settings: { signOn: { ssoAcsUrl: ACS, audience: SP_ENTITY_ID, ...signOn } },
      },
    ],
    app_assignments: [
      { app_okta_id: "0oasaml", user_okta_id: "00ualice" },
      { app_okta_id: "0oasaml", user_okta_id: "00ubob" },
    ],
  });
  return server;
}

type Server = ReturnType<typeof setup>;

function fieldsOf(html: string): Record<string, string> {
  const fields: Record<string, string> = {};
  for (const [, name, value] of html.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)"\/>/g)) {
    fields[name] = value.replace(/&quot;/g, '"').replace(/&amp;/g, "&");
  }
  return fields;
}

function samlRequest(id: string, forceAuthn = false): string {
  const xml = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${id}" Version="2.0" IssueInstant="${new Date().toISOString()}"${forceAuthn ? ' ForceAuthn="true"' : ""} AssertionConsumerServiceURL="${ACS}"><saml:Issuer>${SP_ENTITY_ID}</saml:Issuer></samlp:AuthnRequest>`;
  return deflateRawSync(Buffer.from(xml)).toString("base64");
}

function openSso(server: Server, cookie: string | null, request = samlRequest("_req1")) {
  return server.app.request(`${base}${SSO_PATH}?${new URLSearchParams({ SAMLRequest: request })}`, {
    headers: cookie ? { Cookie: cookie } : {},
  });
}

/** Picks the user on the sign-in page; returns the callback's answer. */
async function pick(server: Server, userOktaId: string, cookie: string | null = null): Promise<Response> {
  const page = await openSso(server, cookie);
  const html = await page.text();
  const form = [...html.matchAll(/<form[^>]*action="([^"]+)"[^>]*>([\s\S]*?)<\/form>/gi)]
    .map(([, action, inner]) => ({ action, fields: fieldsOf(inner) }))
    .find((entry) => entry.fields.user_ref === userOktaId);
  expect(form).toBeDefined();
  return server.app.request(`${base}${form!.action}`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", ...(cookie ? { Cookie: cookie } : {}) },
    body: new URLSearchParams(form!.fields).toString(),
  });
}

async function events(server: Server): Promise<any[]> {
  return (await (await server.app.request(`${base}/api/v1/logs`, { headers: admin })).json()) as any[];
}

const cookieOf = (response: Response) => (response.headers.get("set-cookie") ?? "").split(";")[0]!;
const sessionIdOf = (cookie: string) => cookie.slice("idx=".length);

describe("Okta SAML sign-in sessions", () => {
  it("opens a session at sign-in and records the session start and the app sign-in", async () => {
    const server = setup();
    const response = await pick(server, "00ualice");
    expect(response.status).toBe(200);
    expect(fieldsOf(await response.text()).SAMLResponse).toBeTruthy();
    const cookie = cookieOf(response);
    expect(cookie).toMatch(/^idx=idx[\w-]+$/);

    const session = await server.app.request(`${base}/api/v1/sessions/${sessionIdOf(cookie)}`, { headers: admin });
    expect(await session.json()).toMatchObject({ userId: "00ualice", status: "ACTIVE" });

    const [start, sso, ...rest] = await events(server);
    expect(rest).toEqual([]);
    expect(start).toMatchObject({
      eventType: "user.session.start",
      actor: { id: "00ualice", type: "User" },
      target: [{ id: "0oasaml", type: "AppInstance" }],
      authenticationContext: { externalSessionId: sessionIdOf(cookie) },
    });
    expect(sso).toMatchObject({
      eventType: "user.authentication.sso",
      displayMessage: "User single sign on to app",
      actor: { id: "00ualice", type: "User", alternateId: "alice@example.com" },
      target: [
        { id: "0oasaml", type: "AppInstance", alternateId: "Example SP", detailEntry: { signOnModeType: "SAML_2_0" } },
        { id: "00ualice", type: "AppUser", alternateId: "alice@example.com" },
      ],
      authenticationContext: { externalSessionId: sessionIdOf(cookie), rootSessionId: sessionIdOf(cookie) },
    });
  });

  it("signs the user in silently on an existing session, without a new session start", async () => {
    const server = setup();
    const cookie = cookieOf(await pick(server, "00ualice"));

    const silent = await openSso(server, cookie, samlRequest("_req2"));
    expect(silent.status).toBe(200);
    const html = await silent.text();
    expect(html).toContain(`action="${ACS}"`);
    const assertion = Buffer.from(fieldsOf(html).SAMLResponse!, "base64").toString("utf-8");
    expect(assertion).toContain('InResponseTo="_req2"');
    expect(assertion).toContain("alice@example.com");

    const recorded = (await events(server)).map((event) => event.eventType);
    expect(recorded).toEqual(["user.session.start", "user.authentication.sso", "user.authentication.sso"]);
    const last = (await events(server)).at(-1);
    expect(last.authenticationContext.externalSessionId).toBe(sessionIdOf(cookie));
  });

  it("prompts again for ForceAuthn only when the app honors it", async () => {
    const honoring = setup({ honorForceAuthn: true });
    const cookie = cookieOf(await pick(honoring, "00ualice"));
    const prompted = await openSso(honoring, cookie, samlRequest("_req3", true));
    expect(fieldsOf(await prompted.text()).user_ref).toBeTruthy();

    const ignoring = setup();
    const other = cookieOf(await pick(ignoring, "00ualice"));
    const silent = await openSso(ignoring, other, samlRequest("_req4", true));
    expect(fieldsOf(await silent.text()).SAMLResponse).toBeTruthy();
  });

  it("records a refused access for an unassigned user, and no app sign-in", async () => {
    const server = setup();
    const response = await pick(server, "00ucarol");
    expect(response.status).toBe(403);
    expect((await events(server)).map((event) => [event.eventType, event.outcome.result])).toEqual([
      ["user.session.start", "SUCCESS"],
      ["app.generic.unauth_app_access_attempt", "FAILURE"],
    ]);
  });

  it("opens no session and records nothing for a user who is not active", async () => {
    const server = setup();
    const response = await pick(server, "00ubob");
    expect(response.status).toBe(400);
    expect(response.headers.get("set-cookie")).toBeNull();
    expect(await events(server)).toEqual([]);
  });

  it("shows the sign-in page once the session is revoked", async () => {
    const server = setup();
    const cookie = cookieOf(await pick(server, "00ualice"));
    await server.app.request(`${base}/api/v1/users/00ualice/sessions`, { method: "DELETE", headers: admin });
    const page = await openSso(server, cookie);
    expect(fieldsOf(await page.text()).user_ref).toBeTruthy();
  });
});
