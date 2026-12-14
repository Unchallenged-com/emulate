import { deflateRawSync } from "node:zlib";
import { createServer } from "@emulators/core";
import { describe, expect, it } from "vitest";
import { totpCode } from "../credentials.js";
import { oktaPlugin, seedFromConfig } from "../index.js";

const base = "http://localhost:4000";
const EXTERNAL_KEY = "exkSAMLSIGNIN12345";
const SSO_PATH = `/app/example_saml/${EXTERNAL_KEY}/sso/saml`;
const ACS = "https://sp.example.com/saml/acs";
const SP_ENTITY_ID = "https://sp.example.com/metadata";
const admin = { Authorization: "SSWS ssws-token" };
const form = { "Content-Type": "application/x-www-form-urlencoded" };
const PASSWORD = "Correct-Horse-7";
const SECRET = "JBSWY3DPEHPK3PXP";

function setup() {
  const server = createServer(oktaPlugin, {
    tokens: { "ssws-token": { login: "admin@okta.local", id: 1, scopes: ["okta.*"] } },
    fallbackUser: { login: "testuser@okta.local", id: 1, scopes: ["openid", "profile", "email", "groups"] },
  });
  oktaPlugin.seed?.(server.store, base);
  seedFromConfig(server.store, base, {
    users: [
      { okta_id: "00ualice", login: "alice@example.com", first_name: "Alice", last_name: "Doe", password: PASSWORD },
      { okta_id: "00ucarol", login: "carol@example.com" },
    ],
    factors: [{ okta_id: "ost_alice", user_okta_id: "00ualice", provider: "GOOGLE", shared_secret: SECRET }],
    apps: [
      {
        okta_id: "0oasaml",
        name: "example_saml",
        label: "Example SP",
        sign_on_mode: "SAML_2_0",
        external_key: EXTERNAL_KEY,
        settings: { signOn: { ssoAcsUrl: ACS, audience: SP_ENTITY_ID } },
      },
    ],
    app_assignments: [
      { app_okta_id: "0oasaml", user_okta_id: "00ualice" },
      { app_okta_id: "0oasaml", user_okta_id: "00ucarol" },
    ],
  });
  return server;
}

type Server = ReturnType<typeof setup>;

function samlRequest(id: string): string {
  const xml = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${id}" Version="2.0" IssueInstant="${new Date().toISOString()}" AssertionConsumerServiceURL="${ACS}"><saml:Issuer>${SP_ENTITY_ID}</saml:Issuer></samlp:AuthnRequest>`;
  return deflateRawSync(Buffer.from(xml)).toString("base64");
}

function hiddenField(html: string, name: string): string {
  const match = new RegExp(`name="${name}" value="([^"]*)"`).exec(html);
  if (!match) throw new Error(`no ${name} field in the page`);
  return match[1]!;
}

function post(server: Server, path: string, fields: Record<string, string>) {
  return server.app.request(`${base}${path}`, { method: "POST", headers: form, body: new URLSearchParams(fields) });
}

async function events(server: Server): Promise<any[]> {
  return (await (await server.app.request(`${base}/api/v1/logs`, { headers: admin })).json()) as any[];
}

describe("Okta SAML sign-in with a password", () => {
  it("asks for the password then the TOTP code, and answers with the assertion", async () => {
    const server = setup();
    const page = await server.app.request(
      `${base}${SSO_PATH}?${new URLSearchParams({ SAMLRequest: samlRequest("_req1"), RelayState: "rs" })}`,
    );
    const html = await page.text();
    expect(html).toContain('action="/idp/idx/identify"');
    expect(html).not.toContain('value="00ualice"');
    expect(html).toContain("carol@example.com");
    const stateHandle = hiddenField(html, "stateHandle");

    const challenge = await post(server, "/idp/idx/identify", {
      stateHandle,
      identifier: "alice@example.com",
      "credentials.passcode": PASSWORD,
    });
    expect(await challenge.text()).toContain('action="/idp/idx/challenge/answer"');

    const done = await post(server, "/idp/idx/challenge/answer", {
      stateHandle,
      "credentials.passcode": totpCode(SECRET),
    });
    expect(done.status).toBe(200);
    const answer = await done.text();
    expect(answer).toContain(`action="${ACS}"`);
    expect(hiddenField(answer, "RelayState")).toBe("rs");
    const assertion = Buffer.from(hiddenField(answer, "SAMLResponse"), "base64").toString("utf8");
    expect(assertion).toContain('InResponseTo="_req1"');
    expect(assertion).toContain("alice@example.com");
    expect(done.headers.get("set-cookie")).toMatch(/^idx=idx/);

    const recorded = (await events(server)).filter((event) => event.actor.id === "00ualice");
    expect(recorded.map((event) => event.eventType)).toEqual([
      "user.authentication.auth_via_mfa",
      "policy.evaluate_sign_on",
      "user.session.start",
      "user.authentication.auth_via_mfa",
      "policy.evaluate_sign_on",
      "user.authentication.verify",
      "user.authentication.sso",
    ]);
    expect(recorded[1].target[0]).toMatchObject({
      id: "0oasaml",
      type: "AppInstance",
      detailEntry: { signOnModeType: "SAML_2_0", signOnModeEvaluationResult: "CHALLENGE" },
    });
  });

  it("refuses the picker for a user who has a password", async () => {
    const server = setup();
    const refused = await post(server, `${SSO_PATH}/callback`, { user_ref: "00ualice" });
    expect(refused.status).toBe(400);
    expect(refused.headers.get("set-cookie")).toBeNull();
  });

  it("opens the session of a session token passed to the SSO URL", async () => {
    const server = setup();
    const policy = (await (
      await server.app.request(`${base}/api/v1/policies`, {
        method: "POST",
        headers: { ...admin, "Content-Type": "application/json" },
        body: JSON.stringify({ type: "ACCESS_POLICY", name: "One factor" }),
      })
    ).json()) as any;
    await server.app.request(`${base}/api/v1/policies/${policy.id}/rules`, {
      method: "POST",
      headers: { ...admin, "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Password",
        actions: { appSignOn: { access: "ALLOW", verificationMethod: { factorMode: "1FA", type: "ASSURANCE" } } },
      }),
    });
    await server.app.request(`${base}/api/v1/apps/0oasaml/policies/${policy.id}`, { method: "PUT", headers: admin });

    const authn = (await (
      await server.app.request(`${base}/api/v1/authn`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "alice@example.com", password: PASSWORD }),
      })
    ).json()) as any;
    const sso = await server.app.request(`${base}${SSO_PATH}?sessionToken=${authn.sessionToken}`);
    expect(sso.status).toBe(200);
    expect(await sso.text()).toContain(`action="${ACS}"`);
    expect(sso.headers.get("set-cookie")).toMatch(/^idx=idx/);
  });
});
