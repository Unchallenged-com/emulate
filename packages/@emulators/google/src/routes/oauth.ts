import { createHash, randomBytes } from "crypto";
import { SignJWT, exportJWK, exportPKCS8, exportSPKI, generateKeyPair } from "jose";
import forge from "node-forge";
import type { Context, RouteContext } from "@emulators/core";
import {
  escapeHtml,
  escapeAttr,
  renderCardPage,
  renderErrorPage,
  renderFormPostPage,
  renderUserButton,
  callbackRegistrationError,
  matchesRedirectUri,
  constantTimeSecretEqual,
  bodyStr,
  debug,
  type Store,
} from "@emulators/core";
import { getGoogleStore } from "../store.js";
import type { GoogleUser } from "../entities.js";
import { getRefreshTokens, issueAccessToken, revokeToken, tokenGrant } from "../oauth-tokens.js";
import { recordLoginEvent, recordTokenEvent } from "../reports.js";
import { createAuthnRequest, getWebSessionUser, ssoProfileForUser } from "../saml.js";
import { JWT_BEARER_GRANT, jwtBearerGrant } from "../service-accounts.js";

// RSA key pair generated at module load for signing ID tokens.
const keyPairPromise = generateKeyPair("RS256", { extractable: true });
const KID = "emulate-google-1";

const CERTIFICATE_MAX_AGE_SECONDS = 3600;

// Google exposes the signing key in both JWKS and X.509 formats. Generate one
// certificate per process so repeated fetches return the same certificate.
const certificatePromise = keyPairPromise.then(async ({ privateKey, publicKey }) => {
  const certificate = forge.pki.createCertificate();
  certificate.publicKey = forge.pki.publicKeyFromPem(await exportSPKI(publicKey));
  certificate.serialNumber = `01${randomBytes(15).toString("hex")}`;
  certificate.validity.notBefore = new Date();
  certificate.validity.notAfter = new Date(certificate.validity.notBefore);
  certificate.validity.notAfter.setUTCFullYear(certificate.validity.notAfter.getUTCFullYear() + 1);
  const name = [{ name: "commonName", value: "federated-signon.system.gserviceaccount.com" }];
  certificate.setSubject(name);
  certificate.setIssuer(name);
  certificate.setExtensions([
    { name: "basicConstraints", critical: true, cA: false },
    { name: "keyUsage", critical: true, digitalSignature: true },
    { name: "extKeyUsage", critical: true, clientAuth: true },
  ]);
  certificate.sign(forge.pki.privateKeyFromPem(await exportPKCS8(privateKey)), forge.md.sha256.create());
  return forge.pki.certificateToPem(certificate);
});

function certificateHeaders(): Record<string, string> {
  const now = Date.now();
  return {
    "Cache-Control": `public, max-age=${CERTIFICATE_MAX_AGE_SECONDS}, must-revalidate, no-transform`,
    Date: new Date(now).toUTCString(),
    Expires: new Date(now + CERTIFICATE_MAX_AGE_SECONDS * 1000).toUTCString(),
  };
}

type PendingCode = {
  email: string;
  scope: string;
  redirectUri: string;
  clientId: string;
  nonce: string | null;
  codeChallenge: string | null;
  codeChallengeMethod: string | null;
  created_at: number;
};

const PENDING_CODE_TTL_MS = 10 * 60 * 1000;

function getPendingCodes(store: Store): Map<string, PendingCode> {
  let map = store.getData<Map<string, PendingCode>>("google.oauth.pendingCodes");
  if (!map) {
    map = new Map();
    store.setData("google.oauth.pendingCodes", map);
  }
  return map;
}

function isPendingCodeExpired(p: PendingCode): boolean {
  return Date.now() - p.created_at > PENDING_CODE_TTL_MS;
}

const SERVICE_LABEL = "Google";

async function createIdToken(
  user: GoogleUser,
  clientId: string,
  nonce: string | null,
  baseUrl: string,
): Promise<string> {
  const { privateKey } = await keyPairPromise;

  const builder = new SignJWT({
    sub: user.uid,
    email: user.email,
    email_verified: user.email_verified,
    name: user.name,
    given_name: user.given_name,
    family_name: user.family_name,
    picture: user.picture,
    locale: user.locale,
    ...(user.hd ? { hd: user.hd } : {}),
    ...(nonce ? { nonce } : {}),
  })
    .setProtectedHeader({ alg: "RS256", kid: KID, typ: "JWT" })
    .setIssuer(baseUrl)
    .setAudience(clientId)
    .setIssuedAt()
    .setExpirationTime("1h");

  return builder.sign(privateKey);
}

export function oauthRoutes({ app, store, baseUrl, tokenMap }: RouteContext): void {
  const gs = getGoogleStore(store);

  // ---------- OIDC Discovery ----------

  app.get("/.well-known/openid-configuration", (c) => {
    return c.json({
      issuer: baseUrl,
      authorization_endpoint: `${baseUrl}/o/oauth2/v2/auth`,
      token_endpoint: `${baseUrl}/oauth2/token`,
      userinfo_endpoint: `${baseUrl}/oauth2/v2/userinfo`,
      revocation_endpoint: `${baseUrl}/oauth2/revoke`,
      jwks_uri: `${baseUrl}/oauth2/v3/certs`,
      response_types_supported: ["code"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["RS256"],
      scopes_supported: ["openid", "email", "profile"],
      token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic"],
      claims_supported: [
        "sub",
        "email",
        "email_verified",
        "name",
        "given_name",
        "family_name",
        "picture",
        "locale",
        "hd",
      ],
      code_challenge_methods_supported: ["plain", "S256"],
    });
  });

  // ---------- Signing certificates ----------

  app.get("/oauth2/v1/certs", async (c) => {
    return c.json({ [KID]: await certificatePromise }, 200, certificateHeaders());
  });

  app.get("/oauth2/v3/certs", async (c) => {
    const { publicKey } = await keyPairPromise;
    const jwk = await exportJWK(publicKey);
    return c.json({ keys: [{ ...jwk, kid: KID, use: "sig", alg: "RS256" }] }, 200, certificateHeaders());
  });

  // ---------- Authorization page ----------

  app.get("/o/oauth2/v2/auth", (c) => {
    const client_id = c.req.query("client_id") ?? "";
    const redirect_uri = c.req.query("redirect_uri") ?? "";
    const scope = c.req.query("scope") ?? "";
    const state = c.req.query("state") ?? "";
    const nonce = c.req.query("nonce") ?? "";
    const code_challenge = c.req.query("code_challenge") ?? "";
    const code_challenge_method = c.req.query("code_challenge_method") ?? "";

    const clientsConfigured = gs.oauthClients.all().length > 0;
    let clientName = "";
    if (clientsConfigured) {
      const client = gs.oauthClients.findOneBy("client_id", client_id);
      if (!client) {
        return c.html(
          renderErrorPage("Application not found", `The client_id '${client_id}' is not registered.`, SERVICE_LABEL),
          400,
        );
      }
      if (redirect_uri && !matchesRedirectUri(redirect_uri, client.redirect_uris)) {
        return c.html(
          renderErrorPage(
            "Redirect URI mismatch",
            "The redirect_uri is not registered for this application.",
            SERVICE_LABEL,
          ),
          400,
        );
      }
      clientName = client.name;
    }

    const subtitleText = clientName
      ? `Sign in to <strong>${escapeHtml(clientName)}</strong> with your Google account.`
      : "Choose a seeded user to continue.";

    // A browser signed in with SAML single sign-on authorizes as its signed-in user.
    const signedIn = getWebSessionUser(store, c);
    const users = signedIn ? [signedIn] : gs.users.all();
    const userButtons = users
      .map((user) => {
        return renderUserButton({
          letter: (user.email[0] ?? "?").toUpperCase(),
          login: user.email,
          name: user.name,
          email: user.email,
          formAction: "/o/oauth2/v2/auth/callback",
          hiddenFields: {
            email: user.email,
            redirect_uri,
            scope,
            state,
            nonce,
            client_id,
            code_challenge,
            code_challenge_method,
          },
        });
      })
      .join("\n");

    const body = users.length === 0 ? '<p class="empty">No users in the emulator store.</p>' : userButtons;

    return c.html(renderCardPage("Sign in to Google", subtitleText, body, SERVICE_LABEL));
  });

  // ---------- Authorization callback ----------

  app.post("/o/oauth2/v2/auth/callback", async (c) => {
    const body = await c.req.parseBody();
    const email = bodyStr(body.email);
    const redirect_uri = bodyStr(body.redirect_uri);
    const scope = bodyStr(body.scope);
    const state = bodyStr(body.state);
    const client_id = bodyStr(body.client_id);
    const nonce = bodyStr(body.nonce);
    const code_challenge = bodyStr(body.code_challenge);
    const code_challenge_method = bodyStr(body.code_challenge_method);

    const rejection = callbackRegistrationError(client_id, redirect_uri, gs.oauthClients.all());
    if (rejection) return c.html(renderErrorPage(rejection.title, rejection.message, SERVICE_LABEL), 400);

    // A suspended user is blocked from the organization's Google services
    // (https://knowledge.workspace.google.com/admin/users/suspend-a-user-temporarily), so signing in fails.
    const user = gs.users.findOneBy("email", email as GoogleUser["email"]);
    if (user?.suspended === true) {
      recordLoginEvent(c, store, user, "login_failure");
      return c.html(
        renderErrorPage("Account suspended", "This account has been suspended by an administrator.", SERVICE_LABEL),
        403,
      );
    }

    // A user assigned to an SSO profile signs in at the profile's identity provider first: Google
    // sends it an unsigned AuthnRequest with the HTTP POST binding, then returns to this page.
    const profile = ssoProfileForUser(store, user);
    if (profile && getWebSessionUser(store, c)?.email !== email) {
      const params = new URLSearchParams();
      const fields = { client_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method };
      for (const [name, value] of Object.entries(fields)) if (value) params.set(name, value);
      const request = createAuthnRequest(store, baseUrl, profile, `/o/oauth2/v2/auth?${params.toString()}`, c);
      if (request.setCookie) c.header("Set-Cookie", request.setCookie);
      return c.html(
        renderFormPostPage(
          profile.sign_in_page_url,
          { SAMLRequest: Buffer.from(request.xml, "utf8").toString("base64"), RelayState: request.relayState },
          SERVICE_LABEL,
        ),
      );
    }
    if (user) gs.users.update(user.id, { last_login_time: new Date().toISOString() });
    // Signing in on the emulator's page is both the sign-in and the user's consent to the client. A user with an SSO
    // profile signed in at the identity provider instead, and the ACS recorded that sign-in.
    if (!profile) recordLoginEvent(c, store, user, "login_success");
    recordTokenEvent(c, store, email, "authorize", client_id, scope);

    const code = randomBytes(20).toString("hex");

    getPendingCodes(store).set(code, {
      email,
      scope,
      redirectUri: redirect_uri,
      clientId: client_id,
      nonce: nonce || null,
      codeChallenge: code_challenge || null,
      codeChallengeMethod: code_challenge_method || null,
      created_at: Date.now(),
    });

    debug("google.oauth", `[Google callback] code=${code.slice(0, 8)}... email=${email}`);

    const url = new URL(redirect_uri);
    url.searchParams.set("code", code);
    if (state) url.searchParams.set("state", state);

    return c.redirect(url.toString(), 302);
  });

  // ---------- Token exchange ----------

  app.post("/oauth2/token", async (c) => {
    const contentType = c.req.header("Content-Type") ?? "";
    const rawText = await c.req.text();

    let body: Record<string, unknown>;
    if (contentType.includes("application/json")) {
      try {
        body = JSON.parse(rawText);
      } catch {
        body = {};
      }
    } else {
      body = Object.fromEntries(new URLSearchParams(rawText));
    }

    const code = typeof body.code === "string" ? body.code : "";
    const redirect_uri = typeof body.redirect_uri === "string" ? body.redirect_uri : "";
    const grant_type = typeof body.grant_type === "string" ? body.grant_type : "";
    const code_verifier = typeof body.code_verifier === "string" ? body.code_verifier : undefined;
    let bodyClientId = typeof body.client_id === "string" ? body.client_id : "";
    let bodyClientSecret = typeof body.client_secret === "string" ? body.client_secret : "";

    // client_secret_basic, which Google's discovery document lists beside client_secret_post: the client's
    // credentials in an HTTP Basic Authorization header, each form-urlencoded (RFC 6749, section 2.3.1).
    let basic: { id: string; secret: string } | undefined;
    const authHeader = c.req.header("Authorization") ?? "";
    if (authHeader.startsWith("Basic ")) {
      const decoded = Buffer.from(authHeader.slice(6), "base64").toString();
      const sep = decoded.indexOf(":");
      if (sep !== -1) {
        const formDecode = (value: string) => {
          try {
            return decodeURIComponent(value.replace(/\+/g, " "));
          } catch {
            return value;
          }
        };
        basic = { id: formDecode(decoded.slice(0, sep)), secret: formDecode(decoded.slice(sep + 1)) };
      }
    }

    // A service account authenticates with its signed assertion, not with an OAuth client's credentials.
    if (grant_type === JWT_BEARER_GRANT) {
      return jwtBearerGrant(c, store, tokenMap, typeof body.assertion === "string" ? body.assertion : "");
    }

    const clientsConfigured = gs.oauthClients.all().length > 0;
    // Google refuses body credentials that do not match the header, and accepts an identical duplicate: a body
    // client_secret needs the same client_id and secret, a body client_id alone the same client_id.
    if (
      clientsConfigured &&
      basic &&
      ((bodyClientSecret && !constantTimeSecretEqual(bodyClientSecret, basic.secret)) ||
        ((bodyClientId || bodyClientSecret) && bodyClientId !== basic.id))
    ) {
      return c.json(
        {
          error: "invalid_request",
          error_description: "Credentials in post body and basic Authorization header do not match",
        },
        400,
      );
    }
    if (basic) {
      bodyClientId ||= basic.id;
      bodyClientSecret ||= basic.secret;
    }

    if (clientsConfigured) {
      const client = gs.oauthClients.findOneBy("client_id", bodyClientId);
      if (!client) {
        return c.json({ error: "invalid_client", error_description: "The client_id is incorrect." }, 401);
      }
      if (!constantTimeSecretEqual(bodyClientSecret, client.client_secret)) {
        return c.json({ error: "invalid_client", error_description: "The client_secret is incorrect." }, 401);
      }
    }

    if (grant_type === "refresh_token") {
      const refreshToken = typeof body.refresh_token === "string" ? body.refresh_token : "";
      const record = getRefreshTokens(store).get(refreshToken);
      if (!record) {
        return c.json({ error: "invalid_grant", error_description: "The refresh token is invalid." }, 400);
      }
      if (clientsConfigured && record.clientId !== bodyClientId) {
        return c.json({ error: "invalid_grant", error_description: "The refresh token is invalid." }, 400);
      }

      const user = gs.users.findOneBy("email", record.email as GoogleUser["email"]);
      if (!user) {
        return c.json({ error: "invalid_grant", error_description: "User not found." }, 400);
      }
      // invalid_grant on refresh: "the user account may have been deleted or disabled"
      // (https://developers.google.com/identity/protocols/oauth2/web-server#authorization-errors-invalid-grant).
      if (user.suspended === true) {
        return c.json({ error: "invalid_grant", error_description: "The refresh token is invalid." }, 400);
      }

      const accessToken = issueAccessToken(store, tokenMap, user, record.scope, refreshToken);

      return c.json({
        access_token: accessToken,
        id_token: await createIdToken(user, record.clientId, null, baseUrl),
        token_type: "Bearer",
        expires_in: 3600,
        scope: record.scope || "openid email profile",
      });
    }

    if (grant_type !== "authorization_code") {
      return c.json(
        {
          error: "unsupported_grant_type",
          error_description: "Only authorization_code and refresh_token are supported.",
        },
        400,
      );
    }

    const pendingMap = getPendingCodes(store);
    const pending = pendingMap.get(code);
    if (!pending) {
      return c.json({ error: "invalid_grant", error_description: "The code is incorrect or expired." }, 400);
    }
    if (isPendingCodeExpired(pending)) {
      pendingMap.delete(code);
      return c.json({ error: "invalid_grant", error_description: "The code is incorrect or expired." }, 400);
    }

    if (pending.codeChallenge != null) {
      if (code_verifier === undefined) {
        return c.json({ error: "invalid_grant", error_description: "PKCE verification failed." }, 400);
      }
      const method = (pending.codeChallengeMethod ?? "plain").toLowerCase();
      if (method === "s256") {
        const expected = createHash("sha256").update(code_verifier).digest("base64url");
        if (expected !== pending.codeChallenge) {
          return c.json({ error: "invalid_grant", error_description: "PKCE verification failed." }, 400);
        }
      } else if (method === "plain") {
        if (code_verifier !== pending.codeChallenge) {
          return c.json({ error: "invalid_grant", error_description: "PKCE verification failed." }, 400);
        }
      } else {
        return c.json({ error: "invalid_grant", error_description: "PKCE verification failed." }, 400);
      }
    }

    pendingMap.delete(code);

    const user = gs.users.findOneBy("email", pending.email as GoogleUser["email"]);
    if (!user) {
      return c.json({ error: "invalid_grant", error_description: "User not found." }, 400);
    }

    const refreshToken = "google_refresh_" + randomBytes(24).toString("base64url");
    const accessToken = issueAccessToken(store, tokenMap, user, pending.scope, refreshToken);
    getRefreshTokens(store).set(refreshToken, {
      email: user.email,
      scope: pending.scope,
      clientId: pending.clientId,
    });

    const idToken = await createIdToken(user, pending.clientId, pending.nonce, baseUrl);

    debug("google.oauth", `[Google token] issued token for ${user.email}`);

    return c.json({
      access_token: accessToken,
      refresh_token: refreshToken,
      id_token: idToken,
      token_type: "Bearer",
      expires_in: 3600,
      scope: pending.scope || "openid email profile",
    });
  });

  // ---------- User info ----------

  app.get("/oauth2/v2/userinfo", (c) => {
    const authUser = c.get("authUser");
    if (!authUser) {
      return c.json({ error: "invalid_token", error_description: "Authentication required." }, 401);
    }

    const user = gs.users.findOneBy("email", authUser.login as GoogleUser["email"]);
    if (!user) {
      return c.json({ error: "invalid_token", error_description: "User not found." }, 401);
    }

    if (store.getData<boolean>("google.strict_scopes") === true) {
      const scopes = c.get("authScopes") ?? [];
      const email = scopes.includes("email") || scopes.includes("https://www.googleapis.com/auth/userinfo.email");
      const profile = scopes.includes("profile") || scopes.includes("https://www.googleapis.com/auth/userinfo.profile");
      return c.json({
        sub: user.uid,
        ...(email
          ? { email: user.email, email_verified: user.email_verified, ...(user.hd ? { hd: user.hd } : {}) }
          : {}),
        ...(profile
          ? {
              name: user.name,
              given_name: user.given_name,
              family_name: user.family_name,
              picture: user.picture,
              locale: user.locale,
            }
          : {}),
      });
    }

    return c.json({
      sub: user.uid,
      email: user.email,
      email_verified: user.email_verified,
      name: user.name,
      given_name: user.given_name,
      family_name: user.family_name,
      picture: user.picture,
      locale: user.locale,
      ...(user.hd ? { hd: user.hd } : {}),
    });
  });

  // ---------- Token revocation ----------

  async function revocationBodyToken(c: Context): Promise<string> {
    const contentType = c.req.header("Content-Type") ?? "";
    const rawText = await c.req.text();

    if (contentType.includes("application/json")) {
      try {
        const parsed = JSON.parse(rawText);
        return typeof parsed.token === "string" ? parsed.token : "";
      } catch {
        return "";
      }
    }
    return new URLSearchParams(rawText).get("token") ?? "";
  }

  async function revoke(c: Context) {
    const token = (await revocationBodyToken(c)) || (c.req.query("token") ?? "");
    const grant = token ? tokenGrant(store, token) : undefined;
    const known = token ? revokeToken(store, tokenMap, token) : false;
    if (grant) recordTokenEvent(c, store, grant.email, "revoke", grant.clientId, grant.scope);
    // "For error conditions, an HTTP status code 400 is returned along with an error code."
    // (https://developers.google.com/identity/protocols/oauth2/web-server#tokenrevoke) The bodies are Google's
    // answers to a request without a token and to a token it does not know.
    if (store.getData<boolean>("google.strict_scopes") === true) {
      if (!token) return c.json({ error: "invalid_request", error_description: "Bad Request" }, 400);
      if (!known) return c.json({ error: "invalid_token" }, 400);
    }

    return c.body(null, 200);
  }

  app.post("/oauth2/revoke", revoke);

  // Google still serves its earlier revocation endpoint, which clients call with GET and the token in the query string.
  app.get("/o/oauth2/revoke", revoke);
  app.post("/o/oauth2/revoke", revoke);
}
