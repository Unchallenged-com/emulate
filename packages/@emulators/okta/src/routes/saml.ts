import { randomBytes } from "node:crypto";
import { inflateRawSync } from "node:zlib";
import { DOMParser } from "@xmldom/xmldom";
import type { Context } from "@emulators/core";
import type { AppEnv, RouteContext } from "@emulators/core";
import {
  bodyStr,
  debug,
  escapeHtml,
  renderCardPage,
  renderErrorPage,
  renderFormPostPage,
  renderUserButton,
} from "@emulators/core";
import type { OktaApp, OktaSession, OktaUser } from "../entities.js";
import { SAML_2_0_SIGN_ON_MODE, userDisplayName } from "../helpers.js";
import { findAppByRef, findUserByRef, oktaError, requireManagementAuth } from "../route-helpers.js";
import { resolveAttributeStatements } from "../saml-attributes.js";
import {
  SAML_AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT,
  SAML_DIGEST_ALGORITHMS,
  SAML_NAMEID_FORMATS,
  SAML_SIGNATURE_ALGORITHMS,
} from "../saml-constants.js";
import { getSamlSigningMaterial } from "../saml-crypto.js";
import { buildMetadataXml, buildSamlResponse, signAssertion, signResponse } from "../saml-xml.js";
import { cookieSession, openSession, touchSession } from "../sessions.js";
import { consumeSessionToken, registerSignInCompletion, signOnWithSession, startTransaction } from "../sign-in.js";
import { getOktaStore } from "../store.js";
import { appTarget, appUserTarget, recordLogEvent, userEntity } from "../system-log.js";
import { renderChallengePage, renderSignInPage } from "./sign-in.js";

const SERVICE_LABEL = "Okta";

// Not documented by Okta; the same window as upstream PR #9.
const ASSERTION_VALIDITY_MS = 5 * 60 * 1000;

const NAMEID_FORMAT_VALUES = new Set<string>(Object.values(SAML_NAMEID_FORMATS));

type SamlSignOnSettings = {
  ssoAcsUrl: string;
  recipient: string;
  destination: string;
  audience: string;
  subjectNameIdFormat: string;
  responseSigned: boolean;
  assertionSigned: boolean;
  signatureAlgorithm: string;
  digestAlgorithm: string;
  authnContextClassRef: string;
  attributeStatements: unknown;
};

function str(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function resolveSignOnSettings(app: OktaApp): SamlSignOnSettings {
  const raw = app.settings.signOn;
  const signOn = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
  const ssoAcsUrl = str(signOn.ssoAcsUrl);
  const format = str(signOn.subjectNameIdFormat);
  const responseSigned = signOn.responseSigned === true;
  const assertionSigned = typeof signOn.assertionSigned === "boolean" ? signOn.assertionSigned : true;
  const signatureAlgorithm = signOn.signatureAlgorithm === "RSA_SHA1" ? "RSA_SHA1" : "RSA_SHA256";
  const digestAlgorithm = signOn.digestAlgorithm === "SHA1" ? "SHA1" : "SHA256";

  return {
    ssoAcsUrl,
    recipient: str(signOn.recipient) || ssoAcsUrl,
    destination: str(signOn.destination) || ssoAcsUrl,
    audience: str(signOn.audience),
    subjectNameIdFormat: NAMEID_FORMAT_VALUES.has(format) ? format : SAML_NAMEID_FORMATS.unspecified,
    responseSigned,
    // Okta requires at least one of the two to be true; sign the assertion when neither is set.
    assertionSigned: assertionSigned || !responseSigned,
    signatureAlgorithm: SAML_SIGNATURE_ALGORITHMS[signatureAlgorithm],
    digestAlgorithm: SAML_DIGEST_ALGORITHMS[digestAlgorithm],
    authnContextClassRef: str(signOn.authnContextClassRef) || SAML_AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT,
    attributeStatements: signOn.attributeStatements,
  };
}

function ssoPath(app: OktaApp): string {
  return `/app/${encodeURIComponent(app.name)}/${encodeURIComponent(app.external_key ?? "")}/sso/saml`;
}

function samlIssuer(app: OktaApp): string {
  return `http://www.okta.com/${app.external_key ?? ""}`;
}

/** Returns the AuthnRequest's ID and ForceAuthn, or null when the request cannot be decoded. */
function parseAuthnRequest(samlRequest: string, deflated: boolean): { id: string; forceAuthn: boolean } | null {
  try {
    const decoded = Buffer.from(samlRequest, "base64");
    const xml = (deflated ? inflateRawSync(decoded) : decoded).toString("utf-8");
    const doc = new DOMParser({ onError: () => undefined }).parseFromString(xml, "text/xml");
    const root = doc.documentElement;
    if (!root || root.localName !== "AuthnRequest") return null;
    return { id: root.getAttribute("ID") ?? "", forceAuthn: root.getAttribute("ForceAuthn") === "true" };
  } catch {
    return null;
  }
}

// "Set to true to prompt users for their credentials when a SAML request has the ForceAuthn attribute set to true."
function honorsForceAuthn(app: OktaApp): boolean {
  const signOn = app.settings.signOn;
  return Boolean(signOn && typeof signOn === "object" && (signOn as Record<string, unknown>).honorForceAuthn === true);
}

export function samlRoutes({ app, store, baseUrl, tokenMap }: RouteContext): void {
  const oktaStore = getOktaStore(store);

  const findSamlApp = (externalKey: string): OktaApp | undefined => {
    const decoded = decodeURIComponent(externalKey);
    return oktaStore.apps
      .all()
      .find((entry) => entry.sign_on_mode === SAML_2_0_SIGN_ON_MODE && entry.external_key === decoded);
  };

  // Okta refuses SSO through a deactivated app integration; it does not document the response, so the emulator
  // answers as for an unknown app.
  const findActiveSamlApp = (externalKey: string): OktaApp | undefined => {
    const samlApp = findSamlApp(externalKey);
    return samlApp?.status === "ACTIVE" ? samlApp : undefined;
  };

  const appNotFound = (c: Context<AppEnv>): Response =>
    c.html(renderErrorPage("App not found", "No SAML 2.0 app has this external key.", SERVICE_LABEL), 404);

  const metadataResponse = async (c: Context<AppEnv>, samlApp: OktaApp): Promise<Response> => {
    const { certBase64 } = await getSamlSigningMaterial(store);
    const xml = buildMetadataXml(samlIssuer(samlApp), `${baseUrl}${ssoPath(samlApp)}`, certBase64);
    return c.text(xml, 200, { "Content-Type": "text/xml; charset=UTF-8" });
  };

  app.get("/app/:externalKey/sso/saml/metadata", async (c) => {
    const samlApp = findSamlApp(c.req.param("externalKey"));
    if (!samlApp) return appNotFound(c);
    return metadataResponse(c, samlApp);
  });

  app.get("/api/v1/apps/:appId/sso/saml/metadata", async (c) => {
    const auth = requireManagementAuth(c, tokenMap);
    if (auth instanceof Response) return auth;

    const appEntity = findAppByRef(oktaStore, c.req.param("appId"));
    if (!appEntity || appEntity.sign_on_mode !== SAML_2_0_SIGN_ON_MODE || !appEntity.external_key) {
      return oktaError(c, 404, "E0000007", "Not found: app");
    }
    return metadataResponse(c, appEntity);
  });

  // Answers a signed-in user: a new session after the sign-in page records user.session.start first, a reused one is
  // touched; an assigned user's sign-in to the app is recorded as user.authentication.sso.
  const respondWithAssertion = async (
    c: Context<AppEnv>,
    samlApp: OktaApp,
    user: OktaUser,
    inResponseTo: string,
    relayState: string,
    session: OktaSession,
    newSession: boolean,
  ): Promise<Response> => {
    const sessionId = session.session_id;
    if (newSession) {
      recordLogEvent(store, c, {
        eventType: "user.session.start",
        actor: userEntity(user),
        target: [appTarget(samlApp)],
        externalSessionId: sessionId,
        rootSessionId: sessionId,
      });
    } else {
      touchSession(store, session);
    }

    const assigned = oktaStore.appAssignments
      .findBy("app_okta_id", samlApp.okta_id)
      .some((assignment) => assignment.user_okta_id === user.okta_id);
    if (!assigned) {
      recordLogEvent(store, c, {
        eventType: "app.generic.unauth_app_access_attempt",
        actor: userEntity(user),
        target: [appTarget(samlApp)],
        externalSessionId: sessionId,
        rootSessionId: sessionId,
        outcome: { result: "FAILURE" },
        severity: "WARN",
      });
      return c.html(
        renderErrorPage(
          "App Not Assigned",
          `Sorry, you cannot access ${samlApp.label} because you are not assigned this app in Okta.`,
          SERVICE_LABEL,
        ),
        403,
      );
    }

    const settings = resolveSignOnSettings(samlApp);
    if (!settings.ssoAcsUrl) {
      return c.html(
        renderErrorPage("SAML app not configured", "The app has no single sign-on URL (ssoAcsUrl).", SERVICE_LABEL),
        400,
      );
    }

    const groups = oktaStore.groupMemberships
      .findBy("user_okta_id", user.okta_id)
      .map((membership) => oktaStore.groups.findOneBy("okta_id", membership.group_okta_id))
      .filter((group): group is NonNullable<typeof group> => Boolean(group));

    const now = Date.now();
    const assertionId = `id${randomBytes(16).toString("hex")}`;
    let xml = buildSamlResponse({
      responseId: `id${randomBytes(16).toString("hex")}`,
      assertionId,
      issuer: samlIssuer(samlApp),
      destination: settings.destination,
      recipient: settings.recipient,
      audience: settings.audience,
      nameId: user.login,
      nameIdFormat: settings.subjectNameIdFormat,
      inResponseTo: inResponseTo || null,
      issueInstant: new Date(now).toISOString(),
      notBefore: new Date(now - ASSERTION_VALIDITY_MS).toISOString(),
      notOnOrAfter: new Date(now + ASSERTION_VALIDITY_MS).toISOString(),
      authnContextClassRef: settings.authnContextClassRef,
      attributes: resolveAttributeStatements(settings.attributeStatements, user, groups),
    });

    const { privateKeyPem, certBase64 } = await getSamlSigningMaterial(store);
    const signing = {
      privateKeyPem,
      certBase64,
      signatureAlgorithm: settings.signatureAlgorithm,
      digestAlgorithm: settings.digestAlgorithm,
    };
    if (settings.assertionSigned) xml = signAssertion(xml, signing);
    if (settings.responseSigned) xml = signResponse(xml, signing);

    const fields: Record<string, string> = { SAMLResponse: Buffer.from(xml).toString("base64") };
    if (relayState) fields.RelayState = relayState;

    recordLogEvent(store, c, {
      eventType: "user.authentication.sso",
      actor: userEntity(user),
      target: [appTarget(samlApp, { signOnModeType: SAML_2_0_SIGN_ON_MODE }), appUserTarget(user)],
      externalSessionId: sessionId,
      rootSessionId: sessionId,
    });

    debug("okta.saml", `[assertion] for ${user.login} app=${samlApp.okta_id} acs=${settings.ssoAcsUrl}`);

    return c.html(renderFormPostPage(settings.ssoAcsUrl, fields, SERVICE_LABEL));
  };

  const renderPicker = (
    c: Context<AppEnv>,
    samlApp: OktaApp,
    samlRequest: string,
    relayState: string,
    deflated: boolean,
    sessionToken: string,
  ): Response | Promise<Response> => {
    let requestId = "";
    let forceAuthn = false;
    if (samlRequest) {
      const parsed = parseAuthnRequest(samlRequest, deflated);
      if (parsed === null) {
        return c.html(
          renderErrorPage("Invalid SAMLRequest", "The SAMLRequest could not be decoded.", SERVICE_LABEL),
          400,
        );
      }
      requestId = parsed.id;
      forceAuthn = parsed.forceAuthn;
    }

    // An existing Okta session signs the user in without the sign-in page, as on the OIDC authorize endpoint. A session
    // token from the Authentication API opens the session it was issued for: "the token in the request is used to
    // initiate the user's session before processing the SAML SSO request"
    // (https://developer.okta.com/docs/guides/session-cookie/main/#initiate-saml-sso-with-the-session-token).
    const completion = { kind: "saml", request: { appOktaId: samlApp.okta_id, inResponseTo: requestId, relayState } };
    let session: OktaSession | undefined;
    const token = consumeSessionToken(store, sessionToken);
    const tokenUser = token && oktaStore.users.findOneBy("okta_id", token.userOktaId);
    if (token && tokenUser) {
      session = openSession(store, c, tokenUser, { sessionId: token.sessionId, amr: token.amr });
    } else if (!(forceAuthn && honorsForceAuthn(samlApp))) {
      session = cookieSession(store, c);
    }
    const sessionUser = session ? oktaStore.users.findOneBy("okta_id", session.user_okta_id) : undefined;
    if (session && sessionUser?.status === "ACTIVE") {
      if (!sessionUser.password_hash) {
        return respondWithAssertion(c, samlApp, sessionUser, requestId, relayState, session, false);
      }
      const signOn = signOnWithSession(store, c, session, samlApp, sessionUser, { completion, mayPrompt: true });
      if (signOn.kind === "deny") {
        return c.html(
          renderErrorPage("Access denied", "The sign-in policy does not allow this sign-in.", SERVICE_LABEL),
          403,
        );
      }
      if (signOn.kind === "allow") {
        return respondWithAssertion(c, samlApp, sessionUser, requestId, relayState, session, false);
      }
      if (signOn.kind === "challenge") return c.html(renderChallengePage(signOn.transaction, signOn.factors));
    }

    // Users who have a password sign in with it; the others keep the account picker.
    const allUsers = oktaStore.users.all();
    const users = allUsers.filter((user) => !user.password_hash);
    const buttons = users
      .map((user) =>
        renderUserButton({
          letter: (user.login[0] ?? "?").toUpperCase(),
          login: user.login,
          name: userDisplayName(user),
          email: user.email,
          formAction: `${ssoPath(samlApp)}/callback`,
          hiddenFields: {
            user_ref: user.okta_id,
            in_response_to: requestId,
            relay_state: relayState,
          },
        }),
      )
      .join("\n");

    const subtitle = `Sign in to <strong>${escapeHtml(samlApp.label)}</strong> with your Okta account.`;
    if (allUsers.some((user) => user.password_hash)) {
      const transaction = startTransaction(store, { api: "idx", completion, appOktaId: samlApp.okta_id });
      return c.html(renderSignInPage(transaction, subtitle, buttons));
    }
    return c.html(
      renderCardPage(
        "Sign in with Okta",
        subtitle,
        users.length > 0 ? buttons : '<p class="empty">No users in the emulator store.</p>',
        SERVICE_LABEL,
      ),
    );
  };

  // The sign-in pages finish here: the session start is already recorded, at the password step.
  registerSignInCompletion(store, "saml", (c, user, session, request) => {
    const samlApp = oktaStore.apps.findOneBy("okta_id", request.appOktaId ?? "");
    if (!samlApp || samlApp.status !== "ACTIVE") return appNotFound(c);
    return respondWithAssertion(c, samlApp, user, request.inResponseTo ?? "", request.relayState ?? "", session, false);
  });

  // HTTP-Redirect binding (SAMLRequest deflated and base64 encoded in the query) or IdP-initiated sign-in.
  app.get("/app/:appName/:externalKey/sso/saml", (c) => {
    const samlApp = findActiveSamlApp(c.req.param("externalKey"));
    if (!samlApp) return appNotFound(c);
    return renderPicker(
      c,
      samlApp,
      c.req.query("SAMLRequest") ?? "",
      c.req.query("RelayState") ?? "",
      true,
      c.req.query("sessionToken") ?? "",
    );
  });

  // HTTP-POST binding (SAMLRequest base64 encoded in the form).
  app.post("/app/:appName/:externalKey/sso/saml", async (c) => {
    const samlApp = findActiveSamlApp(c.req.param("externalKey"));
    if (!samlApp) return appNotFound(c);
    const body = await c.req.parseBody();
    return renderPicker(
      c,
      samlApp,
      bodyStr(body.SAMLRequest),
      bodyStr(body.RelayState),
      false,
      c.req.query("sessionToken") ?? "",
    );
  });

  app.post("/app/:appName/:externalKey/sso/saml/callback", async (c) => {
    const samlApp = findActiveSamlApp(c.req.param("externalKey"));
    if (!samlApp) return appNotFound(c);

    const body = await c.req.parseBody();
    const inResponseTo = bodyStr(body.in_response_to);
    const relayState = bodyStr(body.relay_state);

    const user = findUserByRef(oktaStore, bodyStr(body.user_ref));
    if (!user) {
      return c.html(renderErrorPage("Unknown user", "The selected user is not available.", SERVICE_LABEL), 400);
    }

    if (user.password_hash) {
      return c.html(
        renderErrorPage("Password required", "The selected user signs in with a password.", SERVICE_LABEL),
        400,
      );
    }

    if (user.status !== "ACTIVE") {
      return c.html(
        renderErrorPage(
          "User not active",
          `${user.login} cannot sign in because the user is ${user.status}.`,
          SERVICE_LABEL,
        ),
        400,
      );
    }

    return respondWithAssertion(c, samlApp, user, inResponseTo, relayState, openSession(store, c, user), true);
  });
}
