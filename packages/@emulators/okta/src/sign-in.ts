import { randomBytes } from "node:crypto";
import { clientAddress, type AppEnv, type Context, type Store } from "@emulators/core";
import { verifyPassword, verifyTotp } from "./credentials.js";
import type {
  OktaApp,
  OktaFactor,
  OktaNetworkZone,
  OktaPolicy,
  OktaPolicyRule,
  OktaSession,
  OktaUser,
} from "./entities.js";
import { generateOktaId, nowIso } from "./helpers.js";
import { getOktaStore, type OktaStore } from "./store.js";
import { appTarget, recordLogEvent, sessionId, userEntity, type LogTarget } from "./system-log.js";

// A sign-in that checks credentials, for users who have a password: the password, then a TOTP code when the sign-in
// policies ask for two factors, with the lockout of the password policy. Users without a password keep the account
// picker. The System Log events follow Identity Engine records and Okta's event type catalog
// (https://developer.okta.com/docs/reference/api/event-types/).

// --- Policies ---------------------------------------------------------------------------------------------------

export type FactorMode = "1FA" | "2FA";

export interface SignOnDecision {
  access: "ALLOW" | "DENY";
  factorMode: FactorMode;
  /** How long a sign-in satisfies the app sign-in rule (`reauthenticateIn`); null when it does not expire. */
  reauthenticateMs: number | null;
  /** The global session policy rule then the app sign-in policy rule, as `policy.evaluate_sign_on` targets them. */
  rules: LogTarget[];
}

const DEFAULTS_KEY = "okta.sign_in.defaults";

/** The ids of the org's default rules and authenticators, stable for the life of the store. */
function defaults(store: Store): {
  globalRuleId: string;
  appRuleId: string;
  authenticators: Record<string, string>;
  passwordEnrollments: Record<string, string>;
} {
  let value = store.getData<ReturnType<typeof defaults>>(DEFAULTS_KEY);
  if (!value) {
    value = {
      globalRuleId: generateOktaId("0pr"),
      appRuleId: generateOktaId("rul"),
      authenticators: {
        okta_password: generateOktaId("aut"),
        google_otp: generateOktaId("aut"),
        okta_verify: generateOktaId("aut"),
      },
      passwordEnrollments: {},
    };
    store.setData(DEFAULTS_KEY, value);
  }
  return value;
}

function objectAt(value: unknown, ...path: string[]): Record<string, unknown> | undefined {
  let current = value;
  for (const key of path) {
    if (!current || typeof current !== "object" || Array.isArray(current)) return undefined;
    current = (current as Record<string, unknown>)[key];
  }
  return current && typeof current === "object" && !Array.isArray(current)
    ? (current as Record<string, unknown>)
    : undefined;
}

function stringsAt(value: Record<string, unknown> | undefined, key: string): string[] | undefined {
  const list = value?.[key];
  return Array.isArray(list) ? list.filter((entry): entry is string => typeof entry === "string") : undefined;
}

// The `people` condition of a policy or rule: the users and groups it includes and excludes. Rules also have their
// `network` condition evaluated; the emulator evaluates no other condition (devices, risk): a rule with others applies
// as if they held.
function peopleMatch(conditions: Record<string, unknown> | null, user: OktaUser, groups: Set<string>): boolean {
  const people = objectAt(conditions, "people");
  const users = objectAt(people, "users");
  const groupCondition = objectAt(people, "groups");
  if (stringsAt(users, "exclude")?.includes(user.okta_id)) return false;
  if (stringsAt(groupCondition, "exclude")?.some((group) => groups.has(group))) return false;
  const includedUsers = stringsAt(users, "include");
  const includedGroups = stringsAt(groupCondition, "include");
  if (!includedUsers?.length && !includedGroups?.length) return true;
  return Boolean(includedUsers?.includes(user.okta_id) || includedGroups?.some((group) => groups.has(group)));
}

// --- Network zones ----------------------------------------------------------------------------------------------

/** An IPv4 or IPv6 address as a number, with its width in bits. */
function parseAddress(text: string): { bits: 32 | 128; value: bigint } | undefined {
  const address = text.trim().replace(/%.*$/, "");
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(address);
  if (v4) {
    const octets = v4.slice(1).map(Number);
    if (octets.some((octet) => octet > 255)) return undefined;
    return { bits: 32, value: octets.reduce((value, octet) => (value << 8n) | BigInt(octet), 0n) };
  }
  if (!address.includes(":")) return undefined;
  let groups = address;
  // A trailing dotted quad (`::ffff:192.0.2.1`) is the last two groups.
  const tail = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(address);
  if (tail) {
    const embedded = parseAddress(tail[2]!);
    if (!embedded) return undefined;
    groups = `${tail[1]}${(embedded.value >> 16n).toString(16)}:${(embedded.value & 0xffffn).toString(16)}`;
  }
  const halves = groups.split("::");
  if (halves.length > 2) return undefined;
  const split = (half: string) => (half ? half.split(":") : []);
  const head = split(halves[0]!);
  const rest = halves.length === 2 ? split(halves[1]!) : [];
  const missing = 8 - head.length - rest.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return undefined;
  const all = [...head, ...Array<string>(halves.length === 2 ? missing : 0).fill("0"), ...rest];
  if (all.some((group) => !/^[0-9a-f]{1,4}$/i.test(group))) return undefined;
  return { bits: 128, value: all.reduce((value, group) => (value << 16n) | BigInt(`0x${group}`), 0n) };
}

/** Whether an address is in a gateway entry: a `CIDR` block, or a `RANGE` of two addresses (or a single one). */
function gatewayContains(entry: unknown, address: { bits: number; value: bigint }): boolean {
  const value = (entry as { value?: unknown } | null)?.value;
  if (typeof value !== "string") return false;
  const type = (entry as { type?: unknown }).type;
  if (type === "CIDR") {
    const [network, prefixText] = value.split("/");
    const start = parseAddress(network ?? "");
    const prefix = prefixText === undefined ? start?.bits : Number(prefixText);
    if (!start || start.bits !== address.bits || prefix === undefined || !(prefix >= 0 && prefix <= start.bits))
      return false;
    const shift = BigInt(start.bits - prefix);
    return start.value >> shift === address.value >> shift;
  }
  if (type === "RANGE") {
    const [from, to = from] = value.split("-");
    const low = parseAddress(from ?? "");
    const high = parseAddress(to ?? "");
    if (!low || !high || low.bits !== address.bits || high.bits !== address.bits) return false;
    return low.value <= address.value && address.value <= high.value;
  }
  return false;
}

/**
 * The IP chain of a request, "the IP addresses of all the network hops between the originating request and Okta":
 * the addresses `X-Forwarded-For` lists, then the client address the listener recorded, which already is that
 * header's last address when a proxy on the loopback interface added it.
 */
function ipChain(c: Context<AppEnv>): string[] {
  const last = clientAddress(c.req.raw);
  if (!last) return [];
  const forwarded = (c.req.header("X-Forwarded-For") ?? "")
    .split(",")
    .map((address) => address.trim().replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i, "$1"))
    .filter(Boolean);
  if (forwarded.at(-1) === last) forwarded.pop();
  return [...forwarded, last];
}

// Okta walks the IP chain back through trusted proxies, five addresses at most
// (https://help.okta.com/oie/en-us/content/topics/security/network/about-ip-zones.htm).
const CHAIN_ADDRESSES_CHECKED = 5;

/**
 * Whether a request's IP chain is in a zone. In an IP zone, the request is inside when the last address before Okta
 * matches a gateway, or when it is one of the zone's proxies and an earlier address of the chain, within the last five,
 * matches a gateway: "Traffic is considered to come from a trusted zone only when the gateway IP and the proxy IP are
 * in the same zone" (https://help.okta.com/oie/en-us/content/topics/security/network/about-ip-zones.htm). A dynamic
 * zone holds no address, as the emulator knows no address's location, ASN or IP service, and neither does an inactive
 * one.
 */
function zoneContains(zone: OktaNetworkZone | undefined, chain: string[]): boolean {
  if (!zone || zone.status !== "ACTIVE" || zone.type !== "IP" || chain.length === 0) return false;
  const listed = (key: "gateways" | "proxies", address: string) => {
    const parsed = parseAddress(address);
    const entries = zone.fields[key];
    return Boolean(parsed && Array.isArray(entries) && entries.some((entry) => gatewayContains(entry, parsed)));
  };
  const last = chain.at(-1)!;
  if (listed("gateways", last)) return true;
  if (!listed("proxies", last)) return false;
  return chain.slice(-CHAIN_ADDRESSES_CHECKED, -1).some((address) => listed("gateways", address));
}

/**
 * Whether an active `BLOCKLIST` zone holds the request's IP chain. Such zones "deny access ... before policy
 * evaluation" and apply "to all URLs for the org"
 * (https://developer.okta.com/docs/api/openapi/okta-management/management/tag/NetworkZone/).
 */
export function blockedByZone(store: Store, c: Context<AppEnv>): boolean {
  const zones = getOktaStore(store).zones.findBy("usage", "BLOCKLIST");
  if (zones.length === 0) return false;
  const chain = ipChain(c);
  return zones.some((zone) => zoneContains(zone, chain));
}

// The `network` condition of a rule (PolicyNetworkCondition): `ANYWHERE`, or `ZONE` with "a set of network zones to be
// included or excluded", the admin console's "In zone" and "Not in zone"
// (https://developer.okta.com/docs/api/openapi/okta-management/management/tag/Policy/).
function networkMatch(okta: OktaStore, conditions: Record<string, unknown> | null, chain: string[]) {
  const network = objectAt(conditions, "network");
  if (network?.connection !== "ZONE") return true;
  const inZone = (zoneId: string) => zoneContains(okta.zones.findOneBy("zone_id", zoneId), chain);
  if (stringsAt(network, "exclude")?.some(inZone)) return false;
  const include = stringsAt(network, "include");
  return !include?.length || include.some(inZone);
}

function userGroups(okta: OktaStore, user: OktaUser): Set<string> {
  return new Set(okta.groupMemberships.findBy("user_okta_id", user.okta_id).map((entry) => entry.group_okta_id));
}

const byPriority = (a: { priority: number }, b: { priority: number }) => a.priority - b.priority;

/** The first active policy of a type that applies to the user, by priority. */
function applicablePolicy(okta: OktaStore, type: string, user: OktaUser, groups: Set<string>): OktaPolicy | undefined {
  return okta.policies
    .findBy("type", type)
    .filter((policy) => policy.status === "ACTIVE" && peopleMatch(policy.conditions, user, groups))
    .sort(byPriority)[0];
}

function matchingRule(okta: OktaStore, policy: OktaPolicy, user: OktaUser, groups: Set<string>, chain: string[]) {
  return okta.policyRules
    .findBy("policy_id", policy.policy_id)
    .filter(
      (rule) =>
        rule.status === "ACTIVE" &&
        peopleMatch(rule.conditions, user, groups) &&
        networkMatch(okta, rule.conditions, chain),
    )
    .sort(byPriority)[0];
}

function ruleTarget(id: string, name: string, factorMode: FactorMode): LogTarget {
  return {
    id,
    type: "Rule",
    alternateId: "unknown",
    displayName: name,
    detailEntry: { policyRuleFactorMode: factorMode },
  };
}

/**
 * The global session policy's rule. The default rule of a new org "allows access with a password, IdP, or any factor
 * allowed by the app sign-in policies"; a stored `OKTA_SIGN_ON` rule asks for a factor with `requireFactor`.
 */
export function globalSessionRule(store: Store, user: OktaUser, chain: string[]) {
  const okta = getOktaStore(store);
  const groups = userGroups(okta, user);
  const policy = applicablePolicy(okta, "OKTA_SIGN_ON", user, groups);
  const rule: OktaPolicyRule | undefined = policy ? matchingRule(okta, policy, user, groups, chain) : undefined;
  if (!rule) {
    return {
      access: "ALLOW" as const,
      factorMode: "1FA" as FactorMode,
      target: ruleTarget(defaults(store).globalRuleId, "Default Rule", "1FA"),
    };
  }
  const signon = objectAt(rule.actions, "signon");
  const factorMode: FactorMode = signon?.requireFactor === true ? "2FA" : "1FA";
  return {
    access: signon?.access === "DENY" ? ("DENY" as const) : ("ALLOW" as const),
    factorMode,
    target: ruleTarget(rule.rule_id, rule.name, factorMode),
  };
}

// The preset "Any two factors" is the app sign-in policy of every new app in a new org: its catch-all rule allows
// access with any two factor types and prompts again after 12 hours.
const DEFAULT_REAUTHENTICATE_MS = 12 * 60 * 60 * 1000;

function durationMs(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const match = /^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/.exec(value);
  if (!match) return null;
  const [, days, hours, minutes, seconds] = match.map((part) => Number(part ?? 0));
  return (((days! * 24 + hours!) * 60 + minutes!) * 60 + seconds!) * 1000;
}

/** The app sign-in policy's rule: the stored `ACCESS_POLICY` assigned to the app, else the default preset. */
function appSignInRule(store: Store, app: OktaApp | undefined, user: OktaUser, chain: string[]) {
  const okta = getOktaStore(store);
  const policy = app?.access_policy_id ? okta.policies.findOneBy("policy_id", app.access_policy_id) : undefined;
  const rule =
    policy?.type === "ACCESS_POLICY" && policy.status === "ACTIVE"
      ? matchingRule(okta, policy, user, userGroups(okta, user), chain)
      : undefined;
  if (!rule) {
    return {
      access: "ALLOW" as const,
      factorMode: "2FA" as FactorMode,
      reauthenticateMs: DEFAULT_REAUTHENTICATE_MS,
      target: ruleTarget(defaults(store).appRuleId, "Catch-all Rule", "2FA"),
    };
  }
  const appSignOn = objectAt(rule.actions, "appSignOn");
  const method = objectAt(appSignOn, "verificationMethod");
  const factorMode: FactorMode = method?.factorMode === "1FA" ? "1FA" : "2FA";
  return {
    access: appSignOn?.access === "DENY" ? ("DENY" as const) : ("ALLOW" as const),
    factorMode,
    reauthenticateMs: durationMs(method?.reauthenticateIn),
    target: ruleTarget(rule.rule_id, rule.name, factorMode),
  };
}

/** Identity Engine evaluates both the global session policy and the app sign-in policy, for the request's client. */
export function evaluateSignOn(
  store: Store,
  c: Context<AppEnv>,
  app: OktaApp | undefined,
  user: OktaUser,
): SignOnDecision {
  const chain = ipChain(c);
  const global = globalSessionRule(store, user, chain);
  const appRule = appSignInRule(store, app, user, chain);
  return {
    access: global.access === "DENY" || appRule.access === "DENY" ? "DENY" : "ALLOW",
    factorMode: global.factorMode === "2FA" || appRule.factorMode === "2FA" ? "2FA" : "1FA",
    reauthenticateMs: appRule.reauthenticateMs,
    rules: [global.target, appRule.target],
  };
}

/** Whether a session's sign-in still satisfies the decision: recent enough, with enough factors. */
export function sessionSatisfies(decision: SignOnDecision, session: OktaSession): "yes" | "stale" | "step-up" {
  if (
    decision.reauthenticateMs !== null &&
    Date.now() - Date.parse(session.authenticated_at) > decision.reauthenticateMs
  )
    return "stale";
  if (decision.factorMode === "2FA" && !(session.amr ?? ["pwd"]).includes("otp")) return "step-up";
  return "yes";
}

/** The password policy's lockout settings; `maxAttempts` 10 and `showLockoutFailures` false by default. */
function lockoutSettings(store: Store, user: OktaUser) {
  const okta = getOktaStore(store);
  const policy = applicablePolicy(okta, "PASSWORD", user, userGroups(okta, user));
  const lockout = objectAt(policy?.settings, "password", "lockout");
  return {
    maxAttempts: typeof lockout?.maxAttempts === "number" ? lockout.maxAttempts : 10,
    showLockoutFailures: lockout?.showLockoutFailures === true,
  };
}

// --- Transactions ---------------------------------------------------------------------------------------------------

export interface SignInTransaction {
  /** The `stateHandle` of the sign-in pages, or the `stateToken` of the Authentication API. */
  handle: string;
  /** Ties the transaction's events together, as `debugData.authnRequestId`. */
  authnRequestId: string;
  api: "idx" | "authn";
  /** The protocol request the sign-in pages complete, by the kind its route registered. */
  completion: { kind: string; request: Record<string, string> } | null;
  appOktaId: string | null;
  userOktaId: string | null;
  /** The session the sign-in opens, or the existing one a step-up adds a factor to; its events carry its id. */
  sessionId: string;
  stepUp: boolean;
  amr: string[];
  status: "IDENTIFY" | "CHALLENGE";
  challengeAt: string;
}

const TRANSACTIONS_KEY = "okta.sign_in.transactions";

function transactions(store: Store): Map<string, SignInTransaction> {
  let map = store.getData<Map<string, SignInTransaction>>(TRANSACTIONS_KEY);
  if (!map) {
    map = new Map();
    store.setData(TRANSACTIONS_KEY, map);
  }
  return map;
}

export function startTransaction(
  store: Store,
  input: Pick<SignInTransaction, "api" | "completion" | "appOktaId"> & {
    user?: OktaUser;
    stepUpSession?: OktaSession;
  },
): SignInTransaction {
  const transaction: SignInTransaction = {
    handle: randomBytes(24).toString("base64url"),
    authnRequestId: randomBytes(16).toString("hex"),
    api: input.api,
    completion: input.completion,
    appOktaId: input.appOktaId,
    userOktaId: input.stepUpSession?.user_okta_id ?? input.user?.okta_id ?? null,
    sessionId: input.stepUpSession?.session_id ?? sessionId("idx"),
    stepUp: Boolean(input.stepUpSession),
    amr: input.stepUpSession?.amr ?? [],
    status: input.stepUpSession ? "CHALLENGE" : "IDENTIFY",
    challengeAt: nowIso(),
  };
  transactions(store).set(transaction.handle, transaction);
  return transaction;
}

export function findTransaction(store: Store, handle: string, api: SignInTransaction["api"]) {
  const transaction = transactions(store).get(handle);
  return transaction?.api === api ? transaction : undefined;
}

export function endTransaction(store: Store, transaction: SignInTransaction): void {
  transactions(store).delete(transaction.handle);
}

export function transactionUser(store: Store, transaction: SignInTransaction): OktaUser | undefined {
  return transaction.userOktaId ? getOktaStore(store).users.findOneBy("okta_id", transaction.userOktaId) : undefined;
}

export function transactionApp(store: Store, transaction: SignInTransaction): OktaApp | undefined {
  return transaction.appOktaId ? getOktaStore(store).apps.findOneBy("okta_id", transaction.appOktaId) : undefined;
}

/** The user's active TOTP factors, the only ones the sign-in verifies. */
export function totpFactors(store: Store, user: OktaUser): OktaFactor[] {
  return getOktaStore(store)
    .factors.findBy("user_okta_id", user.okta_id)
    .filter((factor) => factor.status === "ACTIVE" && factor.factor_type === "token:software:totp");
}

// --- Completions ----------------------------------------------------------------------------------------------------

/** Finishes a protocol request once its user signed in: issues the code, the assertion, and so on. */
export type SignInCompletion = (
  c: Context<AppEnv>,
  user: OktaUser,
  session: OktaSession,
  request: Record<string, string>,
) => Response | Promise<Response>;

const completions = new WeakMap<Store, Map<string, SignInCompletion>>();

export function registerSignInCompletion(store: Store, kind: string, completion: SignInCompletion): void {
  let map = completions.get(store);
  if (!map) {
    map = new Map();
    completions.set(store, map);
  }
  map.set(kind, completion);
}

export function signInCompletion(store: Store, kind: string): SignInCompletion | undefined {
  return completions.get(store)?.get(kind);
}

// --- Session tokens -------------------------------------------------------------------------------------------------

// "The lifetime of the sessionToken is 5 minutes"; it is used once.
const SESSION_TOKEN_MS = 5 * 60 * 1000;
const SESSION_TOKENS_KEY = "okta.sign_in.session_tokens";

type SessionTokenEntry = { userOktaId: string; sessionId: string; amr: string[]; expiresAt: number };

function sessionTokens(store: Store): Map<string, SessionTokenEntry> {
  let map = store.getData<Map<string, SessionTokenEntry>>(SESSION_TOKENS_KEY);
  if (!map) {
    map = new Map();
    store.setData(SESSION_TOKENS_KEY, map);
  }
  return map;
}

export function issueSessionToken(store: Store, transaction: SignInTransaction): string {
  const token = `20111${randomBytes(36).toString("base64url")}`;
  sessionTokens(store).set(token, {
    userOktaId: transaction.userOktaId!,
    sessionId: transaction.sessionId,
    amr: transaction.amr,
    expiresAt: Date.now() + SESSION_TOKEN_MS,
  });
  return token;
}

export function consumeSessionToken(store: Store, token: string): SessionTokenEntry | undefined {
  const entry = sessionTokens(store).get(token);
  sessionTokens(store).delete(token);
  return entry && entry.expiresAt > Date.now() ? entry : undefined;
}

// --- Events ---------------------------------------------------------------------------------------------------------

function passwordEnrollmentId(store: Store, user: OktaUser): string {
  const value = defaults(store);
  let id = value.passwordEnrollments[user.okta_id];
  if (!id) {
    id = generateOktaId("lae");
    value.passwordEnrollments[user.okta_id] = id;
    store.setData(DEFAULTS_KEY, value);
  }
  return id;
}

// Authenticator names and keys of the Authenticators API: the password (`okta_password`, method `password`), Google
// Authenticator (`google_otp`, method `otp`) and Okta Verify (`okta_verify`, method `totp`).
const TOTP_AUTHENTICATORS = {
  GOOGLE: { name: "Google Authenticator", key: "google_otp", method: "otp", credentialProvider: "GOOGLE" },
  OKTA: { name: "Okta Verify", key: "okta_verify", method: "totp", credentialProvider: "OKTA_CREDENTIAL_PROVIDER" },
} as const;

function authenticatorOf(factor: OktaFactor) {
  return factor.provider === "OKTA" ? TOTP_AUTHENTICATORS.OKTA : TOTP_AUTHENTICATORS.GOOGLE;
}

/** What a sign-in's events share: its session, its request id, and the app signed in to. */
type Flow = Pick<SignInTransaction, "sessionId" | "appOktaId" | "challengeAt"> & { authnRequestId: string | null };

class SignInEvents {
  constructor(
    private readonly store: Store,
    private readonly c: Context<AppEnv>,
    private readonly transaction: Flow,
    private readonly user: OktaUser,
  ) {}

  private record(input: Omit<Parameters<typeof recordLogEvent>[2], "actor" | "externalSessionId">) {
    const { authnRequestId } = this.transaction;
    recordLogEvent(this.store, this.c, {
      actor: userEntity(this.user),
      externalSessionId: this.transaction.sessionId,
      rootSessionId: this.transaction.sessionId,
      ...input,
      debugData: { ...(authnRequestId ? { authnRequestId } : {}), ...input.debugData },
    });
  }

  private app(): OktaApp | undefined {
    const { appOktaId } = this.transaction;
    return appOktaId ? getOktaStore(this.store).apps.findOneBy("okta_id", appOktaId) : undefined;
  }

  private appTargets(): LogTarget[] {
    const app = this.app();
    return app ? [appTarget(app)] : [];
  }

  private passwordEnrollment(detailEntry: Record<string, unknown> | null): LogTarget {
    return {
      id: passwordEnrollmentId(this.store, this.user),
      type: "AuthenticatorEnrollment",
      alternateId: "unknown",
      displayName: "Password",
      detailEntry,
    };
  }

  /** A factor checked: `user.authentication.auth_via_mfa`, for the password as for the second factor. */
  factorCheck(factor: OktaFactor | "password", ok: boolean): void {
    const enrollment =
      factor === "password"
        ? this.passwordEnrollment({ methodTypeUsed: "Password" })
        : {
            id: factor.factor_id,
            type: "AuthenticatorEnrollment",
            alternateId: "unknown",
            displayName: authenticatorOf(factor).name,
            detailEntry: null,
          };
    const debugData: Record<string, unknown> = {
      authenticatorMethodChallengeTime: this.transaction.challengeAt,
      factorIntent: "AUTHENTICATION",
    };
    // Okta Verify's TOTP is OKTA_SOFT_TOKEN in the System Log; Google Authenticator's factor name has no source yet.
    if (factor === "password") debugData.factor = "PASSWORD_AS_FACTOR";
    else if (factor.provider === "OKTA") debugData.factor = "OKTA_SOFT_TOKEN";
    this.record({
      eventType: "user.authentication.auth_via_mfa",
      target: [userEntity(this.user), enrollment],
      authenticationProvider: "FACTOR_PROVIDER",
      credentialProvider:
        factor === "password" ? "OKTA_CREDENTIAL_PROVIDER" : authenticatorOf(factor).credentialProvider,
      debugData,
      ...(ok
        ? {}
        : {
            outcome: { result: "FAILURE", reason: "INVALID_CREDENTIALS" } as const,
            legacyEventType: "core.user.factor.attempt_fail",
          }),
    });
  }

  evaluation(decision: SignOnDecision, result: "ALLOW" | "CHALLENGE" | "DENY"): void {
    const app = this.app();
    const evaluated = result === "ALLOW" ? "AUTHENTICATED" : result;
    this.record({
      eventType: "policy.evaluate_sign_on",
      target: [
        ...(app ? [appTarget(app, { signOnModeType: app.sign_on_mode, signOnModeEvaluationResult: evaluated })] : []),
        ...decision.rules,
      ],
      outcome: {
        result,
        // Records show the reasons of ALLOW and CHALLENGE; a denial's reason has no source yet.
        reason: result === "DENY" ? null : `Sign-on policy evaluation resulted in ${evaluated}`,
      },
    });
  }

  sessionStart(failure?: "INVALID_CREDENTIALS" | "LOCKED_OUT"): void {
    this.record({
      eventType: "user.session.start",
      target: [this.passwordEnrollment(null), ...this.appTargets()],
      ...(failure
        ? {
            outcome: { result: "FAILURE", reason: failure } as const,
            severity: "WARN" as const,
            legacyEventType: "core.user_auth.login_failed",
          }
        : {}),
    });
  }

  /** The authentication flow reached a successful state, after its last factor. */
  verified(factor: OktaFactor | "password"): void {
    const authenticators = defaults(this.store).authenticators;
    const method =
      factor === "password" ? { name: "Password", key: "okta_password", method: "password" } : authenticatorOf(factor);
    this.record({
      eventType: "user.authentication.verify",
      target: [
        {
          id: authenticators[method.key]!,
          type: "AuthenticatorMethod",
          alternateId: null,
          displayName: method.name,
          detailEntry: {
            authenticatorKey: method.key,
            authenticatorMethodVerificationTime: nowIso(),
            methodTypeUsed: method.method,
          },
        },
        ...this.appTargets().map((target) => ({ ...target, alternateId: null })),
      ],
      debugData: { factorIntent: "LOGIN" },
    });
  }

  lock(): void {
    this.record({
      eventType: "user.account.lock",
      target: null,
      outcome: { result: "FAILURE", reason: "LOCKED_OUT" },
      severity: "DEBUG",
    });
  }
}

// --- The steps ------------------------------------------------------------------------------------------------------

export type PasswordStep =
  | { kind: "refused" }
  | { kind: "locked"; showLockoutFailures: boolean }
  | { kind: "denied" }
  | { kind: "no-factor" }
  | { kind: "challenge"; user: OktaUser; factors: OktaFactor[] }
  | { kind: "authenticated"; user: OktaUser };

/**
 * The first step: the username and password. The sign-in pages apply the global session and app sign-in policies;
 * the Authentication API, the global session policy only, as Okta's AuthN pipeline does.
 */
export function passwordStep(
  store: Store,
  c: Context<AppEnv>,
  transaction: SignInTransaction,
  identifier: string,
  password: string,
): PasswordStep {
  const okta = getOktaStore(store);
  const user = okta.users.findOneBy("login", identifier);
  // No record for an unknown username, nor for a user who signs in with the picker: no source says what Okta records.
  if (!user?.password_hash) return { kind: "refused" };
  transaction.userOktaId = user.okta_id;
  const events = new SignInEvents(store, c, transaction, user);

  if (user.status === "LOCKED_OUT") {
    events.sessionStart("LOCKED_OUT");
    return { kind: "locked", showLockoutFailures: lockoutSettings(store, user).showLockoutFailures };
  }
  if (user.status !== "ACTIVE") return { kind: "refused" };

  if (!verifyPassword(password, user.password_hash)) {
    const { maxAttempts, showLockoutFailures } = lockoutSettings(store, user);
    const attempts = (user.failed_password_attempts ?? 0) + 1;
    if (maxAttempts > 0 && attempts >= maxAttempts) {
      okta.users.update(user.id, {
        status: "LOCKED_OUT",
        status_changed_at: nowIso(),
        failed_password_attempts: 0,
      });
      events.lock();
      events.factorCheck("password", false);
      events.sessionStart("LOCKED_OUT");
      return { kind: "locked", showLockoutFailures };
    }
    okta.users.update(user.id, { failed_password_attempts: attempts });
    events.factorCheck("password", false);
    events.sessionStart("INVALID_CREDENTIALS");
    return { kind: "refused" };
  }

  events.factorCheck("password", true);
  transaction.amr = ["pwd"];
  const decision =
    transaction.api === "idx"
      ? evaluateSignOn(store, c, transactionApp(store, transaction), user)
      : { ...globalSessionRule(store, user, ipChain(c)), reauthenticateMs: null, rules: [] };
  const factors = totpFactors(store, user);

  if (decision.access === "DENY") {
    if (transaction.api === "idx") events.evaluation(decision, "DENY");
    return { kind: "denied" };
  }
  if (decision.factorMode === "2FA") {
    // A user with no factor for a two-factor rule: Okta's answer (an enrollment, or a denial) has no source yet.
    if (factors.length === 0) return { kind: "no-factor" };
    if (transaction.api === "idx") events.evaluation(decision, "CHALLENGE");
    events.sessionStart();
    transaction.status = "CHALLENGE";
    transaction.challengeAt = nowIso();
    return { kind: "challenge", user, factors };
  }

  if (transaction.api === "idx") events.evaluation(decision, "ALLOW");
  events.sessionStart();
  if (transaction.api === "idx") events.verified("password");
  okta.users.update(user.id, { last_login_at: nowIso() });
  return { kind: "authenticated", user };
}

export type FactorStep = { kind: "invalid" } | { kind: "authenticated"; user: OktaUser };

/** The second step: a TOTP code, for the given factor or any of the user's. */
export function factorStep(
  store: Store,
  c: Context<AppEnv>,
  transaction: SignInTransaction,
  user: OktaUser,
  factors: OktaFactor[],
  passCode: string,
): FactorStep {
  const events = new SignInEvents(store, c, transaction, user);
  const matched = factors.find((factor) => verifyTotp(factor.shared_secret, passCode));
  if (!matched) {
    events.factorCheck(factors[0]!, false);
    return { kind: "invalid" };
  }
  events.factorCheck(matched, true);
  // "mfa" is present whenever a factor verification is performed, "otp" for a one-time passcode.
  transaction.amr = [...new Set([...transaction.amr, "otp", "mfa"])];
  if (transaction.api === "idx") {
    events.evaluation(evaluateSignOn(store, c, transactionApp(store, transaction), user), "ALLOW");
    events.verified(matched);
  }
  getOktaStore(store).users.update(user.id, { last_login_at: nowIso() });
  return { kind: "authenticated", user };
}

/** Records the policy decision of a request that reuses a session, as Okta records it at the authorize endpoint. */
export function recordSessionEvaluation(
  store: Store,
  c: Context<AppEnv>,
  session: OktaSession,
  app: OktaApp | undefined,
  user: OktaUser,
  decision: SignOnDecision,
  result: "ALLOW" | "CHALLENGE" | "DENY",
): void {
  const flow = {
    sessionId: session.session_id,
    appOktaId: app?.okta_id ?? null,
    challengeAt: nowIso(),
    authnRequestId: null,
  };
  new SignInEvents(store, c, flow, user).evaluation(decision, result);
}
