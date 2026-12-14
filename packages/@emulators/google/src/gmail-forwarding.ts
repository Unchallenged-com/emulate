import type { GoogleAutoForwarding, GoogleDelegate, GoogleForwardingAddress } from "./entities.js";
import { filterForwardAddresses } from "./helpers.js";
import type { GoogleStore } from "./store.js";

// Gmail's forwarding and delegation settings (https://developers.google.com/workspace/gmail/api/guides/forwarding_settings
// and https://developers.google.com/workspace/gmail/api/guides/delegate_settings).

export const AUTO_FORWARDING_DISPOSITIONS = ["leaveInInbox", "archive", "trash", "markRead"] as const;
export type AutoForwardingDisposition = (typeof AUTO_FORWARDING_DISPOSITIONS)[number];

const normalize = (email: string) => email.trim().toLowerCase();

function domainOf(email: string): string {
  return normalize(email).split("@")[1] ?? "";
}

/** The domains of the user's account: their address's domain and, for a Workspace account, its hosted domain. */
function accountDomains(gs: GoogleStore, userEmail: string): string[] {
  const user = gs.users.findOneBy("email", userEmail);
  return [domainOf(userEmail), ...(user?.hd ? [user.hd.toLowerCase()] : [])].filter(Boolean);
}

/**
 * An address the user may forward to without verification: one in "the sender's domain, a subdomain of that domain,
 * or a domain alias in the same Google Workspace account" (forwarding guide).
 */
export function isInAccountDomain(gs: GoogleStore, userEmail: string, address: string): boolean {
  const domain = domainOf(address);
  return accountDomains(gs, userEmail).some((own) => domain === own || domain.endsWith(`.${own}`));
}

export function listForwardingAddresses(gs: GoogleStore, userEmail: string): GoogleForwardingAddress[] {
  return gs.forwardingAddresses
    .findBy("user_email", userEmail)
    .sort((a, b) => a.forwarding_email.localeCompare(b.forwarding_email));
}

export function findForwardingAddress(
  gs: GoogleStore,
  userEmail: string,
  address: string,
): GoogleForwardingAddress | undefined {
  const wanted = normalize(address);
  return gs.forwardingAddresses
    .findBy("user_email", userEmail)
    .find((entry) => normalize(entry.forwarding_email) === wanted);
}

/**
 * Creates a forwarding address: `accepted` within the account's domains, otherwise `pending` until its owner verifies
 * it ("If ownership verification is required, ... the resource's verification status will be set to `pending`;
 * otherwise, the resource will be created with verification status set to `accepted`").
 */
export function createForwardingAddress(
  gs: GoogleStore,
  userEmail: string,
  address: string,
  verificationStatus?: string,
): GoogleForwardingAddress {
  return gs.forwardingAddresses.insert({
    user_email: userEmail,
    forwarding_email: address.trim(),
    verification_status: verificationStatus ?? (isInAccountDomain(gs, userEmail, address) ? "accepted" : "pending"),
  });
}

/** Whether mail may be forwarded to the address: "A verified forwarding address must be specified". */
export function isVerifiedForwardingAddress(gs: GoogleStore, userEmail: string, address: string): boolean {
  return findForwardingAddress(gs, userEmail, address)?.verification_status === "accepted";
}

export function formatForwardingAddress(entry: GoogleForwardingAddress) {
  return { forwardingEmail: entry.forwarding_email, verificationStatus: entry.verification_status };
}

export function getAutoForwarding(gs: GoogleStore, userEmail: string): GoogleAutoForwarding | undefined {
  return gs.autoForwarding.findOneBy("user_email", userEmail);
}

export function setAutoForwarding(
  gs: GoogleStore,
  userEmail: string,
  settings: { enabled: boolean; email_address: string | null; disposition: string | null },
): GoogleAutoForwarding {
  const existing = getAutoForwarding(gs, userEmail);
  if (existing) return gs.autoForwarding.update(existing.id, settings) ?? existing;
  return gs.autoForwarding.insert({ user_email: userEmail, ...settings });
}

export function formatAutoForwarding(settings: GoogleAutoForwarding | undefined) {
  if (!settings?.enabled) return { enabled: false };
  return { enabled: true, emailAddress: settings.email_address, disposition: settings.disposition };
}

/**
 * Whether a user may be the delegate: "The delegate user must be a member of the same Google Workspace organization as
 * the delegator user", referred to "by their primary email address, and not an email alias".
 */
export function isSameOrganizationUser(gs: GoogleStore, userEmail: string, delegateEmail: string): boolean {
  const delegator = gs.users.findOneBy("email", userEmail);
  const delegate = gs.users.all().find((user) => normalize(user.email) === normalize(delegateEmail));
  return Boolean(delegator?.hd && delegate?.hd && delegate.email !== delegator.email && delegate.hd === delegator.hd);
}

export function listDelegates(gs: GoogleStore, userEmail: string): GoogleDelegate[] {
  return gs.delegates.findBy("user_email", userEmail).sort((a, b) => a.delegate_email.localeCompare(b.delegate_email));
}

export function findDelegate(gs: GoogleStore, userEmail: string, delegateEmail: string): GoogleDelegate | undefined {
  const wanted = normalize(delegateEmail);
  return gs.delegates.findBy("user_email", userEmail).find((entry) => normalize(entry.delegate_email) === wanted);
}

/** Adds a delegate "with its verification status set directly to `accepted`, without sending any verification email". */
export function createDelegate(gs: GoogleStore, userEmail: string, delegateEmail: string): GoogleDelegate {
  const delegate = gs.users.all().find((user) => normalize(user.email) === normalize(delegateEmail));
  return gs.delegates.insert({
    user_email: userEmail,
    delegate_email: delegate?.email ?? delegateEmail.trim(),
    verification_status: "accepted",
  });
}

export function formatDelegate(entry: GoogleDelegate) {
  return { delegateEmail: entry.delegate_email, verificationStatus: entry.verification_status };
}

/** An address a received message is forwarded to, and whether auto-forwarding, rather than a filter, sends it there. */
export interface ForwardingTarget {
  address: string;
  auto: boolean;
}

/**
 * Where a message the user receives is forwarded: the addresses of the filters it matches, and the auto-forwarding
 * address, which forwards "all incoming messages" (AutoForwarding.emailAddress). Only verified addresses forward, each
 * once.
 */
export function forwardingTargets(gs: GoogleStore, userEmail: string, from: string): ForwardingTarget[] {
  const settings = getAutoForwarding(gs, userEmail);
  const candidates = [
    ...(settings?.enabled && settings.email_address ? [{ address: settings.email_address, auto: true }] : []),
    ...filterForwardAddresses(gs, userEmail, from).map((address) => ({ address, auto: false })),
  ];
  const targets = new Map<string, ForwardingTarget>();
  for (const { address, auto } of candidates) {
    const entry = findForwardingAddress(gs, userEmail, address);
    if (entry?.verification_status !== "accepted" || targets.has(normalize(address))) continue;
    targets.set(normalize(address), { address: entry.forwarding_email, auto });
  }
  return [...targets.values()];
}

/**
 * The labels of a received message: "The state that a message should be left in after it has been forwarded"
 * (AutoForwarding.disposition) when auto-forwarding forwards it; otherwise, including a filter's forward, the inbox.
 */
export function receivedLabelIds(gs: GoogleStore, userEmail: string, targets: ForwardingTarget[]): string[] {
  const settings = getAutoForwarding(gs, userEmail);
  switch (targets.some((target) => target.auto) ? settings?.disposition : "leaveInInbox") {
    case "archive":
      return ["UNREAD"];
    case "trash":
      return ["TRASH", "UNREAD"];
    case "markRead":
      return ["INBOX"];
    default:
      return ["INBOX", "UNREAD"];
  }
}
