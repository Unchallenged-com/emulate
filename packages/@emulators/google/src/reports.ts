import { randomBytes } from "node:crypto";
import { clientAddress, type Context, type Store } from "@emulators/core";
import { etagOf, findUserByKey, getCustomerId } from "./directory.js";
import type {
  GoogleActivity,
  GoogleActivityEvent,
  GoogleActivityParameter,
  GoogleActivityResource,
  GoogleDriveItem,
  GoogleDrivePermission,
  GoogleUser,
} from "./entities.js";
import { effectivePermissions, userDomains } from "./drive-sharing.js";
import { getAuthenticatedEmail } from "./helpers.js";
import { tokenGrant } from "./oauth-tokens.js";
import { getGoogleStore } from "./store.js";

// The audit records behind the Admin SDK Reports API's activities.list
// (https://developers.google.com/workspace/admin/reports/reference/rest/v1/activities/list). Event types, names and
// parameters are Google's, from the activity events reference of each application:
// - login: https://developers.google.com/workspace/admin/reports/v1/appendix/activity/login
// - admin: https://developers.google.com/workspace/admin/reports/v1/appendix/activity/admin-user-settings and
//   https://developers.google.com/workspace/admin/reports/v1/appendix/activity/admin-group-settings
// - token: https://developers.google.com/workspace/admin/reports/v1/appendix/activity/token
// - drive: https://developers.google.com/workspace/admin/reports/v1/appendix/activity/drive

export type ReportsApplication = GoogleActivity["application_name"];

export const param = (name: string, v: string): GoogleActivityParameter => ({ name, value: v });

/** A user of the account: activity reports cover the account's users only, those of a hosted domain. */
function inAccount(user: GoogleUser | undefined): user is GoogleUser {
  return Boolean(user?.hd && user.uid);
}

function record(
  c: Context,
  store: Store,
  application: ReportsApplication,
  actor: GoogleUser,
  events: GoogleActivityEvent[],
  oauthClientId: string | null = null,
  resources: GoogleActivityResource[] = [],
): void {
  const gs = getGoogleStore(store);
  const client = oauthClientId ? gs.oauthClients.findOneBy("client_id", oauthClientId) : undefined;
  gs.activities.insert({
    application_name: application,
    time: new Date().toISOString(),
    // "Unique qualifier if multiple events have the same time", an int64.
    unique_qualifier: BigInt.asIntN(64, randomBytes(8).readBigUInt64BE()).toString(),
    actor_email: actor.email,
    actor_profile_id: actor.uid,
    actor_oauth_client_id: oauthClientId,
    actor_application_name: oauthClientId ? (client?.name ?? null) : null,
    ip_address: clientAddress(c.req.raw) ?? null,
    events:
      resources.length > 0 ? events.map((event) => ({ ...event, resourceIds: resources.map((r) => r.id) })) : events,
    ...(resources.length > 0 ? { resource_details: resources } : {}),
  });
}

/** A sign-in event (`login_success`, `login_failure`) of the Login application, type `login`. */
export function recordLoginEvent(
  c: Context,
  store: Store,
  user: GoogleUser | undefined,
  name: "login_success" | "login_failure",
): void {
  if (!inAccount(user)) return;
  // The emulator's sign-in stands for a password sign-in: `google_password`, "The user provides a Google account
  // password", with the `password` challenge. It does not assess risk, so no sign-in is suspicious.
  const parameters: GoogleActivityParameter[] = [
    param("login_type", "google_password"),
    { name: "login_challenge_method", multiValue: ["password"] },
  ];
  if (name === "login_success") parameters.push({ name: "is_suspicious", boolValue: false });
  // A suspended user is the documented `login_failure_account_disabled`: "The user's account is disabled."
  else parameters.push(param("login_failure_type", "login_failure_account_disabled"));
  record(c, store, "login", user, [{ type: "login", name, parameters }]);
}

// Desktop apps redirect to the loopback interface (https://developers.google.com/identity/protocols/oauth2/native-app),
// so a client whose redirect URIs are all there is `NATIVE_DESKTOP`, "A native Desktop application"; any other is `WEB`.
function clientType(redirectUris: string[]): string {
  const loopback = (uri: string) => {
    try {
      const url = new URL(uri);
      return url.protocol === "http:" && ["127.0.0.1", "[::1]", "localhost"].includes(url.hostname);
    } catch {
      return false;
    }
  };
  return redirectUris.length > 0 && redirectUris.every(loopback) ? "NATIVE_DESKTOP" : "WEB";
}

/** A grant (`authorize`) or its revocation (`revoke`) of the OAuth Token application, type `auth`. */
export function recordTokenEvent(
  c: Context,
  store: Store,
  email: string,
  name: "authorize" | "revoke",
  clientId: string,
  scope: string,
): void {
  const gs = getGoogleStore(store);
  const user = gs.users.findOneBy("email", email);
  if (!inAccount(user)) return;
  const client = gs.oauthClients.findOneBy("client_id", clientId);
  const scopes = scope.split(/\s+/).filter(Boolean);
  // The order of captured responses. They also carry `scope_data`, each scope with its product bucket; Google does not
  // document which bucket a scope belongs to, so the emulator leaves it out.
  record(c, store, "token", user, [
    {
      type: "auth",
      name,
      parameters: [
        param("client_id", clientId),
        param("app_name", client?.name ?? clientId),
        param("client_type", clientType(client?.redirect_uris ?? [])),
        { name: "scope", multiValue: scopes.length > 0 ? scopes : ["openid", "email", "profile"] },
      ],
    },
  ]);
}

/** The OAuth client of the access token a request carries, if the emulator issued it from a grant. */
function requestClientId(c: Context, store: Store): string | null {
  const token = c.get("authToken");
  return (token && tokenGrant(store, token)?.clientId) || null;
}

export const userEvent = (name: string, ...parameters: GoogleActivityParameter[]): GoogleActivityEvent => ({
  type: "USER_SETTINGS",
  name,
  parameters,
});

export const groupEvent = (name: string, ...parameters: GoogleActivityParameter[]): GoogleActivityEvent => ({
  type: "GROUP_SETTINGS",
  name,
  parameters,
});

/**
 * The changes one request of the calling administrator made through the Directory API, as one activity of the Admin
 * application (captured responses group the events of one change, such as a password and its next-login requirement).
 * The application the administrator called through is the actor's application, which Google fills "for third-party
 * apps" (https://knowledge.workspace.google.com/admin/reports/admin-log-events, "Actor application name").
 */
export function recordAdminActivity(c: Context, store: Store, events: GoogleActivityEvent[]): void {
  const email = getAuthenticatedEmail(c);
  const admin = email ? findUserByKey(getGoogleStore(store), email) : undefined;
  if (!inAccount(admin) || events.length === 0) return;
  record(c, store, "admin", admin, events, requestClientId(c, store));
}

// `doc_type` by MIME type, among the values the Drive events reference allows; any other type is `unknown`.
const DOC_TYPES: Record<string, string> = {
  "application/vnd.google-apps.document": "document",
  "application/vnd.google-apps.drawing": "drawing",
  "application/vnd.google-apps.folder": "folder",
  "application/vnd.google-apps.form": "form",
  "application/vnd.google-apps.jam": "jam",
  "application/vnd.google-apps.presentation": "presentation",
  "application/vnd.google-apps.script": "script",
  "application/vnd.google-apps.shortcut": "shortcut",
  "application/vnd.google-apps.site": "sites",
  "application/vnd.google-apps.spreadsheet": "spreadsheet",
  "application/msword": "msword",
  "application/pdf": "pdf",
  "application/vnd.ms-excel": "msexcel",
  "application/vnd.ms-powerpoint": "mspowerpoint",
  "image/jpeg": "jpeg",
  "image/png": "png",
  "text/html": "html",
  "text/plain": "txt",
  "video/mp4": "mp4",
  "video/mpeg": "mpeg",
  "video/quicktime": "quicktime",
};

const docType = (item: GoogleDriveItem) =>
  item.mime_type.startsWith("video/")
    ? (DOC_TYPES[item.mime_type] ?? "video")
    : (DOC_TYPES[item.mime_type] ?? "unknown");

/**
 * The item's visibility, among the Drive events reference's values: link sharing to anyone first, then to the owner's
 * domain ("Anyone with the link within the audience can access, apart from possible sharing with individual
 * users/groups outside the audience"), then users and groups outside the domain or within it.
 */
export function driveVisibility(store: Store, item: GoogleDriveItem): string {
  const gs = getGoogleStore(store);
  const own = userDomains(gs, item.user_email);
  const permissions = effectivePermissions(gs, item);
  const ownDomain = (p: GoogleDrivePermission) => p.type === "domain" && own.includes((p.domain ?? "").toLowerCase());
  const outside = (p: GoogleDrivePermission) =>
    p.type === "domain"
      ? !ownDomain(p)
      : (p.type === "user" || p.type === "group") &&
        !own.includes((p.email_address ?? "").toLowerCase().split("@")[1] ?? "");
  const anyone = permissions.filter((p) => p.type === "anyone");
  if (anyone.some((p) => p.allow_file_discovery)) return "public_on_the_web";
  if (anyone.length > 0) return "people_with_link";
  const domain = permissions.filter(ownDomain);
  if (domain.some((p) => p.allow_file_discovery)) return "public_in_the_domain";
  if (domain.length > 0) return "people_within_domain_with_link";
  if (permissions.some(outside)) return "shared_externally";
  return permissions.length > 0 ? "shared_internally" : "private";
}

const EXTERNAL_VISIBILITIES = new Set(["public_on_the_web", "people_with_link", "shared_externally"]);

/** The parameters Drive events share, in the order of recorded activities, with the event's own after `visibility`. */
function driveParameters(
  item: GoogleDriveItem,
  visibility: string,
  primary: boolean,
  leading: GoogleActivityParameter[],
  specific: GoogleActivityParameter[],
): GoogleActivityParameter[] {
  return [
    { name: "primary_event", boolValue: primary },
    { name: "billable", boolValue: true },
    ...leading,
    { name: "owner_is_shared_drive", boolValue: false },
    param("owner", item.user_email),
    param("doc_id", item.google_id),
    param("doc_type", docType(item)),
    { name: "is_encrypted", boolValue: false },
    param("doc_title", item.name),
    param("visibility", visibility),
    ...specific,
    { name: "actor_is_collaborator_account", boolValue: false },
    { name: "owner_is_team_drive", boolValue: false },
  ];
}

function recordDriveActivity(c: Context, store: Store, item: GoogleDriveItem, events: GoogleActivityEvent[]): void {
  const email = getAuthenticatedEmail(c);
  const actor = email ? getGoogleStore(store).users.findOneBy("email", email) : undefined;
  if (!inAccount(actor)) return;
  record(c, store, "drive", actor, events, null, [
    { id: item.google_id, title: item.name, type: "DRIVE_ITEM", relation: "DRIVE_PRIMARY" },
  ]);
}

/**
 * A Drive event (type `access`) of the calling user on an item. The parameters and their order are those of recorded
 * activities (third-party parser test records of 2023 to 2025), values from the Drive events reference, `visibility`
 * from the item's permissions; every item is in My Drive. `originating_app_id`, "the Google Cloud project number of the
 * app", is left out: the emulator's clients have none. Event-specific parameters follow `visibility`. The item is the
 * activity's resource, as recent recorded Drive activities name it: in `resourceDetails`, `type` `DRIVE_ITEM` with its
 * title and `relation` `DRIVE_PRIMARY`, and its ID in the event's `resourceIds`; an item owned by a user carries no
 * `ownerDetails` there (third-party parser test records of 2025 and 2026; the Reports discovery document's
 * `ResourceDetails`).
 */
export function recordDriveEvent(
  c: Context,
  store: Store,
  item: GoogleDriveItem,
  name: "create" | "upload" | "access_item_content" | "rename" | "move",
  ...specific: GoogleActivityParameter[]
): void {
  recordDriveActivity(c, store, item, [
    { type: "access", name, parameters: driveParameters(item, driveVisibility(store, item), true, [], specific) },
  ]);
}

/** A grantee's access, before or after a sharing change; `null` for none. */
export type DriveGrant = Pick<
  GoogleDrivePermission,
  "type" | "role" | "email_address" | "domain" | "allow_file_discovery"
> | null;

// The roles as the events' `old_value` and `new_value` name them.
const ACCESS_VALUES: Record<GoogleDrivePermission["role"], string> = {
  reader: "can_view",
  commenter: "can_comment",
  writer: "can_edit",
};
const accessValue = (grant: DriveGrant) => (grant ? ACCESS_VALUES[grant.role] : "none");

// A link permission's visibility for its audience, `private` when there is none.
function linkVisibility(grant: DriveGrant): string {
  if (!grant) return "private";
  if (grant.type === "anyone") return grant.allow_file_discovery ? "public_on_the_web" : "people_with_link";
  return grant.allow_file_discovery ? "public_in_the_domain" : "people_within_domain_with_link";
}

/**
 * A sharing change on an item, as one activity: the side `edit` event of recorded sharing activities (primary_event
 * false), then, for a user or a group, `change_user_access` with `target_user`; for a domain or anyone with the link
 * (`target_domain` `all`), `change_document_visibility` and `change_document_access_scope`. Each carries the item's
 * visibility before (`old_visibility`) and after, and `visibility_change` when it crosses the domain. Names, values and
 * the order of `change_user_access` come from the Drive events reference and recorded activities of 2024 and 2026
 * (third-party parser test records), where `old_value` and `new_value` are lists; the link events follow the same order.
 */
export function recordDriveSharingChange(
  c: Context,
  store: Store,
  item: GoogleDriveItem,
  oldVisibility: string,
  before: DriveGrant,
  after: DriveGrant,
): void {
  if (before && after && before.role === after.role && before.allow_file_discovery === after.allow_file_discovery) {
    return;
  }
  const visibility = driveVisibility(store, item);
  const crossed = EXTERNAL_VISIBILITIES.has(visibility) !== EXTERNAL_VISIBILITIES.has(oldVisibility);
  const visibilityChange = !crossed ? "none" : EXTERNAL_VISIBILITIES.has(visibility) ? "external" : "internal";
  const grant = (after ?? before)!;
  const change = (name: string, target: GoogleActivityParameter, oldValue: string, newValue: string) => ({
    type: "acl_change",
    name,
    parameters: driveParameters(
      item,
      visibility,
      true,
      [
        param("visibility_change", visibilityChange),
        target,
        { name: "old_value", multiValue: [oldValue] },
        { name: "new_value", multiValue: [newValue] },
        param("old_visibility", oldVisibility),
      ],
      [],
    ),
  });
  const events: GoogleActivityEvent[] = [
    { type: "access", name: "edit", parameters: driveParameters(item, visibility, false, [], []) },
  ];
  if (grant.type === "user" || grant.type === "group") {
    events.push(
      change(
        "change_user_access",
        param("target_user", grant.email_address ?? ""),
        accessValue(before),
        accessValue(after),
      ),
    );
  } else {
    const target = param("target_domain", grant.type === "anyone" ? "all" : (grant.domain ?? ""));
    events.push(
      change("change_document_visibility", target, linkVisibility(before), linkVisibility(after)),
      change("change_document_access_scope", target, accessValue(before), accessValue(after)),
    );
  }
  recordDriveActivity(c, store, item, events);
}

/** An activity as the Reports API returns it. */
export function activityResource(store: Store, activity: GoogleActivity): Record<string, unknown> {
  const resource: Record<string, unknown> = {
    // The discovery document's defaults for `kind` (its descriptions name other values).
    kind: "admin#reports#activity",
    id: {
      time: activity.time,
      uniqueQualifier: activity.unique_qualifier,
      applicationName: activity.application_name,
      customerId: getCustomerId(store),
    },
    actor: {
      // Captured responses carry a caller type on Admin activities only.
      ...(activity.application_name === "admin" ? { callerType: "USER" } : {}),
      email: activity.actor_email,
      profileId: activity.actor_profile_id,
      ...(activity.actor_oauth_client_id
        ? {
            applicationInfo: {
              oauthClientId: activity.actor_oauth_client_id,
              ...(activity.actor_application_name ? { applicationName: activity.actor_application_name } : {}),
            },
          }
        : {}),
    },
    ...(activity.ip_address ? { ipAddress: activity.ip_address } : {}),
    events: activity.events,
    ...(activity.resource_details ? { resourceDetails: activity.resource_details } : {}),
  };
  return { ...resource, etag: etagOf(resource) };
}
