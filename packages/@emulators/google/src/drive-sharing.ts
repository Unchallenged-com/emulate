import { createHash } from "node:crypto";
import type { GoogleDriveItem, GoogleDrivePermission } from "./entities.js";
import { findGroupByKey, receivesGroupShares } from "./directory.js";
import type { GoogleStore } from "./store.js";

// Drive sharing (https://developers.google.com/workspace/drive/api/guides/manage-sharing) for items in My Drive: the
// owner, and permissions for users, groups, a domain, or anyone with the link, with the roles of
// https://developers.google.com/workspace/drive/api/guides/ref-roles. A folder's permissions apply to the items in it.

export type DriveRole = "owner" | GoogleDrivePermission["role"];
export type PermissionType = GoogleDrivePermission["type"];

export const PERMISSION_TYPES: readonly PermissionType[] = ["user", "group", "domain", "anyone"];
export const SHARED_ROLES: readonly GoogleDrivePermission["role"][] = ["reader", "commenter", "writer"];
const RANK: Record<DriveRole, number> = { reader: 1, commenter: 2, writer: 3, owner: 4 };

/** Whether the role allows what `needed` allows: writers edit and share, commenters and readers only read. */
export function hasRole(role: DriveRole | null, needed: DriveRole): boolean {
  return role !== null && RANK[role] >= RANK[needed];
}

const normalize = (value: string) => value.trim().toLowerCase();

/**
 * A permission's ID, "a unique identifier for the grantee" (Permission.id): the same for a grantee on every item. IDs
 * are opaque, so the emulator derives a stable numeric one from the grantee.
 */
function granteeId(grantee: string): string {
  const digest = createHash("sha256").update(grantee).digest();
  return (digest.readBigUInt64BE(0) % 10n ** 20n).toString().padStart(20, "1");
}

function grantee(type: PermissionType, emailAddress: string | null, domain: string | null): string {
  if (type === "anyone") return "anyone";
  return `${type}:${normalize((type === "domain" ? domain : emailAddress) ?? "")}`;
}

/** The domains a user belongs to: their address's domain and, for a Workspace account, its hosted domain. */
function userDomains(gs: GoogleStore, userEmail: string): string[] {
  const user = gs.users.findOneBy("email", userEmail);
  return [normalize(userEmail).split("@")[1] ?? "", ...(user?.hd ? [normalize(user.hd)] : [])].filter(Boolean);
}

function directPermissions(gs: GoogleStore, item: GoogleDriveItem): GoogleDrivePermission[] {
  return gs.drivePermissions
    .findBy("file_google_id", item.google_id)
    .filter((permission) => permission.file_owner_email === item.user_email)
    .sort((a, b) => a.created_at.localeCompare(b.created_at) || a.id - b.id);
}

/** The item and the folders above it, in its owner's Drive. */
function lineage(gs: GoogleStore, item: GoogleDriveItem): GoogleDriveItem[] {
  const owned = gs.driveItems.findBy("user_email", item.user_email);
  const seen = new Set<string>();
  const items: GoogleDriveItem[] = [];
  const queue = [item];
  while (queue.length > 0) {
    const next = queue.shift()!;
    if (seen.has(next.google_id)) continue;
    seen.add(next.google_id);
    items.push(next);
    for (const parentId of next.parent_google_ids) {
      const parent = owned.find((candidate) => candidate.google_id === parentId);
      if (parent) queue.push(parent);
    }
  }
  return items;
}

/** The permissions that apply to the item: its own and those of the folders above it. */
export function effectivePermissions(gs: GoogleStore, item: GoogleDriveItem): GoogleDrivePermission[] {
  return lineage(gs, item).flatMap((entry) => directPermissions(gs, entry));
}

/**
 * The user's role on the item, and whether the item is shared with the user by name (a user permission), which puts it
 * in their file list. Group, domain and link permissions give access to whoever has the item's ID, without listing it.
 */
export function accessOf(
  gs: GoogleStore,
  userEmail: string,
  item: GoogleDriveItem,
): { role: DriveRole | null; named: boolean } {
  if (normalize(item.user_email) === normalize(userEmail)) return { role: "owner", named: true };
  const domains = userDomains(gs, userEmail);
  let role: DriveRole | null = null;
  let named = false;
  for (const permission of effectivePermissions(gs, item)) {
    const matches =
      permission.type === "anyone" ||
      (permission.type === "user" && normalize(permission.email_address ?? "") === normalize(userEmail)) ||
      (permission.type === "group" && receivesGroupShares(gs, permission.email_address ?? "", userEmail)) ||
      (permission.type === "domain" && domains.includes(normalize(permission.domain ?? "")));
    if (!matches) continue;
    named ||= permission.type === "user";
    if (!hasRole(role, permission.role)) role = permission.role;
  }
  return { role, named };
}

/** The item the user reaches by ID, their own first, with their role on it. */
export function findDriveItemForUser(
  gs: GoogleStore,
  userEmail: string,
  fileId: string,
): { item: GoogleDriveItem; role: DriveRole } | undefined {
  const candidates = gs.driveItems
    .findBy("google_id", fileId)
    .sort((a, b) => Number(b.user_email === userEmail) - Number(a.user_email === userEmail));
  for (const item of candidates) {
    const { role } = accessOf(gs, userEmail, item);
    if (role) return { item, role };
  }
  return undefined;
}

/** The items in the user's file list: theirs and those shared with them by name. */
export function listedDriveItems(gs: GoogleStore, userEmail: string): GoogleDriveItem[] {
  return gs.driveItems.all().filter((item) => accessOf(gs, userEmail, item).named);
}

/** "Whether the file has been shared" (File.shared). */
export function isShared(gs: GoogleStore, item: GoogleDriveItem): boolean {
  return effectivePermissions(gs, item).length > 0;
}

/** The owner's permission, which every My Drive item has. */
function ownerPermission(gs: GoogleStore, item: GoogleDriveItem) {
  const user = gs.users.findOneBy("email", item.user_email);
  return {
    kind: "drive#permission",
    id: granteeId(grantee("user", item.user_email, null)),
    type: "user",
    role: "owner",
    emailAddress: item.user_email,
    ...(user?.name ? { displayName: user.name } : {}),
  };
}

export function formatPermission(gs: GoogleStore, permission: GoogleDrivePermission) {
  // displayName: "User's full name", "Name of the Google Group", "String domain name"; none for `anyone`.
  const displayName =
    permission.type === "domain"
      ? permission.domain
      : permission.type === "user"
        ? gs.users.all().find((user) => normalize(user.email) === normalize(permission.email_address ?? ""))?.name
        : permission.type === "group"
          ? findGroupByKey(gs, permission.email_address ?? "")?.name
          : undefined;
  return {
    kind: "drive#permission",
    id: permission.permission_id,
    type: permission.type,
    role: permission.role,
    ...(permission.email_address ? { emailAddress: permission.email_address } : {}),
    ...(permission.domain ? { domain: permission.domain } : {}),
    ...(displayName ? { displayName } : {}),
    ...(permission.allow_file_discovery !== null ? { allowFileDiscovery: permission.allow_file_discovery } : {}),
  };
}

/** The item's permissions, the owner's first. */
export function listPermissions(gs: GoogleStore, item: GoogleDriveItem) {
  return [ownerPermission(gs, item), ...directPermissions(gs, item).map((p) => formatPermission(gs, p))];
}

export function isOwnerPermissionId(gs: GoogleStore, item: GoogleDriveItem, permissionId: string): boolean {
  return ownerPermission(gs, item).id === permissionId;
}

export function findPermission(
  gs: GoogleStore,
  item: GoogleDriveItem,
  permissionId: string,
): GoogleDrivePermission | undefined {
  return directPermissions(gs, item).find((permission) => permission.permission_id === permissionId);
}

export function getPermissionResource(gs: GoogleStore, item: GoogleDriveItem, permissionId: string) {
  if (isOwnerPermissionId(gs, item, permissionId)) return ownerPermission(gs, item);
  const permission = findPermission(gs, item, permissionId);
  return permission ? formatPermission(gs, permission) : undefined;
}

/**
 * Grants a permission. Its ID identifies the grantee, so granting a grantee who already has a permission on the item
 * changes that permission. Returns the permission and the one it replaced, if any.
 */
export function grantPermission(
  gs: GoogleStore,
  item: GoogleDriveItem,
  input: {
    type: PermissionType;
    role: GoogleDrivePermission["role"];
    email_address: string | null;
    domain: string | null;
    allow_file_discovery: boolean | null;
  },
): { permission: GoogleDrivePermission; previous: GoogleDrivePermission | null } {
  const permissionId = granteeId(grantee(input.type, input.email_address, input.domain));
  const existing = findPermission(gs, item, permissionId);
  if (existing) {
    const previous = { ...existing };
    return { permission: gs.drivePermissions.update(existing.id, input) ?? existing, previous };
  }
  const permission = gs.drivePermissions.insert({
    file_google_id: item.google_id,
    file_owner_email: item.user_email,
    permission_id: permissionId,
    ...input,
  });
  return { permission, previous: null };
}

export function updatePermissionRole(
  gs: GoogleStore,
  permission: GoogleDrivePermission,
  role: GoogleDrivePermission["role"],
): GoogleDrivePermission {
  return gs.drivePermissions.update(permission.id, { role }) ?? permission;
}

export function revokePermission(gs: GoogleStore, permission: GoogleDrivePermission): void {
  gs.drivePermissions.delete(permission.id);
}
