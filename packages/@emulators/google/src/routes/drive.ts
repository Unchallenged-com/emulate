import type { RouteContext } from "@emulators/core";
import type { Context } from "@emulators/core";
import {
  createDriveItemRecord,
  formatDriveItemResource,
  listDriveItems,
  parseDriveMultipartUpload,
  updateDriveItemRecord,
} from "../drive-helpers.js";
import {
  PERMISSION_TYPES,
  SHARED_ROLES,
  findDriveItemForUser,
  findPermission,
  formatPermission,
  getPermissionResource,
  grantPermission,
  hasRole,
  isOwnerPermissionId,
  isShared,
  listPermissions,
  revokePermission,
  updatePermissionRole,
  type PermissionType,
} from "../drive-sharing.js";
import type { GoogleDriveItem, GoogleDrivePermission } from "../entities.js";
import { googleApiError } from "../helpers.js";
import {
  getRecord,
  getString,
  parseDriveItemInputFromBody,
  parseGoogleBody,
  requireGoogleAuth,
} from "../route-helpers.js";
import { driveVisibility, param, recordDriveEvent, recordDriveSharingChange } from "../reports.js";
import { getGoogleStore } from "../store.js";

export function driveRoutes({ app, store }: RouteContext): void {
  const gs = getGoogleStore(store);

  const createHandler = async (c: Context) => {
    const authEmail = requireGoogleAuth(c);
    if (authEmail instanceof Response) return authEmail;

    const contentType = c.req.header("Content-Type") ?? "";
    let requestBody: Record<string, unknown> = {};
    let media: { mimeType: string; body: Buffer } | undefined;

    if (contentType.includes("multipart/related")) {
      const rawBody = Buffer.from(await c.req.raw.arrayBuffer());
      const parsed = parseDriveMultipartUpload(contentType, rawBody);
      requestBody = parsed.requestBody;
      media = parsed.media;
    } else {
      const body = await parseGoogleBody(c);
      requestBody = getRecord(body, "requestBody") ?? body;
    }

    const item = createDriveItemRecord(gs, {
      user_email: authEmail,
      ...parseDriveItemInputFromBody(requestBody, {
        mimeType: media?.mimeType,
      }),
      size: media ? media.body.length : null,
      data: media ? media.body.toString("base64url") : null,
    });
    recordDriveEvent(c, store, item, c.req.path.startsWith("/upload/") ? "upload" : "create");
    return c.json(formatDriveItemResource(item, isShared(gs, item)));
  };

  app.get("/drive/v3/files", (c) => {
    const authEmail = requireGoogleAuth(c);
    if (authEmail instanceof Response) return authEmail;

    const url = new URL(c.req.url);
    const response = listDriveItems(gs, authEmail, {
      q: url.searchParams.get("q"),
      pageSize: url.searchParams.get("pageSize"),
      pageToken: url.searchParams.get("pageToken"),
      orderBy: url.searchParams.get("orderBy"),
    });

    return c.json({
      kind: "drive#fileList",
      files: response.files.map((item) => formatDriveItemResource(item, isShared(gs, item))),
      nextPageToken: response.nextPageToken,
    });
  });

  app.post("/drive/v3/files", createHandler);
  app.post("/upload/drive/v3/files", createHandler);

  app.get("/drive/v3/files/:fileId", (c) => {
    const authEmail = requireGoogleAuth(c);
    if (authEmail instanceof Response) return authEmail;

    const found = findDriveItemForUser(gs, authEmail, c.req.param("fileId"));
    if (!found) return notFound(c);
    const { item } = found;

    const url = new URL(c.req.url);
    if (url.searchParams.get("alt") === "media") {
      // "An application accessed item content on a user's behalf", with "the API method used to generate the event".
      recordDriveEvent(c, store, item, "access_item_content", param("api_method", "drive.files.get"));
      return new Response(item.data ? Buffer.from(item.data, "base64url") : Buffer.alloc(0), {
        status: 200,
        headers: {
          "Content-Type": item.mime_type,
        },
      });
    }

    return c.json(formatDriveItemResource(item, isShared(gs, item)));
  });

  const updateHandler = async (c: Context) => {
    const authEmail = requireGoogleAuth(c);
    if (authEmail instanceof Response) return authEmail;

    const found = findDriveItemForUser(gs, authEmail, c.req.param("fileId")!);
    if (!found) return notFound(c);
    if (!hasRole(found.role, "writer")) return insufficientPermissions(c, found.item);
    const { item } = found;

    const url = new URL(c.req.url);
    const body = await parseGoogleBody(c);
    const requestBody = getRecord(body, "requestBody") ?? body;
    const addParents = (url.searchParams.get("addParents") ?? "")
      .split(",")
      .map((value) => value.trim())
      .filter(Boolean);
    const removeParents = (url.searchParams.get("removeParents") ?? "")
      .split(",")
      .map((value) => value.trim())
      .filter(Boolean);

    const updated = updateDriveItemRecord(gs, item, {
      addParents,
      removeParents,
      name: getString(requestBody, "name"),
    });
    if (updated.name !== item.name) {
      recordDriveEvent(c, store, updated, "rename", param("new_value", updated.name), param("old_value", item.name));
    }
    const left = item.parent_google_ids.filter((id) => !updated.parent_google_ids.includes(id));
    const joined = updated.parent_google_ids.filter((id) => !item.parent_google_ids.includes(id));
    if (left.length > 0 || joined.length > 0) {
      const folder = (prefix: string, ids: string[]) =>
        ids.flatMap((id) => {
          const title = findDriveItemForUser(gs, authEmail, id)?.item.name;
          return [param(`${prefix}_folder_id`, id), ...(title ? [param(`${prefix}_folder_title`, title)] : [])];
        });
      recordDriveEvent(c, store, updated, "move", ...folder("destination", joined), ...folder("source", left));
    }

    return c.json(formatDriveItemResource(updated, isShared(gs, updated)));
  };

  app.patch("/drive/v3/files/:fileId", updateHandler);
  app.put("/drive/v3/files/:fileId", updateHandler);

  /** The item, if the user can share it: owners and writers ("writersCanShare" by default), as permissions need. */
  const sharable = (c: Context, authEmail: string): GoogleDriveItem | Response => {
    const found = findDriveItemForUser(gs, authEmail, c.req.param("fileId")!);
    if (!found) return notFound(c);
    if (!hasRole(found.role, "writer")) return insufficientPermissions(c, found.item);
    return found.item;
  };

  app.get("/drive/v3/files/:fileId/permissions", (c) => {
    const authEmail = requireGoogleAuth(c);
    if (authEmail instanceof Response) return authEmail;
    const item = sharable(c, authEmail);
    if (item instanceof Response) return item;

    return c.json({ kind: "drive#permissionList", permissions: listPermissions(gs, item) });
  });

  app.post("/drive/v3/files/:fileId/permissions", async (c) => {
    const authEmail = requireGoogleAuth(c);
    if (authEmail instanceof Response) return authEmail;
    const item = sharable(c, authEmail);
    if (item instanceof Response) return item;

    const body = await parseGoogleBody(c);
    const type = getString(body, "type") as PermissionType | undefined;
    const role = getString(body, "role");
    const emailAddress = getString(body, "emailAddress")?.trim() || null;
    const domain = getString(body, "domain")?.trim() || null;
    if (!type) return required(c, "type");
    if (!role) return required(c, "role");
    if (!PERMISSION_TYPES.includes(type)) return invalid(c, "type");
    if (role === "owner") {
      return driveError(c, 400, "Ownership transfer is not supported.", "badRequest");
    }
    if (!SHARED_ROLES.some((value) => value === role)) return invalid(c, "role");
    // "if `type` is `user` or `group`, you must provide an `emailAddress` ... If `type` is `domain`, you must provide a
    // `domain`" (Permission.type).
    if ((type === "user" || type === "group") && !emailAddress) return required(c, "emailAddress");
    if (type === "domain" && !domain) return required(c, "domain");

    const url = new URL(c.req.url);
    const notify = url.searchParams.get("sendNotificationEmail");
    if (notify !== null && type !== "user" && type !== "group") {
      return driveError(
        c,
        403,
        "The sendNotificationEmail parameter is only applicable for permissions of type 'user' or 'group', and must not be disabled for ownership transfers.",
        "sendNotificationEmail",
      );
    }
    if (
      url.searchParams.get("emailMessage") !== null &&
      (notify === "false" || (type !== "user" && type !== "group"))
    ) {
      return driveError(
        c,
        403,
        "The emailMessage parameter is only applicable when sendNotificationEmail=true and the permission type is 'user' or 'group'.",
        "emailMessage",
      );
    }

    const allowFileDiscovery = typeof body.allowFileDiscovery === "boolean" ? body.allowFileDiscovery : false;
    const oldVisibility = driveVisibility(store, item);
    const { permission, previous } = grantPermission(gs, item, {
      type,
      role: role as GoogleDrivePermission["role"],
      email_address: type === "user" || type === "group" ? emailAddress : null,
      domain: type === "domain" ? domain : null,
      // "This is only applicable for permissions of type `domain` or `anyone`."
      allow_file_discovery: type === "domain" || type === "anyone" ? allowFileDiscovery : null,
    });
    recordDriveSharingChange(c, store, item, oldVisibility, previous, permission);
    return c.json(formatPermission(gs, permission));
  });

  app.get("/drive/v3/files/:fileId/permissions/:permissionId", (c) => {
    const authEmail = requireGoogleAuth(c);
    if (authEmail instanceof Response) return authEmail;
    const item = sharable(c, authEmail);
    if (item instanceof Response) return item;

    const permission = getPermissionResource(gs, item, c.req.param("permissionId")!);
    return permission ? c.json(permission) : permissionNotFound(c);
  });

  app.patch("/drive/v3/files/:fileId/permissions/:permissionId", async (c) => {
    const authEmail = requireGoogleAuth(c);
    if (authEmail instanceof Response) return authEmail;
    const item = sharable(c, authEmail);
    if (item instanceof Response) return item;

    const permissionId = c.req.param("permissionId")!;
    if (isOwnerPermissionId(gs, item, permissionId)) return cannotChangeOwner(c);
    const permission = findPermission(gs, item, permissionId);
    if (!permission) return permissionNotFound(c);

    const role = getString(await parseGoogleBody(c), "role");
    if (role === "owner") return driveError(c, 400, "Ownership transfer is not supported.", "badRequest");
    if (role !== undefined && !SHARED_ROLES.some((value) => value === role)) return invalid(c, "role");
    const oldVisibility = driveVisibility(store, item);
    const previous = { ...permission };
    const updated = role ? updatePermissionRole(gs, permission, role as GoogleDrivePermission["role"]) : permission;
    recordDriveSharingChange(c, store, item, oldVisibility, previous, updated);
    return c.json(formatPermission(gs, updated));
  });

  app.delete("/drive/v3/files/:fileId/permissions/:permissionId", (c) => {
    const authEmail = requireGoogleAuth(c);
    if (authEmail instanceof Response) return authEmail;
    const item = sharable(c, authEmail);
    if (item instanceof Response) return item;

    const permissionId = c.req.param("permissionId")!;
    if (isOwnerPermissionId(gs, item, permissionId)) return cannotChangeOwner(c);
    const permission = findPermission(gs, item, permissionId);
    if (!permission) return permissionNotFound(c);
    const oldVisibility = driveVisibility(store, item);
    revokePermission(gs, permission);
    recordDriveSharingChange(c, store, item, oldVisibility, permission, null);
    return c.body(null, 204);
  });
}

function notFound(c: Context) {
  return googleApiError(c, 404, "Requested entity was not found.", "notFound", "NOT_FOUND");
}

function permissionNotFound(c: Context) {
  return driveError(c, 404, `Permission not found: ${c.req.param("permissionId")}.`, "notFound");
}

/** "The user doesn't have write access to a file, and your app is attempting to modify the file" (Drive errors). */
function insufficientPermissions(c: Context, item: GoogleDriveItem) {
  return driveError(
    c,
    403,
    `The user does not have sufficient permissions for file ${item.google_id}.`,
    "insufficientFilePermissions",
  );
}

function cannotChangeOwner(c: Context) {
  return driveError(c, 403, "The owner of a file cannot be removed.", "cannotRemoveOwner");
}

function required(c: Context, field: string) {
  return driveError(c, 400, `The permission ${field} field is required.`, "required", `permission.${field}`);
}

function invalid(c: Context, field: string) {
  return driveError(c, 400, `The value of the permission ${field} field is invalid.`, "invalid", `permission.${field}`);
}

/** A Drive API error, in the shape of the Drive errors reference (https://developers.google.com/workspace/drive/api/guides/handle-errors). */
function driveError(c: Context, code: 400 | 403 | 404, message: string, reason: string, location?: string) {
  return c.json(
    {
      error: {
        code,
        message,
        errors: [{ domain: "global", reason, message, ...(location ? { locationType: "other", location } : {}) }],
      },
    },
    code,
  );
}
