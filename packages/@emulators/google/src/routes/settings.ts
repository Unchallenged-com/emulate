import type { Context, RouteContext } from "@emulators/core";
import {
  createFilterRecord,
  findMatchingFilter,
  findMissingLabelIds,
  formatFilterResource,
  formatSendAsResource,
  getFilterById,
  googleApiError,
  listFiltersForUser,
  listSendAsForUser,
} from "../helpers.js";
import {
  AUTO_FORWARDING_DISPOSITIONS,
  createDelegate,
  createForwardingAddress,
  findDelegate,
  findForwardingAddress,
  formatAutoForwarding,
  formatDelegate,
  formatForwardingAddress,
  getAutoForwarding,
  isInAccountDomain,
  isSameOrganizationUser,
  isVerifiedForwardingAddress,
  listDelegates,
  listForwardingAddresses,
  setAutoForwarding,
} from "../gmail-forwarding.js";
import { recordForwardingOutOfDomain } from "../reports.js";
import { getRecord, getString, getStringArray, parseGoogleBody, requireGmailUser } from "../route-helpers.js";
import { getGoogleStore } from "../store.js";

export function settingsRoutes({ app, store }: RouteContext): void {
  const gs = getGoogleStore(store);

  app.get("/gmail/v1/users/:userId/settings/filters", (c) => {
    const authEmail = requireGmailUser(c);
    if (authEmail instanceof Response) return authEmail;

    return c.json({
      filter: listFiltersForUser(gs, authEmail).map((filter) => formatFilterResource(filter)),
    });
  });

  app.post("/gmail/v1/users/:userId/settings/filters", async (c) => {
    const authEmail = requireGmailUser(c);
    if (authEmail instanceof Response) return authEmail;

    const body = await parseGoogleBody(c);
    const criteria = getRecord(body, "criteria") ?? {};
    const action = getRecord(body, "action") ?? {};
    const criteriaFrom = getString(criteria, "from") ?? null;
    const addLabelIds = getStringArray(action, "addLabelIds");
    const removeLabelIds = getStringArray(action, "removeLabelIds");
    const forward = getString(action, "forward")?.trim() || null;

    if (addLabelIds.length === 0 && removeLabelIds.length === 0 && !forward) {
      return googleApiError(c, 400, "Filter actions are required.", "invalidArgument", "INVALID_ARGUMENT");
    }

    // The forwarding guide: "You must create a forwarding address before using it", and only a verified one forwards.
    if (forward && !isVerifiedForwardingAddress(gs, authEmail, forward)) {
      return notVerified(c);
    }

    const missingLabelIds = findMissingLabelIds(gs, authEmail, [...addLabelIds, ...removeLabelIds]);
    if (missingLabelIds.length > 0) {
      return googleApiError(
        c,
        400,
        `Invalid label IDs: ${missingLabelIds.join(", ")}`,
        "invalidArgument",
        "INVALID_ARGUMENT",
      );
    }

    if (
      findMatchingFilter(gs, {
        user_email: authEmail,
        criteria_from: criteriaFrom,
        add_label_ids: addLabelIds,
        remove_label_ids: removeLabelIds,
        forward,
      })
    ) {
      return googleApiError(c, 400, "Filter already exists", "failedPrecondition", "FAILED_PRECONDITION");
    }

    const filter = createFilterRecord(gs, {
      user_email: authEmail,
      criteria_from: criteriaFrom,
      add_label_ids: addLabelIds,
      remove_label_ids: removeLabelIds,
      forward,
    });

    return c.json(formatFilterResource(filter));
  });

  app.get("/gmail/v1/users/:userId/settings/filters/:id", (c) => {
    const authEmail = requireGmailUser(c);
    if (authEmail instanceof Response) return authEmail;

    const filter = getFilterById(gs, authEmail, c.req.param("id"));
    if (!filter) return notFound(c);
    return c.json(formatFilterResource(filter));
  });

  app.delete("/gmail/v1/users/:userId/settings/filters/:id", (c) => {
    const authEmail = requireGmailUser(c);
    if (authEmail instanceof Response) return authEmail;

    const filter = getFilterById(gs, authEmail, c.req.param("id"));
    if (!filter) return notFound(c);

    gs.filters.delete(filter.id);
    return c.body(null, 204);
  });

  app.get("/gmail/v1/users/:userId/settings/forwardingAddresses", (c) => {
    const authEmail = requireGmailUser(c);
    if (authEmail instanceof Response) return authEmail;

    return c.json({ forwardingAddresses: listForwardingAddresses(gs, authEmail).map(formatForwardingAddress) });
  });

  app.post("/gmail/v1/users/:userId/settings/forwardingAddresses", async (c) => {
    const authEmail = requireGmailUser(c);
    if (authEmail instanceof Response) return authEmail;

    const address = getString(await parseGoogleBody(c), "forwardingEmail")?.trim();
    if (!address || !address.includes("@")) {
      return googleApiError(c, 400, "Invalid forwarding email address.", "invalidArgument", "INVALID_ARGUMENT");
    }
    if (findForwardingAddress(gs, authEmail, address)) {
      return googleApiError(c, 409, "Forwarding address already exists.", "alreadyExists", "ALREADY_EXISTS");
    }
    return c.json(formatForwardingAddress(createForwardingAddress(gs, authEmail, address)));
  });

  app.get("/gmail/v1/users/:userId/settings/forwardingAddresses/:forwardingEmail", (c) => {
    const authEmail = requireGmailUser(c);
    if (authEmail instanceof Response) return authEmail;

    const entry = findForwardingAddress(gs, authEmail, c.req.param("forwardingEmail"));
    return entry ? c.json(formatForwardingAddress(entry)) : notFound(c);
  });

  app.delete("/gmail/v1/users/:userId/settings/forwardingAddresses/:forwardingEmail", (c) => {
    const authEmail = requireGmailUser(c);
    if (authEmail instanceof Response) return authEmail;

    const entry = findForwardingAddress(gs, authEmail, c.req.param("forwardingEmail"));
    if (!entry) return notFound(c);
    gs.forwardingAddresses.delete(entry.id);
    return c.body(null, 204);
  });

  app.get("/gmail/v1/users/:userId/settings/autoForwarding", (c) => {
    const authEmail = requireGmailUser(c);
    if (authEmail instanceof Response) return authEmail;

    return c.json(formatAutoForwarding(getAutoForwarding(gs, authEmail)));
  });

  app.put("/gmail/v1/users/:userId/settings/autoForwarding", async (c) => {
    const authEmail = requireGmailUser(c);
    if (authEmail instanceof Response) return authEmail;

    const body = await parseGoogleBody(c);
    if (body.enabled !== true) {
      return c.json(
        formatAutoForwarding(
          setAutoForwarding(gs, authEmail, { enabled: false, email_address: null, disposition: null }),
        ),
      );
    }

    // "A verified forwarding address must be specified when auto-forwarding is enabled."
    const address = getString(body, "emailAddress")?.trim();
    if (!address || !isVerifiedForwardingAddress(gs, authEmail, address)) return notVerified(c);
    // The forwarding guide: `disposition` cannot be `dispositionUnspecified`, its default.
    const disposition = getString(body, "disposition");
    if (!AUTO_FORWARDING_DISPOSITIONS.some((value) => value === disposition)) {
      return googleApiError(c, 400, "Invalid disposition.", "invalidArgument", "INVALID_ARGUMENT");
    }

    const entry = findForwardingAddress(gs, authEmail, address)!;
    const before = getAutoForwarding(gs, authEmail);
    if (
      !isInAccountDomain(gs, authEmail, entry.forwarding_email) &&
      !(before?.enabled && before.email_address === entry.forwarding_email)
    ) {
      recordForwardingOutOfDomain(c, store, authEmail, entry.forwarding_email);
    }
    return c.json(
      formatAutoForwarding(
        setAutoForwarding(gs, authEmail, {
          enabled: true,
          email_address: entry.forwarding_email,
          disposition: disposition!,
        }),
      ),
    );
  });

  app.get("/gmail/v1/users/:userId/settings/delegates", (c) => {
    const authEmail = requireGmailUser(c);
    if (authEmail instanceof Response) return authEmail;

    // "If an account doesn't have delegates, this field doesn't appear."
    const delegates = listDelegates(gs, authEmail);
    return c.json(delegates.length > 0 ? { delegates: delegates.map(formatDelegate) } : {});
  });

  app.post("/gmail/v1/users/:userId/settings/delegates", async (c) => {
    const authEmail = requireGmailUser(c);
    if (authEmail instanceof Response) return authEmail;

    const delegateEmail = getString(await parseGoogleBody(c), "delegateEmail")?.trim();
    if (!delegateEmail || !isSameOrganizationUser(gs, authEmail, delegateEmail)) {
      return googleApiError(c, 400, "Invalid delegate.", "invalidArgument", "INVALID_ARGUMENT");
    }
    if (findDelegate(gs, authEmail, delegateEmail)) {
      return googleApiError(c, 409, "Delegate already exists.", "alreadyExists", "ALREADY_EXISTS");
    }
    return c.json(formatDelegate(createDelegate(gs, authEmail, delegateEmail)));
  });

  app.get("/gmail/v1/users/:userId/settings/delegates/:delegateEmail", (c) => {
    const authEmail = requireGmailUser(c);
    if (authEmail instanceof Response) return authEmail;

    const entry = findDelegate(gs, authEmail, c.req.param("delegateEmail"));
    return entry ? c.json(formatDelegate(entry)) : notFound(c);
  });

  app.delete("/gmail/v1/users/:userId/settings/delegates/:delegateEmail", (c) => {
    const authEmail = requireGmailUser(c);
    if (authEmail instanceof Response) return authEmail;

    const entry = findDelegate(gs, authEmail, c.req.param("delegateEmail"));
    if (!entry) return notFound(c);
    gs.delegates.delete(entry.id);
    return c.body(null, 204);
  });

  app.get("/gmail/v1/users/:userId/settings/sendAs", (c) => {
    const authEmail = requireGmailUser(c);
    if (authEmail instanceof Response) return authEmail;

    return c.json({
      sendAs: listSendAsForUser(gs, authEmail).map((entry) => formatSendAsResource(entry)),
    });
  });
}

function notFound(c: Context) {
  return googleApiError(c, 404, "Requested entity was not found.", "notFound", "NOT_FOUND");
}

function notVerified(c: Context) {
  return googleApiError(c, 400, "Forwarding address is not verified.", "failedPrecondition", "FAILED_PRECONDITION");
}
