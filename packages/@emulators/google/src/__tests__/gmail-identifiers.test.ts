import { describe, expect, it } from "vitest";
import { Hono, Store, WebhookDispatcher, authMiddleware, type TokenMap } from "@emulators/core";
import { googlePlugin, seedFromConfig } from "../index.js";
import { buildRawMessage } from "../helpers.js";

const base = "http://localhost:4000";
const GMAIL_ID = /^[1-9a-f][0-9a-f]{15}$/;
const GMAIL_MESSAGE_ID = /^<CA[A-Za-z0-9_-]{49}@mail\.gmail\.com>$/;

function createTestApp() {
  const store = new Store();
  const tokenMap: TokenMap = new Map([
    ["alice-token", { login: "alice@example.com", id: 1, scopes: ["https://mail.google.com/"] }],
  ]);
  const app = new Hono();
  app.use("*", authMiddleware(tokenMap));
  googlePlugin.register(app as any, store, new WebhookDispatcher(), base, tokenMap);
  googlePlugin.seed?.(store, base);
  seedFromConfig(store, base, {
    users: [{ email: "alice@example.com", name: "Alice" }],
    messages: [
      {
        id: "msg_seeded",
        thread_id: "thr_seeded",
        user_email: "alice@example.com",
        from: "Bob <bob@example.com>",
        to: "alice@example.com",
        subject: "Seeded",
        body_text: "Seeded message.",
      },
    ],
  });
  return app;
}

function gmail(app: Hono, path: string, body?: unknown) {
  return app.request(`${base}/gmail/v1/users/me${path}`, {
    method: body === undefined ? "GET" : "POST",
    headers: { Authorization: "Bearer alice-token", "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

function raw(fields: { subject: string; message_id?: string; in_reply_to?: string; references?: string }): string {
  return buildRawMessage({ from: "alice@example.com", to: "carol@example.org", body_text: "Hello.", ...fields });
}

async function send(app: Hono, fields: Parameters<typeof raw>[0]) {
  const response = await gmail(app, "/messages/send", { raw: raw(fields) });
  expect(response.status).toBe(200);
  return (await response.json()) as { id: string; threadId: string };
}

async function messageIdHeader(app: Hono, id: string): Promise<string | undefined> {
  const response = await gmail(app, `/messages/${id}?format=metadata&metadataHeaders=Message-ID`);
  const message = (await response.json()) as { payload: { headers: Array<{ name: string; value: string }> } };
  return message.payload.headers.find((header) => header.name.toLowerCase() === "message-id")?.value;
}

describe("Gmail identifiers", () => {
  it("gives a new message a 16 hexadecimal digit id, and its new thread the same id", async () => {
    const app = createTestApp();
    const sent = await send(app, { subject: "First" });
    expect(sent.id).toMatch(GMAIL_ID);
    expect(sent.threadId).toBe(sent.id);

    const fetched = (await (await gmail(app, `/messages/${sent.id}`)).json()) as { id: string; threadId: string };
    expect(fetched).toMatchObject({ id: sent.id, threadId: sent.id });
    expect((await gmail(app, `/threads/${sent.id}`)).status).toBe(200);
  });

  it("gives each message its own id", async () => {
    const app = createTestApp();
    const ids = new Set<string>();
    for (let index = 0; index < 50; index += 1) ids.add((await send(app, { subject: `Message ${index}` })).id);
    expect(ids.size).toBe(50);
  });

  it("sets a Message-ID header in Gmail's form when the message has none", async () => {
    const app = createTestApp();
    const sent = await send(app, { subject: "No Message-ID" });
    const header = await messageIdHeader(app, sent.id);
    expect(header).toMatch(GMAIL_MESSAGE_ID);

    const rawResponse = await gmail(app, `/messages/${sent.id}?format=raw`);
    const rawMessage = Buffer.from(((await rawResponse.json()) as { raw: string }).raw, "base64url").toString();
    expect(rawMessage).toContain(`Message-ID: ${header}`);
    expect(rawMessage).not.toContain("emulate.google.local");
  });

  it("keeps a Message-ID the client set, and threads a reply to it", async () => {
    const app = createTestApp();
    const first = await send(app, { subject: "Original", message_id: "<original-1@example.org>" });
    expect(await messageIdHeader(app, first.id)).toBe("<original-1@example.org>");

    const generated = await send(app, { subject: "Generated" });
    const generatedHeader = (await messageIdHeader(app, generated.id))!;
    const reply = await send(app, {
      subject: "Re: Generated",
      in_reply_to: generatedHeader,
      references: generatedHeader,
    });
    expect(reply.id).not.toBe(generated.id);
    expect(reply.threadId).toBe(generated.id);
  });

  it("keeps the ids a seed config gives", async () => {
    const app = createTestApp();
    const seeded = (await (await gmail(app, "/messages/msg_seeded")).json()) as { id: string; threadId: string };
    expect(seeded).toMatchObject({ id: "msg_seeded", threadId: "thr_seeded" });
  });
});
