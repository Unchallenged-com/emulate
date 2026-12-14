import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createServer, type AddressInfo, type Server } from "node:net";
import {
  Hono,
  Store,
  WebhookDispatcher,
  authMiddleware,
  createApiErrorHandler,
  createErrorHandler,
  type TokenMap,
} from "@emulators/core";
import { googlePlugin, seedFromConfig, type GoogleSeedConfig } from "../index.js";

const base = "http://localhost:4000";
const users = ["alice", "bob", "carol", "dan"];

/** An SMTP server that accepts every message and records each transaction's commands and data. */
function startSmtpServer() {
  const transactions: Array<{ commands: string[]; data: string }> = [];
  const server = createServer((socket) => {
    let current = { commands: [] as string[], data: "" };
    let inData = false;
    let buffer = "";
    socket.write("220 relay.test ESMTP\r\n");
    socket.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      let end: number;
      while ((end = buffer.indexOf("\r\n")) >= 0) {
        const line = buffer.slice(0, end);
        buffer = buffer.slice(end + 2);
        if (inData) {
          if (line === ".") {
            inData = false;
            transactions.push(current);
            current = { commands: [], data: "" };
            socket.write("250 2.0.0 queued\r\n");
          } else current.data += `${line}\r\n`;
          continue;
        }
        current.commands.push(line);
        if (line.startsWith("EHLO")) socket.write("250 relay.test\r\n");
        else if (line === "DATA") {
          inData = true;
          socket.write("354 go ahead\r\n");
        } else if (line === "QUIT") socket.end("221 bye\r\n");
        else socket.write("250 OK\r\n");
      }
    });
  });
  return new Promise<{ server: Server; port: number; transactions: typeof transactions }>((resolve) =>
    server.listen(0, "127.0.0.1", () =>
      resolve({ server, port: (server.address() as AddressInfo).port, transactions }),
    ),
  );
}

function createTestApp(config: GoogleSeedConfig = {}) {
  const store = new Store();
  const tokenMap: TokenMap = new Map(
    users.map((name, i) => [`token-${name}`, { login: `${name}@example.com`, id: i + 1, scopes: [] }]),
  );
  const app = new Hono();
  app.onError(createApiErrorHandler());
  app.use("*", createErrorHandler());
  app.use("*", authMiddleware(tokenMap));
  googlePlugin.register(app as any, store, new WebhookDispatcher(), base, tokenMap);
  googlePlugin.seed?.(store, base);
  seedFromConfig(store, base, { users: users.map((name) => ({ email: `${name}@example.com` })), ...config });

  async function call(user: string, path: string, method = "GET", body?: unknown) {
    const res = await app.request(`${base}/gmail/v1/users/me${path}`, {
      method,
      headers: { Authorization: `Bearer token-${user}`, "Content-Type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    return { status: res.status, body: (await res.json().catch(() => null)) as any };
  }

  async function autoForward(user: string, emailAddress: string, disposition = "leaveInInbox") {
    await call(user, "/settings/forwardingAddresses", "POST", { forwardingEmail: emailAddress });
    const res = await call(user, "/settings/autoForwarding", "PUT", { enabled: true, emailAddress, disposition });
    expect(res.status).toBe(200);
  }

  async function send(from: string, to: string, subject: string) {
    const res = await call(from, "/messages/send", "POST", { to, subject, body_text: `${subject} body` });
    expect(res.status).toBe(200);
  }

  const header = (message: any, name: string) =>
    message.payload.headers.find((h: { name: string }) => h.name.toLowerCase() === name.toLowerCase())?.value;

  /** The messages with that subject the user received, as full resources. */
  async function received(user: string, subject: string) {
    const list = await call(user, "/messages?includeSpamTrash=true&maxResults=500");
    const messages = await Promise.all(
      (list.body.messages ?? []).map(async ({ id }: { id: string }) => (await call(user, `/messages/${id}`)).body),
    );
    return messages.filter((message) => !message.labelIds.includes("SENT") && header(message, "Subject") === subject);
  }

  return { call, autoForward, send, received, header };
}

describe("Gmail auto-forwarding of delivered messages", () => {
  it("forwards each delivered message to a user's address, keeping the original sender", async () => {
    const { autoForward, send, received, header } = createTestApp();
    await autoForward("bob", "carol@example.com");
    await send("alice", "bob@example.com", "Quarterly numbers");

    const [bobCopy] = await received("bob", "Quarterly numbers");
    expect(bobCopy.labelIds).toEqual(expect.arrayContaining(["INBOX", "UNREAD"]));
    const [carolCopy] = await received("carol", "Quarterly numbers");
    expect(carolCopy.labelIds).toEqual(expect.arrayContaining(["INBOX", "UNREAD"]));
    expect(header(carolCopy, "From")).toBe("alice@example.com");
    expect(header(carolCopy, "To")).toBe("bob@example.com");
  });

  it("leaves the user's own copy as the disposition says", async () => {
    const { autoForward, send, received } = createTestApp();
    const expected: Record<string, (labels: string[]) => void> = {
      leaveInInbox: (labels) => expect(labels).toEqual(expect.arrayContaining(["INBOX", "UNREAD"])),
      archive: (labels) => expect(labels).not.toContain("INBOX"),
      trash: (labels) => expect(labels).toContain("TRASH"),
      markRead: (labels) => {
        expect(labels).toContain("INBOX");
        expect(labels).not.toContain("UNREAD");
      },
    };
    for (const disposition of Object.keys(expected)) {
      await autoForward("bob", "carol@example.com", disposition);
      await send("alice", "bob@example.com", `Disposition ${disposition}`);
      const [bobCopy] = await received("bob", `Disposition ${disposition}`);
      expected[disposition](bobCopy.labelIds);
      expect(await received("carol", `Disposition ${disposition}`)).toHaveLength(1);
    }
  });

  it("stops forwarding once disabled or once the address is deleted", async () => {
    const { call, autoForward, send, received } = createTestApp();
    await autoForward("bob", "carol@example.com");
    await call("bob", "/settings/autoForwarding", "PUT", { enabled: false });
    await send("alice", "bob@example.com", "After disabling");
    expect(await received("carol", "After disabling")).toHaveLength(0);

    await autoForward("bob", "carol@example.com");
    await call("bob", "/settings/forwardingAddresses/carol@example.com", "DELETE");
    await send("alice", "bob@example.com", "After deleting");
    expect(await received("carol", "After deleting")).toHaveLength(0);
  });

  it("does not forward a forwarded message again", async () => {
    const { autoForward, send, received } = createTestApp();
    await autoForward("bob", "carol@example.com");
    await autoForward("carol", "bob@example.com");
    await send("alice", "bob@example.com", "No loop");
    expect(await received("bob", "No loop")).toHaveLength(1);
    expect(await received("carol", "No loop")).toHaveLength(1);
  });
});

describe("Gmail filters that forward delivered messages", () => {
  it("forwards only the messages the filter matches", async () => {
    const { call, send, received } = createTestApp();
    await call("bob", "/settings/forwardingAddresses", "POST", { forwardingEmail: "carol@example.com" });
    const filter = await call("bob", "/settings/filters", "POST", {
      criteria: { from: "alice@example.com" },
      action: { forward: "carol@example.com" },
    });
    expect(filter.status).toBe(200);

    await send("alice", "bob@example.com", "From Alice");
    await send("dan", "bob@example.com", "From Dan");
    expect(await received("carol", "From Alice")).toHaveLength(1);
    expect(await received("carol", "From Dan")).toHaveLength(0);
    expect(await received("bob", "From Alice")).toHaveLength(1);
  });

  it("forwards once when the filter and auto-forwarding name the same address", async () => {
    const { call, autoForward, send, received } = createTestApp();
    await autoForward("bob", "carol@example.com");
    await call("bob", "/settings/filters", "POST", {
      criteria: { from: "alice@example.com" },
      action: { forward: "carol@example.com" },
    });
    await send("alice", "bob@example.com", "Once");
    expect(await received("carol", "Once")).toHaveLength(1);
  });
  it("leaves a message only a filter forwards in the inbox, whatever auto-forwarding's disposition", async () => {
    const { call, autoForward, send, received } = createTestApp();
    await autoForward("bob", "dan@example.com", "trash");
    await call("bob", "/settings/forwardingAddresses/dan@example.com", "DELETE");
    await call("bob", "/settings/forwardingAddresses", "POST", { forwardingEmail: "carol@example.com" });
    await call("bob", "/settings/filters", "POST", {
      criteria: { from: "alice@example.com" },
      action: { forward: "carol@example.com" },
    });
    await send("alice", "bob@example.com", "Filtered only");
    const [bobCopy] = await received("bob", "Filtered only");
    expect(bobCopy.labelIds).toEqual(expect.arrayContaining(["INBOX", "UNREAD"]));
    expect(await received("carol", "Filtered only")).toHaveLength(1);
    expect(await received("dan", "Filtered only")).toHaveLength(0);
  });
});

describe("Gmail forwarding outside the emulator", () => {
  let smtp: Awaited<ReturnType<typeof startSmtpServer>>;

  beforeEach(async () => {
    smtp = await startSmtpServer();
  });

  afterEach(() => {
    smtp.server.close();
  });

  it("relays a forwarded message with the forwarding user as envelope sender", async () => {
    const { call, send } = createTestApp({
      smtp_relay: { host: "127.0.0.1", port: smtp.port, helo: "emulator.test" },
      forwarding_addresses: [{ user_email: "bob@example.com", forwarding_email: "archive@elsewhere.test" }],
    });
    const enabled = await call("bob", "/settings/autoForwarding", "PUT", {
      enabled: true,
      emailAddress: "archive@elsewhere.test",
      disposition: "leaveInInbox",
    });
    expect(enabled.status).toBe(200);
    await send("alice", "bob@example.com", "Leaving the building");

    for (let i = 0; i < 200 && smtp.transactions.length === 0; i++) await new Promise((r) => setTimeout(r, 10));
    expect(smtp.transactions).toHaveLength(1);
    expect(smtp.transactions[0].commands).toEqual([
      "EHLO emulator.test",
      "MAIL FROM:<bob@example.com>",
      "RCPT TO:<archive@elsewhere.test>",
      "DATA",
    ]);
    expect(smtp.transactions[0].data).toMatch(/^From: alice@example\.com\r$/m);
    expect(smtp.transactions[0].data).toMatch(/^Subject: Leaving the building\r$/m);
  });
});
