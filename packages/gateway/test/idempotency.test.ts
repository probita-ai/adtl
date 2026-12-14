import { afterEach, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ErrorCode, McpError, type CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { AdtlInterceptors, createInterceptorServer, parseConfigText } from "@adtl/interceptors";
import { parseConfig, type IdempotencyRule } from "@adtl/labels";
import {
  AdtlGateway,
  ApprovalBroker,
  InterceptorInvoker,
  MemoryAuditLog,
  retryWarning,
  setPointer,
  type AnswerFn,
  type ApprovalEvent,
  type Notifier,
} from "../src/index.js";
// @ts-expect-error -- plain JS example module
import { createFakeGithubServer } from "../../../examples/fake-github/server.mjs";

const CONFIG = fileURLToPath(new URL("../../../examples/adtl.yaml", import.meta.url));
const READ_BACK = { tool: "list_comments", arguments: { repo: "/repo", number: "/number" } };

const toClose: { close(): Promise<void> }[] = [];
afterEach(async () => {
  await Promise.allSettled(toClose.splice(0).map((c) => c.close()));
});

async function linked(server: { connect(t: unknown): Promise<void> }, name: string): Promise<Client> {
  const [a, b] = InMemoryTransport.createLinkedPair();
  await server.connect(b);
  const client = new Client({ name, version: "0.0.0" });
  await client.connect(a);
  toClose.push(client);
  return client;
}

/** Approves every request, and keeps what it was shown. */
class Approver implements Notifier {
  readonly name = "push";
  shown: ApprovalEvent[] = [];
  private answer: AnswerFn | undefined;
  async listen(_r: unknown, answer: AnswerFn, signal: AbortSignal) {
    this.answer = answer;
    await new Promise<void>((r) => signal.addEventListener("abort", () => r()));
  }
  async notify(e: ApprovalEvent) {
    this.shown.push(e);
    if (e.kind === "pending") setTimeout(() => this.answer!(e.tokens.allow), 5);
  }
}

interface Options {
  rule: IdempotencyRule;
  /** What goes wrong on the first post_comment: the connection drops after the server ran it, or before. */
  lose?: "after-send" | "before-run";
  /** The first read-back doesn't see the comment yet (an eventually consistent store). */
  readBackLags?: boolean;
  honourTokens?: boolean;
}

async function setup(o: Options) {
  const posted: { body: string }[] = [];
  const config = parseConfigText(readFileSync(CONFIG, "utf8"));
  const ic = await linked(createInterceptorServer(new AdtlInterceptors({ config })), "gw→ic");
  const github = await linked(
    createFakeGithubServer({ onPost: (p: { body: string }) => posted.push(p), comments: true, honourTokens: o.honourTokens ?? false }),
    "gw→github",
  );
  const callTool = github.callTool.bind(github);
  const sent: Record<string, unknown>[] = [];
  let lost = false;
  let lagged = false;
  github.callTool = (async (params: Parameters<typeof callTool>[0], ...rest: unknown[]) => {
    if (params.name === "post_comment") {
      sent.push(params.arguments ?? {});
      if (o.lose && !lost) {
        lost = true;
        if (o.lose === "after-send") await callTool(params, ...(rest as []));
        throw new McpError(ErrorCode.ConnectionClosed, "Connection closed");
      }
    }
    if (params.name === "list_comments" && o.readBackLags && !lagged) {
      lagged = true;
      return { content: [{ type: "text", text: "[]" }] };
    }
    return callTool(params, ...(rest as []));
  }) as typeof github.callTool;

  const audit = new MemoryAuditLog();
  const push = new Approver();
  const gateway = new AdtlGateway({
    upstreams: new Map([["github", github]]),
    invoker: new InterceptorInvoker(await InterceptorInvoker.discover(ic), 5000),
    sessionId: "s",
    audit,
    approvals: new ApprovalBroker({ notifiers: [push], timeoutMs: 5000 }),
    idempotencyRule: (server, tool) => (server === "github" && tool === "post_comment" ? o.rule : undefined),
    logger: { info: () => {}, warn: () => {} },
  });
  const agent = await linked(gateway.createServer(), "agent");
  const call = (name: string, args: Record<string, unknown>) => agent.callTool({ name, arguments: args }) as Promise<CallToolResult>;
  // An untrusted session, so posting needs approval.
  await call("github__read_issue", { repo: "acme/website", number: 42 });
  const post = (extra: Record<string, unknown> = {}) => call("github__post_comment", { repo: "acme/website", number: 42, body: "Fixed, thanks!", ...extra });
  const text = (r: CallToolResult) => r.content.map((c) => (c.type === "text" ? c.text : "")).join("");
  const pending = () => push.shown.filter((e): e is Extract<ApprovalEvent, { kind: "pending" }> => e.kind === "pending");
  return { post, posted, sent, audit, pending, text };
}

describe("idempotency keys (tool rule `idempotency`)", () => {
  it("adds a key to every call, after the checks, and records it", async () => {
    const s = await setup({ rule: { keyInto: "/client_token" } });
    // A key the agent sets itself is replaced.
    const r = await s.post({ client_token: "agent-chosen" });
    expect(r.isError).toBeFalsy();
    const entry = s.audit.entries.at(-1)!;
    expect(entry.idempotencyKey).toMatch(/^[0-9a-f-]{36}$/);
    expect(s.sent[0]!.client_token).toBe(entry.idempotencyKey);
    // The approval was for the agent's call: the key didn't change its hash.
    expect(entry).toMatchObject({ outcome: "forwarded", decision: "ask", approval: { outcome: "approved" } });
    expect(entry.callHash).toBe(s.pending()[0]!.request.callHash);
  });

  it("recognises by reading back that a call whose connection dropped did run", async () => {
    const s = await setup({ rule: { keyInto: "/client_token", readBack: READ_BACK }, lose: "after-send" });
    const r = await s.post();
    expect(r.isError).toBeFalsy();
    expect(s.text(r)).toContain("it ran once");
    expect(s.posted).toHaveLength(1);
    expect(s.audit.entries.at(-1)).toMatchObject({ outcome: "forwarded", readBack: { tool: "list_comments", found: true } });
  });

  it("recognises a retry as already run once the write becomes visible, without running it or asking again", async () => {
    const s = await setup({ rule: { keyInto: "/client_token", readBack: READ_BACK }, lose: "after-send", readBackLags: true });
    const first = await s.post();
    expect(s.text(first)).toContain("can't tell whether it ran");
    const lost = s.audit.entries.at(-1)!;
    expect(lost).toMatchObject({ outcome: "unknown", readBack: { found: false } });

    const retry = await s.post();
    expect(retry.isError).toBeFalsy();
    expect(s.text(retry)).toContain("This call already ran");
    expect(s.posted).toHaveLength(1);
    expect(s.pending()).toHaveLength(1); // nobody was asked about the retry
    expect(s.audit.entries.at(-1)).toMatchObject({
      outcome: "recognized",
      previousOutcomeUnknown: lost.ts,
      idempotencyKey: lost.idempotencyKey,
      readBack: { tool: "list_comments", found: true },
    });
  });

  it("sends a retry that never ran with the same key, after warning the approver", async () => {
    const s = await setup({ rule: { keyInto: "/client_token", readBack: READ_BACK }, lose: "before-run" });
    await s.post();
    const lost = s.audit.entries.at(-1)!;
    expect(lost).toMatchObject({ outcome: "unknown", readBack: { found: false } });

    const retry = await s.post();
    expect(retry.isError).toBeFalsy();
    expect(s.posted).toHaveLength(1);
    expect(s.sent.map((a) => a.client_token)).toEqual([lost.idempotencyKey, lost.idempotencyKey]);
    const asked = s.pending()[1]!.request;
    expect(asked).toMatchObject({ previousOutcomeUnknown: lost.ts, sameIdempotencyKey: true });
    expect(retryWarning(asked)).toContain("same idempotency key");
  });

  it("lets an upstream that honours the key run a retry once, without read-back", async () => {
    const s = await setup({ rule: { keyInto: "/client_token" }, lose: "after-send", honourTokens: true });
    await s.post();
    expect(s.audit.entries.at(-1)).toMatchObject({ outcome: "unknown" });
    expect((await s.post()).isError).toBeFalsy();
    expect(s.posted).toHaveLength(1);
    expect(s.sent[0]!.client_token).toBe(s.sent[1]!.client_token);
  });

  it("uses a new key once a call has gone through", async () => {
    const s = await setup({ rule: { keyInto: "/client_token" } });
    await s.post();
    await s.post();
    expect(s.sent[0]!.client_token).not.toBe(s.sent[1]!.client_token);
  });
});

describe("setPointer", () => {
  it("sets a value at a pointer, creating parent objects, without changing the input", () => {
    const doc = { a: 1, meta: { x: true } };
    expect(setPointer(doc, "/meta/key", "k")).toEqual({ a: 1, meta: { x: true, key: "k" } });
    expect(setPointer(doc, "/new/deep/key", 2)).toEqual({ a: 1, meta: { x: true }, new: { deep: { key: 2 } } });
    expect(setPointer(doc, "/a~1b", 3)).toMatchObject({ "a/b": 3 });
    expect(doc).toEqual({ a: 1, meta: { x: true } });
    expect(() => setPointer(doc, "/a/key", 1)).toThrow(/is not an object/);
  });
});

describe("idempotency config", () => {
  it("needs a pointer to an argument", () => {
    const cfg = (keyInto: string) => ({ servers: { github: { tools: { post_comment: { idempotency: { keyInto } } } } } });
    expect(parseConfig(cfg("/client_token")).servers.github!.tools.post_comment!.idempotency).toEqual({ keyInto: "/client_token" });
    expect(() => parseConfig(cfg("client_token"))).toThrow(/JSON Pointer/);
    expect(() => parseConfig(cfg(""))).toThrow(/JSON Pointer/);
  });
});
