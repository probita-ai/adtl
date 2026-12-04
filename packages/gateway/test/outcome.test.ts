import { afterEach, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ErrorCode, McpError, type CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { AdtlInterceptors, createInterceptorServer, parseConfigText } from "@adtl/interceptors";
import {
  AdtlGateway,
  ApprovalBroker,
  InterceptorInvoker,
  MemoryAuditLog,
  outcomeUnknown,
  retryWarning,
  type AnswerFn,
  type ApprovalEvent,
  type Notifier,
} from "../src/index.js";
// @ts-expect-error -- plain JS example module
import { createFakeGithubServer } from "../../../examples/fake-github/server.mjs";

const CONFIG = fileURLToPath(new URL("../../../examples/adtl.yaml", import.meta.url));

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

/**
 * The fake GitHub server behind a connection that fails the way `failure`
 * says on the first post_comment: after the upstream ran it, or as the
 * upstream's own error answer.
 */
async function setup(failure: "connection-lost-after-send" | "upstream-error") {
  const posted: unknown[] = [];
  const config = parseConfigText(readFileSync(CONFIG, "utf8"));
  const ic = await linked(createInterceptorServer(new AdtlInterceptors({ config })), "gw→ic");
  const github = await linked(createFakeGithubServer({ onPost: (p: unknown) => posted.push(p) }), "gw→github");
  const callTool = github.callTool.bind(github);
  let failed = false;
  github.callTool = (async (params: Parameters<typeof callTool>[0], ...rest: unknown[]) => {
    if (params.name === "post_comment" && !failed) {
      failed = true;
      if (failure === "upstream-error") throw new McpError(ErrorCode.InvalidParams, "issue is locked");
      await callTool(params, ...(rest as []));
      throw new McpError(ErrorCode.ConnectionClosed, "Connection closed");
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
    logger: { info: () => {}, warn: () => {} },
  });
  const agent = await linked(gateway.createServer(), "agent");
  const call = (name: string, args: Record<string, unknown>) => agent.callTool({ name, arguments: args }) as Promise<CallToolResult>;
  await call("github__read_issue", { repo: "acme/website", number: 42 });
  const post = () => call("github__post_comment", { repo: "acme/website", number: 42, body: "Fixed, thanks!" });
  const text = (r: CallToolResult) => r.content.map((c) => (c.type === "text" ? c.text : "")).join("");
  const pending = () => push.shown.filter((e): e is Extract<ApprovalEvent, { kind: "pending" }> => e.kind === "pending");
  return { post, posted, audit, pending, text };
}

describe("calls whose outcome is unknown", () => {
  it("logs a call that may have run as unknown, never as blocked or an upstream error", async () => {
    const s = await setup("connection-lost-after-send");
    const r = await s.post();
    expect(r.isError).toBe(true);
    expect(s.text(r)).toContain("can't tell whether it ran");
    expect(s.text(r)).toContain("trying again needs a new approval");
    // It did run upstream; the gateway just can't know that.
    expect(s.posted).toHaveLength(1);
    expect(s.audit.entries.at(-1)).toMatchObject({ outcome: "unknown", decision: "ask", approval: { outcome: "approved" }, reason: "MCP error -32000: Connection closed" });
  });

  it("warns the approver when the identical call is asked again, and records it", async () => {
    const s = await setup("connection-lost-after-send");
    await s.post();
    const firstAt = s.audit.entries.at(-1)!.ts;
    expect(s.pending()[0]!.request.previousOutcomeUnknown).toBeUndefined();

    const again = await s.post();
    expect(again.isError).toBeFalsy();
    expect(s.pending()[1]!.request.previousOutcomeUnknown).toBe(firstAt);
    expect(retryWarning(s.pending()[1]!.request)).toContain("may already have run");
    expect(s.audit.entries.at(-1)).toMatchObject({ outcome: "forwarded", previousOutcomeUnknown: firstAt });

    // Once an identical call has gone through, the warning is gone.
    await s.post();
    expect(s.pending()[2]!.request.previousOutcomeUnknown).toBeUndefined();
  });

  it("keeps an error the upstream answered with as an upstream error", async () => {
    const s = await setup("upstream-error");
    const r = await s.post();
    expect(s.text(r)).toContain("returned an error: MCP error -32602: issue is locked");
    expect(s.posted).toHaveLength(0);
    expect(s.audit.entries.at(-1)).toMatchObject({ outcome: "upstream_error" });
    await s.post();
    expect(s.pending()[1]!.request.previousOutcomeUnknown).toBeUndefined();
  });
});

describe("outcomeUnknown", () => {
  it("is true for lost connections, timeouts and errors that aren't the upstream's answer", () => {
    expect(outcomeUnknown(new McpError(ErrorCode.ConnectionClosed, "closed"))).toBe(true);
    expect(outcomeUnknown(new McpError(ErrorCode.RequestTimeout, "timed out"))).toBe(true);
    expect(outcomeUnknown(new Error("socket hang up"))).toBe(true);
    expect(outcomeUnknown(new McpError(ErrorCode.InvalidParams, "bad"))).toBe(false);
    expect(outcomeUnknown(new McpError(ErrorCode.InternalError, "upstream failed"))).toBe(false);
  });
});
