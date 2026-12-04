import { afterEach, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { AdtlInterceptors, createInterceptorServer, parseConfigText } from "@adtl/interceptors";
import { parseConfig, type SnapshotRule } from "@adtl/labels";
import {
  AdtlGateway,
  ApprovalBroker,
  InterceptorInvoker,
  MemoryAuditLog,
  resolvePointer,
  type AnswerFn,
  type ApprovalEvent,
  type Notifier,
} from "../src/index.js";
// @ts-expect-error -- plain JS example module
import { createFakeGithubServer } from "../../../examples/fake-github/server.mjs";

const CONFIG = fileURLToPath(new URL("../../../examples/adtl.yaml", import.meta.url));
const ISSUE_RULE: SnapshotRule = { tool: "read_issue", arguments: { repo: "/repo", number: "/number" } };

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

/** A human who approves every request, after `beforeAnswer` runs (e.g. someone edits the issue meanwhile). */
class Approver implements Notifier {
  readonly name = "push";
  pending = 0;
  private answer: AnswerFn | undefined;
  constructor(private readonly beforeAnswer: () => void = () => {}) {}
  async listen(_r: unknown, answer: AnswerFn, signal: AbortSignal) {
    this.answer = answer;
    await new Promise<void>((r) => signal.addEventListener("abort", () => r()));
  }
  async notify(e: ApprovalEvent) {
    if (e.kind !== "pending") return;
    this.pending++;
    setTimeout(() => {
      this.beforeAnswer();
      this.answer!(e.tokens.allow);
    }, 5);
  }
}

async function setup(rule: SnapshotRule | undefined, beforeAnswer?: (issue: { text: string }) => void) {
  const issue = { text: "Please fix the typo on the home page." };
  const posted: unknown[] = [];
  const config = parseConfigText(readFileSync(CONFIG, "utf8"));
  const ic = await linked(createInterceptorServer(new AdtlInterceptors({ config })), "gw→ic");
  const github = await linked(createFakeGithubServer({ onPost: (p: unknown) => posted.push(p), issueText: () => issue.text }), "gw→github");
  const audit = new MemoryAuditLog();
  const push = new Approver(() => beforeAnswer?.(issue));
  const gateway = new AdtlGateway({
    upstreams: new Map([["github", github]]),
    invoker: new InterceptorInvoker(await InterceptorInvoker.discover(ic), 5000),
    sessionId: "s",
    audit,
    approvals: new ApprovalBroker({ notifiers: [push], timeoutMs: 5000 }),
    snapshotRule: (server, tool) => (server === "github" && tool === "post_comment" ? rule : undefined),
    logger: { info: () => {}, warn: () => {} },
  });
  const agent = await linked(gateway.createServer(), "agent");
  const call = (name: string, args: Record<string, unknown>) => agent.callTool({ name, arguments: args }) as Promise<CallToolResult>;
  // Read an untrusted issue, so the next public write needs approval.
  await call("github__read_issue", { repo: "acme/website", number: 42 });
  const post = () => call("github__post_comment", { repo: "acme/website", number: 42, body: "Fixed, thanks!" });
  const text = (r: CallToolResult) => r.content.map((c) => (c.type === "text" ? c.text : "")).join("");
  return { post, posted, audit, push, text };
}

describe("snapshots of what a call refers to (tool rule `snapshot`)", () => {
  it("runs the approved call when the issue is unchanged, and records both snapshots", async () => {
    const s = await setup(ISSUE_RULE);
    const r = await s.post();
    expect(r.isError).toBeFalsy();
    expect(s.posted).toHaveLength(1);
    const snap = s.audit.entries.at(-1)!.snapshot!;
    expect(snap).toMatchObject({ tool: "read_issue", before: expect.stringMatching(/^sha256:/) });
    expect(snap.after).toBe(snap.before);
    // The snapshot reads go to nobody: only the agent's own two calls are in the log.
    expect(s.audit.entries.map((e) => e.tool)).toEqual(["read_issue", "post_comment"]);
  });

  it("stops the approved call when the issue changed while the human was deciding", async () => {
    const s = await setup(ISSUE_RULE, (issue) => {
      issue.text = "Edited: now about something else entirely.";
    });
    const r = await s.post();
    expect(r.isError).toBe(true);
    expect(s.text(r)).toContain("what this call refers to changed after it was approved");
    expect(s.posted).toHaveLength(0);
    const entry = s.audit.entries.at(-1)!;
    expect(entry).toMatchObject({ outcome: "blocked", approval: { outcome: "approved" }, reason: "what this call refers to changed after it was approved" });
    expect(entry.snapshot!.after).not.toBe(entry.snapshot!.before);
  });

  it("doesn't ask anyone when it can't read what the call refers to", async () => {
    const s = await setup({ tool: "read_issue", arguments: { repo: "/repo", number: "/no_such_argument" } });
    const r = await s.post();
    expect(r.isError).toBe(true);
    expect(s.text(r)).toContain("could not read what this call refers to");
    expect(s.push.pending).toBe(0);
    expect(s.posted).toHaveLength(0);
    expect(s.audit.entries.at(-1)).toMatchObject({ outcome: "blocked", snapshot: { tool: "read_issue", error: expect.stringContaining("/no_such_argument") } });
  });

  it("leaves calls without a rule alone", async () => {
    const s = await setup(undefined, (issue) => {
      issue.text = "changed";
    });
    expect((await s.post()).isError).toBeFalsy();
    expect(s.audit.entries.at(-1)!.snapshot).toBeUndefined();
  });
});

describe("resolvePointer", () => {
  it("follows RFC 6901 pointers, including escapes and array indexes", () => {
    const doc = { a: { "b/c": [10, 20], "d~e": true }, "": 1 };
    expect(resolvePointer(doc, "")).toBe(doc);
    expect(resolvePointer(doc, "/a/b~1c/1")).toBe(20);
    expect(resolvePointer(doc, "/a/d~0e")).toBe(true);
    expect(resolvePointer(doc, "/")).toBe(1);
    expect(resolvePointer(doc, "/a/b~1c/2")).toBeUndefined();
    expect(resolvePointer(doc, "/a/b~1c/01")).toBeUndefined();
    expect(resolvePointer(doc, "/a/toString")).toBeUndefined();
  });
});

describe("snapshot config", () => {
  it("accepts a rule and rejects pointers that aren't JSON Pointers", () => {
    const cfg = (pointer: string) => ({ servers: { github: { tools: { post_comment: { snapshot: { tool: "read_issue", arguments: { number: pointer } } } } } } });
    expect(parseConfig(cfg("/number")).servers.github!.tools.post_comment!.snapshot).toEqual({ tool: "read_issue", arguments: { number: "/number" } });
    expect(() => parseConfig(cfg("number"))).toThrow(/JSON Pointer/);
  });
});
