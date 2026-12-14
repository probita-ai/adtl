/**
 * The gateway: one MCP server facing the agent, many MCP clients facing the
 * upstream servers, and the interceptors in between.
 *
 * tools/list  → every upstream's tools, renamed <upstream>__<tool>
 * tools/call  → request interceptors (adtl.policy) → upstream → response
 *               interceptors (adtl.label) → agent
 * prompts/*   → like tools: renamed <upstream>__<prompt>, results labeled
 * resources/* → URIs pass through unchanged and are routed to the upstream
 *               that lists them (or whose template matches). Results are
 *               labeled. A URI more than one upstream could serve is refused,
 *               since ADTL could not tell which server to label it as.
 *
 * When a call is stopped, the agent receives a normal tool result with
 * `isError: true` explaining why, so the model can tell the user.
 *
 * An "ask" decision holds the call and asks a human through the approval
 * broker (e.g. a phone notification). Once approved, the gateway checks the
 * call again with the confirmation in `context.confirmations` (SEP-2624
 * draft) and runs it only if every validator then allows it. Denied,
 * unanswered or undeliverable calls are stopped. Without an approval channel,
 * "ask" blocks.
 *
 * Optional Authorizers decide first whether the caller may use the tool,
 * resource or prompt at all; any denial stops the call before the policy runs.
 * The lists the agent sees leave out what an authorizer would deny, so the
 * agent doesn't try it; hiding is a convenience, and every call is still checked.
 *
 * In audit mode (the invoker runs every interceptor with `mode: "audit"`)
 * nothing is stopped or changed: calls the policy would stop are forwarded,
 * and the audit log records what would have happened.
 */
import { randomUUID } from "node:crypto";
import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { UriTemplate } from "@modelcontextprotocol/sdk/shared/uriTemplate.js";
import {
  CallToolRequestSchema,
  ErrorCode,
  GetPromptRequestSchema,
  ListPromptsRequestSchema,
  ListResourcesRequestSchema,
  ListResourceTemplatesRequestSchema,
  ListToolsRequestSchema,
  McpError,
  ReadResourceRequestSchema,
  type CallToolResult,
  type GetPromptResult,
  type Prompt,
  type ReadResourceResult,
  type Resource,
  type ResourceTemplate,
  type ServerCapabilities,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";
import type { InvocationContext } from "@adtl/interceptors";
import { callBindingHash, canonicalize, digest, toolDefinitionHash, type IdempotencyRule, type SnapshotRule } from "@adtl/labels";
import type { ApprovalBroker, ApprovalResult } from "./approvals.js";
import { ElicitationChannel, supportsElicitation } from "./elicitation.js";
import type { TotpVerifier } from "./totp.js";
import type { AuditEntry, AuditSink } from "./audit.js";
import { authorize, type AuthorizationRequest, type Authorizer, type Denial, type Principal } from "./authorizer.js";
import { TOOL_SEPARATOR } from "./config.js";
import type { Blocked, InterceptorInvoker, InterceptorRun, PhaseOutcome } from "./invoker.js";

export const GATEWAY_VERSION = "0.10.0";

/** `_meta` key on gateway-generated error results describing why a call was stopped. */
export const GATEWAY_DECISION_KEY = "adtl/gateway";

interface Route {
  upstream: string;
  tool: string;
  annotations?: Tool["annotations"];
  /** Hash of the tool's tools/list entry, which approvals are bound to. */
  definitionHash: string;
}

interface PromptRoute {
  upstream: string;
  prompt: string;
}

interface TemplateRoute {
  upstream: string;
  template: UriTemplate;
}

interface Page<T> {
  items: T[];
  nextCursor?: string | undefined;
}

export interface GatewayLogger {
  info(msg: string): void;
  warn(msg: string): void;
}

const stderrLogger: GatewayLogger = {
  info: (m) => console.error(`[adtl-gateway] ${m}`),
  warn: (m) => console.error(`[adtl-gateway] warning: ${m}`),
};

export interface AdtlGatewayOptions {
  upstreams: Map<string, Client>;
  invoker: InterceptorInvoker;
  /** One gateway process serves one agent session over stdio. */
  sessionId?: string;
  audit?: AuditSink;
  logger?: GatewayLogger;
  /** Asks humans about "ask" decisions and sends notices. */
  approvals?: ApprovalBroker;
  /** Decides whether the caller may use a tool, resource or prompt at all, before the policy. Several must all allow. */
  authorizer?: Authorizer | Authorizer[];
  /** The caller, passed to the authorizer and the interceptors. Default: anonymous. */
  principal?: Principal;
  /** Members of each role that policy rules name as `approvers:`. */
  approverRoles?: Map<string, string[]>;
  /** Also ask for approval in the MCP client, when it supports elicitation. */
  elicitApprovals?: boolean;
  /** Ask for a code from an authenticator app in the MCP client, instead of Allow or Deny. */
  totp?: TotpVerifier;
  /** The (sub-)agent this gateway serves, recorded on every audit entry. */
  agent?: { id: string; type?: string };
  /** The tool rule's `snapshot`, for tools whose arguments are references (see @adtl/labels SnapshotRule). */
  snapshotRule?: (server: string, tool: string) => SnapshotRule | undefined;
  /** The tool rule's `idempotency`, for write tools that can be retried safely (see @adtl/labels IdempotencyRule). */
  idempotencyRule?: (server: string, tool: string) => IdempotencyRule | undefined;
}

/**
 * A copy of `doc` with `value` at the RFC 6901 pointer `pointer`, creating
 * missing parent objects. Throws if a parent is not an object.
 */
export function setPointer(doc: Record<string, unknown>, pointer: string, value: unknown): Record<string, unknown> {
  const keys = pointer.slice(1).split("/").map((k) => k.replace(/~1/g, "/").replace(/~0/g, "~"));
  const set = (obj: Record<string, unknown>, i: number): Record<string, unknown> => {
    const key = keys[i]!;
    if (i === keys.length - 1) return { ...obj, [key]: value };
    const child = Object.hasOwn(obj, key) ? obj[key] : {};
    if (typeof child !== "object" || child === null || Array.isArray(child)) throw new Error(`${pointer}: ${keys.slice(0, i + 1).join("/")} is not an object`);
    return { ...obj, [key]: set(child as Record<string, unknown>, i + 1) };
  };
  return set(doc, 0);
}

/** Resolve an RFC 6901 JSON Pointer in `doc`; undefined if it doesn't resolve. */
export function resolvePointer(doc: unknown, pointer: string): unknown {
  if (pointer === "") return doc;
  let cur: unknown = doc;
  for (const raw of pointer.slice(1).split("/")) {
    const key = raw.replace(/~1/g, "/").replace(/~0/g, "~");
    if (Array.isArray(cur) && /^(0|[1-9]\d*)$/.test(key)) cur = cur[Number(key)];
    else if (typeof cur === "object" && cur !== null && !Array.isArray(cur) && Object.hasOwn(cur, key)) cur = (cur as Record<string, unknown>)[key];
    else return undefined;
  }
  return cur;
}

/**
 * Who may answer an "ask" whose rules name approver roles: someone in one of
 * the roles of every list. Sorted, for stable notifications and tests.
 */
export function eligibleApprovers(lists: string[][], roles: Map<string, string[]>): string[] {
  const sets = lists.map((list) => new Set(list.flatMap((role) => roles.get(role) ?? [])));
  const [first, ...rest] = sets;
  return [...(first ?? [])].filter((id) => id !== "*" && rest.every((s) => s.has(id))).sort();
}

export interface CallOptions {
  /** Report progress to the client while a call waits for approval. */
  progress?: (progress: number, message: string) => Promise<void>;
}

/** How often a waiting call reports progress, so clients that reset their timeout on progress keep waiting. */
const PROGRESS_INTERVAL_MS = 10_000;

function textError(text: string, meta: Record<string, unknown>): CallToolResult {
  return { content: [{ type: "text", text }], isError: true, _meta: { [GATEWAY_DECISION_KEY]: meta } };
}

function blockedMessage(b: Blocked): string {
  if (b.decision === "ask") {
    return (
      `ADTL stopped this call because it needs a human's approval: ${b.reason}. ` +
      `No approval channel is configured, so the call was not run. Tell the user what you were trying to do.`
    );
  }
  return `ADTL blocked this call: ${b.reason}. The call was not run.`;
}

function approvalMessage(b: Blocked, a: ApprovalResult): string {
  const why = `ADTL asked a human to approve this call because: ${b.reason}.`;
  switch (a.outcome) {
    case "denied":
      return `${why} The request was denied, so the call was not run. Do not retry it; tell the user what you were trying to do.`;
    case "timeout":
      return `${why} Nobody answered in time, so the call was not run. Tell the user, who can approve it if you try again.`;
    default:
      return `${why} ADTL could not reach anyone to approve it, so the call was not run. Tell the user what you were trying to do.`;
  }
}

/**
 * Whether an error from the upstream means the call's outcome is unknown: the
 * connection closed or the request timed out after it was sent, or the error
 * isn't the upstream's own answer. A JSON-RPC error the upstream returned is
 * its answer, so that call is an upstream error, not unknown.
 */
export function outcomeUnknown(err: unknown): boolean {
  if (!(err instanceof McpError)) return true;
  return err.code === ErrorCode.ConnectionClosed || err.code === ErrorCode.RequestTimeout;
}

function infoOf(outcome: PhaseOutcome, interceptor: string): Record<string, unknown> {
  return outcome.results.find((r) => r.interceptor === interceptor)?.info ?? {};
}

/** The audit fields of adtl.policy's `confirmed` info, if it carries them. */
function confirmationOf(confirmed: unknown): AuditEntry["confirmation"] {
  if (typeof confirmed !== "object" || confirmed === null) return undefined;
  const c = confirmed as Record<string, unknown>;
  if (typeof c.id !== "string" || typeof c.issuedAt !== "string" || typeof c.expiresAt !== "string") return undefined;
  if (typeof c.ttlMs !== "number" || typeof c.ageMs !== "number" || (c.ttlFrom !== "config" && c.ttlFrom !== "default")) return undefined;
  return {
    id: c.id, issuedAt: c.issuedAt, expiresAt: c.expiresAt, ttlMs: c.ttlMs, ttlFrom: c.ttlFrom, ageMs: c.ageMs,
    ...(typeof c.toolDefinitionHash === "string" ? { toolDefinitionHash: c.toolDefinitionHash } : {}),
  };
}

export class AdtlGateway {
  readonly sessionId: string;
  private readonly upstreams: Map<string, Client>;
  private readonly invoker: InterceptorInvoker;
  private readonly audit: AuditSink | undefined;
  private readonly log: GatewayLogger;
  private readonly approvals: ApprovalBroker | undefined;
  private readonly authorizers: Authorizer[];
  private readonly principal: Principal;
  private readonly agent: { agent: { id: string; type?: string } } | Record<string, never>;
  private readonly approverRoles: Map<string, string[]>;
  private readonly elicitApprovals: boolean;
  private readonly totp: TotpVerifier | undefined;
  private readonly snapshotRule: ((server: string, tool: string) => SnapshotRule | undefined) | undefined;
  private readonly idempotencyRule: ((server: string, tool: string) => IdempotencyRule | undefined) | undefined;
  /** The server the agent is connected to, for elicitation. */
  private server: Server | undefined;
  private routes = new Map<string, Route>();
  /** Call hashes whose last attempt ended with an unknown outcome: when, and the idempotency key it carried. */
  private readonly unknownOutcomes = new Map<string, { at: string; key?: string }>();
  private promptRoutes = new Map<string, PromptRoute>();
  /** Resource URI → the upstreams that list it. */
  private resourceRoutes = new Map<string, Set<string>>();
  private templateRoutes: TemplateRoute[] = [];

  constructor(opts: AdtlGatewayOptions) {
    this.upstreams = opts.upstreams;
    this.invoker = opts.invoker;
    this.sessionId = opts.sessionId ?? randomUUID();
    this.audit = opts.audit;
    this.log = opts.logger ?? stderrLogger;
    this.approvals = opts.approvals;
    this.authorizers = opts.authorizer === undefined ? [] : [opts.authorizer].flat();
    this.principal = opts.principal ?? { type: "anonymous" };
    this.agent = opts.agent ? { agent: opts.agent } : {};
    this.approverRoles = opts.approverRoles ?? new Map();
    this.elicitApprovals = opts.elicitApprovals === true;
    this.totp = opts.totp;
    this.snapshotRule = opts.snapshotRule;
    this.idempotencyRule = opts.idempotencyRule;
  }

  /**
   * Look for an idempotency key in what the rule's read-back tool returns.
   * Like snapshots, the result goes to nobody and doesn't label the session.
   */
  private async readBack(client: Client, rule: SnapshotRule, args: Record<string, unknown>, key: string): Promise<NonNullable<AuditEntry["readBack"]>> {
    const started = performance.now();
    const built: Record<string, unknown> = {};
    const took = () => Math.round(performance.now() - started);
    for (const [name, pointer] of Object.entries(rule.arguments)) {
      const v = resolvePointer(args, pointer);
      if (v === undefined) return { tool: rule.tool, found: false, afterMs: took(), error: `argument ${pointer || '""'} is missing` };
      built[name] = v;
    }
    try {
      const r = (await client.callTool({ name: rule.tool, arguments: built })) as CallToolResult;
      if (r.isError) return { tool: rule.tool, found: false, afterMs: took(), error: `${rule.tool} returned an error` };
      return { tool: rule.tool, found: canonicalize(r.structuredContent ?? r.content ?? null).includes(key), afterMs: took() };
    } catch (err) {
      return { tool: rule.tool, found: false, afterMs: took(), error: `${rule.tool} failed: ${(err as Error).message}` };
    }
  }

  /**
   * Read what a call's arguments point at, with the rule's read tool on the
   * same upstream, and hash it. The result goes to nobody: it is only
   * compared, so it doesn't label the session. Hashes `structuredContent`
   * when the tool returns it, else `content`.
   */
  private async snapshot(client: Client, rule: SnapshotRule, args: Record<string, unknown>): Promise<{ hash: string } | { error: string }> {
    const built: Record<string, unknown> = {};
    for (const [name, pointer] of Object.entries(rule.arguments)) {
      const v = resolvePointer(args, pointer);
      if (v === undefined) return { error: `argument ${pointer || '""'} for ${rule.tool} is missing` };
      built[name] = v;
    }
    try {
      const r = (await client.callTool({ name: rule.tool, arguments: built })) as CallToolResult;
      if (r.isError) return { error: `${rule.tool} returned an error` };
      return { hash: digest(r.structuredContent ?? r.content ?? null) };
    } catch (err) {
      return { error: `${rule.tool} failed: ${(err as Error).message}` };
    }
  }

  /** Ask each authorizer in turn. Returns the first denial; in audit mode the caller logs it and carries on. */
  private async authorize(request: Omit<AuthorizationRequest, "principal">): Promise<Denial | undefined> {
    for (const a of this.authorizers) {
      const denied = await authorize(a, { principal: this.principal, ...request });
      if (denied) return denied;
    }
    return undefined;
  }

  /** The downstream MCP server the agent connects to. */
  createServer(): Server {
    // Offer resources and prompts only if some upstream does (the SDK refuses handlers for undeclared capabilities).
    const offers = (c: "resources" | "prompts") => [...this.upstreams.values()].some((u) => u.getServerCapabilities()?.[c]);
    const capabilities: ServerCapabilities = { tools: {} };
    if (offers("resources")) capabilities.resources = {};
    if (offers("prompts")) capabilities.prompts = {};
    const server = new Server(
      { name: "adtl-gateway", version: GATEWAY_VERSION },
      {
        capabilities,
        instructions:
          "Tools from several MCP servers, named <server>__<tool>. ADTL checks each call against trust labels; " +
          "if a call is stopped, the result explains why.",
      },
    );
    server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: await this.visibleTools() }));
    server.setRequestHandler(CallToolRequestSchema, async (req, extra) => {
      const progressToken = req.params._meta?.progressToken;
      const progress =
        progressToken === undefined
          ? undefined
          : (progress: number, message: string) =>
              extra.sendNotification({ method: "notifications/progress", params: { progressToken, progress, message } });
      return this.callTool(req.params.name, req.params.arguments ?? {}, progress ? { progress } : {});
    });
    if (capabilities.resources) {
      server.setRequestHandler(ListResourcesRequestSchema, async () => ({ resources: await this.visibleResources() }));
      server.setRequestHandler(ListResourceTemplatesRequestSchema, async () => ({
        resourceTemplates: await this.listResourceTemplates(),
      }));
      server.setRequestHandler(ReadResourceRequestSchema, async (req) => this.readResource(req.params.uri));
    }
    if (capabilities.prompts) {
      server.setRequestHandler(ListPromptsRequestSchema, async () => ({ prompts: await this.visiblePrompts() }));
      server.setRequestHandler(GetPromptRequestSchema, async (req) => this.getPrompt(req.params.name, req.params.arguments));
    }
    this.server = server;
    return server;
  }

  /** Every upstream's items from one list method, following cursors. Upstreams that fail are skipped with a warning. */
  private async listAll<T>(
    method: string,
    capability: "tools" | "resources" | "prompts",
    page: (client: Client, cursor?: string) => Promise<Page<T>>,
  ): Promise<{ upstream: string; item: T }[]> {
    const out: { upstream: string; item: T }[] = [];
    for (const [upstream, client] of this.upstreams) {
      if (capability !== "tools" && !client.getServerCapabilities()?.[capability]) continue;
      let cursor: string | undefined;
      try {
        do {
          const p = await page(client, cursor);
          for (const item of p.items) out.push({ upstream, item });
          cursor = p.nextCursor;
        } while (cursor);
      } catch (err) {
        this.log.warn(`${method} failed for ${upstream}: ${(err as Error).message}`);
      }
    }
    return out;
  }

  /** tools/list as the caller sees it: without the tools the authorizer would deny. */
  async visibleTools(): Promise<Tool[]> {
    const tools = await this.listTools();
    return this.hideDenied(tools, (t) => {
      const r = this.routes.get(t.name)!;
      return { event: "tools/call", server: r.upstream, tool: r.tool };
    });
  }

  /** prompts/list as the caller sees it. */
  async visiblePrompts(): Promise<Prompt[]> {
    const prompts = await this.listPrompts();
    return this.hideDenied(prompts, (p) => {
      const r = this.promptRoutes.get(p.name)!;
      return { event: "prompts/get", server: r.upstream, prompt: r.prompt };
    });
  }

  /** resources/list as the caller sees it. A URI several upstreams offer is listed as before (reading it is refused). */
  async visibleResources(): Promise<Resource[]> {
    const resources = await this.listResources();
    return this.hideDenied(resources, (r) => {
      const ups = this.resourceRoutes.get(r.uri);
      return ups?.size === 1 ? { event: "resources/read", server: [...ups][0]!, resource: r.uri } : undefined;
    });
  }

  /**
   * Leave out items the authorizer would deny, asked without arguments. Not in
   * audit mode, which changes nothing. Hiding only saves the agent a denied
   * call: routes are kept, and a call to a hidden item is still authorized.
   */
  private async hideDenied<T>(items: T[], request: (item: T) => Omit<AuthorizationRequest, "principal"> | undefined): Promise<T[]> {
    if (!this.authorizers.length || this.invoker.modeOverride === "audit") return items;
    const shown = await Promise.all(
      items.map(async (item) => {
        const r = request(item);
        return r === undefined || (await this.authorize(r)) === undefined;
      }),
    );
    return items.filter((_, i) => shown[i]);
  }

  async listTools(): Promise<Tool[]> {
    const all = await this.listAll("tools/list", "tools", async (c, cursor) => {
      const p = await c.listTools(cursor ? { cursor } : {});
      return { items: p.tools, nextCursor: p.nextCursor };
    });
    const routes = new Map<string, Route>();
    const tools = all.map(({ upstream, item: t }) => {
      const name = `${upstream}${TOOL_SEPARATOR}${t.name}`;
      routes.set(name, { upstream, tool: t.name, ...(t.annotations ? { annotations: t.annotations } : {}), definitionHash: toolDefinitionHash(t) });
      return { ...t, name };
    });
    this.routes = routes;
    return tools;
  }

  async listPrompts(): Promise<Prompt[]> {
    const all = await this.listAll("prompts/list", "prompts", async (c, cursor) => {
      const p = await c.listPrompts(cursor ? { cursor } : {});
      return { items: p.prompts, nextCursor: p.nextCursor };
    });
    const routes = new Map<string, PromptRoute>();
    const prompts = all.map(({ upstream, item: p }) => {
      const name = `${upstream}${TOOL_SEPARATOR}${p.name}`;
      routes.set(name, { upstream, prompt: p.name });
      return { ...p, name };
    });
    this.promptRoutes = routes;
    return prompts;
  }

  async listResources(): Promise<Resource[]> {
    const all = await this.listAll("resources/list", "resources", async (c, cursor) => {
      const p = await c.listResources(cursor ? { cursor } : {});
      return { items: p.resources, nextCursor: p.nextCursor };
    });
    const routes = new Map<string, Set<string>>();
    for (const { upstream, item } of all) {
      const ups = routes.get(item.uri) ?? new Set<string>();
      ups.add(upstream);
      routes.set(item.uri, ups);
    }
    for (const [uri, ups] of routes) {
      if (ups.size > 1) this.log.warn(`resource ${uri} is offered by ${[...ups].join(", ")}; reading it will be refused`);
    }
    this.resourceRoutes = routes;
    return all.map((a) => a.item);
  }

  async listResourceTemplates(): Promise<ResourceTemplate[]> {
    const all = await this.listAll("resources/templates/list", "resources", async (c, cursor) => {
      const p = await c.listResourceTemplates(cursor ? { cursor } : {});
      return { items: p.resourceTemplates, nextCursor: p.nextCursor };
    });
    const routes: TemplateRoute[] = [];
    for (const { upstream, item } of all) {
      try {
        routes.push({ upstream, template: new UriTemplate(item.uriTemplate) });
      } catch (err) {
        this.log.warn(`ignoring resource template ${item.uriTemplate} from ${upstream}: ${(err as Error).message}`);
      }
    }
    this.templateRoutes = routes;
    return all.map((a) => a.item);
  }

  /** The one upstream that serves `uri`: an exact listing wins, then template matches. */
  private async resourceUpstream(uri: string): Promise<string> {
    if (!this.resourceRoutes.has(uri)) await this.listResources();
    let candidates = [...(this.resourceRoutes.get(uri) ?? [])];
    if (candidates.length === 0) {
      if (this.templateRoutes.length === 0) await this.listResourceTemplates();
      candidates = [...new Set(this.templateRoutes.filter((t) => t.template.match(uri) !== null).map((t) => t.upstream))];
    }
    if (candidates.length === 0) throw new McpError(ErrorCode.InvalidParams, `Unknown resource: ${uri}`);
    if (candidates.length > 1) {
      throw new McpError(
        ErrorCode.InvalidParams,
        `Resource ${uri} could come from more than one server (${candidates.join(", ")}). ` +
          `ADTL can't tell which server to label it as, so it was not read.`,
      );
    }
    return candidates[0]!;
  }

  async readResource(uri: string): Promise<ReadResourceResult> {
    const upstream = await this.resourceUpstream(uri);
    const client = this.upstreams.get(upstream)!;
    return this.forwardLabeled("resources/read", upstream, { resource: uri }, { uri }, (params) =>
      client.readResource(params as { uri: string }),
    );
  }

  async getPrompt(name: string, args?: Record<string, string>): Promise<GetPromptResult> {
    let route = this.promptRoutes.get(name);
    if (!route) {
      await this.listPrompts();
      route = this.promptRoutes.get(name);
    }
    if (!route) throw new McpError(ErrorCode.InvalidParams, `Unknown prompt: ${name}`);
    const client = this.upstreams.get(route.upstream)!;
    return this.forwardLabeled(
      "prompts/get",
      route.upstream,
      { prompt: route.prompt },
      { name: route.prompt, ...(args ? { arguments: args } : {}) },
      (params) => client.getPrompt(params as { name: string; arguments?: Record<string, string> }),
    );
  }

  /**
   * Forward a resources/read or prompts/get request through the interceptors:
   * request interceptors → upstream → response interceptors (adtl.label).
   * These requests have no tool result to carry an error, so a stopped request
   * becomes a JSON-RPC error.
   */
  private async forwardLabeled<R extends object>(
    event: "resources/read" | "prompts/get",
    upstream: string,
    target: { resource: string } | { prompt: string },
    params: Record<string, unknown>,
    send: (params: Record<string, unknown>) => Promise<R>,
  ): Promise<R> {
    const started = performance.now();
    const context: InvocationContext = {
      sessionId: this.sessionId,
      timestamp: new Date().toISOString(),
      principal: this.principal,
      target: upstream,
    };
    const config = { server: upstream };
    const audit = this.invoker.modeOverride === "audit" ? { mode: "audit" as const } : {};
    let denied: Denial | undefined;
    const ran: InterceptorRun[] = [];
    const finish = (entry: Pick<AuditEntry, "outcome"> & Partial<AuditEntry>) =>
      this.audit?.write({
        ts: context.timestamp!,
        sessionId: this.sessionId,
        ...this.agent,
        event,
        server: upstream,
        ...target,
        ...(denied ? { denied } : {}),
        ...entry,
        ...(ran.length ? { interceptors: [...ran] } : {}),
        durationMs: Math.round(performance.now() - started),
      });
    const what = "resource" in target ? `resource ${target.resource}` : `prompt ${upstream}${TOOL_SEPARATOR}${target.prompt}`;

    denied = await this.authorize({
      event,
      server: upstream,
      ...target,
      ...(params.arguments ? { arguments: params.arguments as Record<string, unknown> } : {}),
    });
    if (denied && !("mode" in audit)) {
      finish({ outcome: "blocked", decision: "block", reason: denied.reason });
      this.log.info(`denied ${what}: ${denied.reason}`);
      throw new McpError(ErrorCode.InvalidRequest, `ADTL blocked this request: ${denied.reason}`);
    }
    if (denied) this.log.info(`audit: would deny ${what}: ${denied.reason}`);

    const req = await this.invoker.runRequest({ event, payload: { method: event, params }, config, context });
    ran.push(...req.ran);
    if (req.blocked) {
      finish({ outcome: "blocked", decision: req.blocked.decision, reason: req.blocked.reason, warnings: req.warnings });
      this.log.info(`${req.blocked.decision} ${what}: ${req.blocked.reason}`);
      throw new McpError(ErrorCode.InvalidRequest, `ADTL blocked this request: ${req.blocked.reason}`);
    }
    const forwarded = (req.payload as { params: Record<string, unknown> }).params;

    let result: R;
    try {
      result = await send(forwarded);
    } catch (err) {
      finish({ outcome: "upstream_error", reason: (err as Error).message, ...audit, warnings: req.warnings });
      throw err;
    }

    const res = await this.invoker.runResponse({ event, payload: { method: event, params: forwarded, result }, config, context });
    ran.push(...res.ran);
    const warnings = [...req.warnings, ...res.warnings];
    if (res.blocked) {
      // Fail closed: unlabeled content must not reach the agent.
      finish({ outcome: "blocked", decision: res.blocked.decision, reason: res.blocked.reason, warnings });
      this.log.warn(`${what} withheld: ${res.blocked.reason}`);
      throw new McpError(ErrorCode.InternalError, `ADTL could not label this content, so it was withheld: ${res.blocked.reason}`);
    }
    const label = infoOf(res, "adtl.label");
    finish({ outcome: "forwarded", ...audit, label: label.label, ...(label.ledger ? { ledger: label.ledger } : {}),
      ...(label.records ? { records: label.records } : {}), ...(label.recordIds ? { recordIds: label.recordIds } : {}), sessionLabel: label.sessionLabel, warnings });
    return (res.payload as { result: R }).result;
  }

  async callTool(name: string, args: Record<string, unknown>, opts: CallOptions = {}): Promise<CallToolResult> {
    const started = performance.now();
    let route = this.routes.get(name);
    if (!route) {
      await this.listTools();
      route = this.routes.get(name);
    }
    if (!route) return textError(`Unknown tool: ${name}`, { reason: "unknown_tool" });

    const client = this.upstreams.get(route.upstream)!;
    const context: InvocationContext = {
      sessionId: this.sessionId,
      timestamp: new Date().toISOString(),
      principal: this.principal,
      target: route.upstream,
    };
    const config: Record<string, unknown> = {
      server: route.upstream,
      ...(route.annotations ? { toolAnnotations: route.annotations } : {}),
      toolDefinitionHash: route.definitionHash,
    };
    const base = { sessionId: this.sessionId, ...this.agent, event: "tools/call" as const, server: route.upstream, tool: route.tool };
    let denied: Denial | undefined;
    const ran: InterceptorRun[] = [];
    const finish = (entry: Omit<AuditEntry, keyof typeof base | "ts" | "durationMs">) =>
      this.audit?.write({
        ts: context.timestamp!,
        ...base,
        ...(denied ? { denied } : {}),
        ...entry,
        ...(ran.length ? { interceptors: [...ran] } : {}),
        durationMs: Math.round(performance.now() - started),
      });

    // 0. Authorization: may this caller use this tool at all? A denial wins over any policy decision.
    denied = await this.authorize({ event: "tools/call", server: route.upstream, tool: route.tool, arguments: args });
    if (denied && this.invoker.modeOverride !== "audit") {
      finish({ outcome: "blocked", decision: "block", reason: denied.reason });
      this.log.info(`denied ${name}: ${denied.reason}`);
      this.approvals?.blocked({ sessionId: this.sessionId, server: route.upstream, tool: route.tool, reason: denied.reason, matched: [`authorizer:${denied.by}`] });
      return textError(`ADTL blocked this call: ${denied.reason}. You are not allowed to use this tool, so the call was not run.`, {
        decision: "block",
        reason: denied.reason,
        authorizer: denied.by,
      });
    }
    if (denied) this.log.info(`audit: would deny ${name}: ${denied.reason}`);

    // 1. Request phase: adtl.policy decides whether the call may run.
    const requestPayload = { method: "tools/call", params: { name: route.tool, arguments: args } };
    let req = await this.invoker.runRequest({ event: "tools/call", payload: requestPayload, config, context });
    ran.push(...req.ran);
    const policy = infoOf(req, "adtl.policy");
    let approval: ApprovalResult | undefined;
    let confirmation: AuditEntry["confirmation"];
    let snapshot: AuditEntry["snapshot"];

    // A retry of a call whose outcome was unknown: if reading back shows it already ran, don't run it again (or ask anyone).
    const idem = this.idempotencyRule?.(route.upstream, route.tool);
    const policyHash = typeof policy.callHash === "string" ? policy.callHash : undefined;
    const prior = policyHash !== undefined ? this.unknownOutcomes.get(policyHash) : undefined;
    if (idem?.readBack && prior?.key && req.blocked?.decision !== "block") {
      const found = await this.readBack(client, idem.readBack, (req.payload as typeof requestPayload).params.arguments, prior.key);
      if (found.found) {
        this.unknownOutcomes.delete(policyHash!);
        finish({ outcome: "recognized", callHash: policy.callHash, previousOutcomeUnknown: prior.at, idempotencyKey: prior.key, readBack: found, warnings: req.warnings });
        this.log.info(`${name}: recognized as already run (read back ${idem.readBack.tool})`);
        return {
          content: [{ type: "text", text: `This call already ran: the identical call at ${prior.at} took effect (ADTL found it by reading back ${idem.readBack.tool}). It was not run again. Its result is not available.` }],
          _meta: { [GATEWAY_DECISION_KEY]: { reason: "recognized", previousOutcomeUnknown: prior.at } },
        };
      }
    }

    if (req.blocked) {
      const b = req.blocked;
      // What the agent sees; the confirmation token stays inside the gateway.
      const shown = { interceptor: b.interceptor, decision: b.decision, reason: b.reason };
      const stopped = { decision: b.decision, reason: b.reason, matched: policy.matched, callHash: policy.callHash, sessionLabel: policy.sessionLabel };
      const matched = Array.isArray(policy.matched) ? (policy.matched as string[]) : [];
      const hash = b.confirmation?.callHash ?? policy.callHash;
      const lists = Array.isArray(policy.approvers) ? (policy.approvers as string[][]) : undefined;
      const approvers = lists ? eligibleApprovers(lists, this.approverRoles) : undefined;
      // The client's own prompt, if enabled and supported; never for named approvers (it can't say who answered).
      // It shows the arguments from the payload the policy hashed, so what the person sees is what was checked.
      const preview = canonicalize((req.payload as typeof requestPayload).params.arguments ?? {});
      const elicit = (this.elicitApprovals || this.totp) && !approvers && this.server && supportsElicitation(this.server) ? [new ElicitationChannel(this.server, this.totp, preview)] : [];
      if (b.decision === "ask" && this.approvals && (this.approvals.canApprove || elicit.length > 0) && typeof hash === "string") {
        // Arguments that are references: pin what they point at before anyone is asked.
        const rule = this.snapshotRule?.(route.upstream, route.tool);
        if (rule) {
          const before = await this.snapshot(client, rule, (req.payload as typeof requestPayload).params.arguments);
          if ("error" in before) {
            const reason = `could not read what this call refers to (${before.error})`;
            finish({ outcome: "blocked", ...stopped, reason, snapshot: { tool: rule.tool, error: before.error }, warnings: req.warnings });
            this.log.info(`ask ${name}: ${reason}`);
            return textError(`ADTL stopped this call: ${reason}, so it could not ask anyone to approve it. The call was not run.`, { ...shown, callHash: policy.callHash, reason });
          }
          snapshot = { tool: rule.tool, before: before.hash };
        }
        this.log.info(`ask ${name}: waiting for approval${approvers ? ` from ${approvers.join(", ") || "nobody"}` : ""} (${b.reason})`);
        approval = await this.waitForApproval(opts, () =>
          this.approvals!.request({
            sessionId: this.sessionId,
            server: route.upstream,
            tool: route.tool,
            callHash: hash,
            reason: b.reason,
            matched,
            ...(policy.sessionLabel !== undefined ? { sessionLabel: policy.sessionLabel } : {}),
            ...(approvers ? { approvers } : {}),
            ...(this.unknownOutcomes.has(hash) ? { previousOutcomeUnknown: this.unknownOutcomes.get(hash)!.at, ...(idem && this.unknownOutcomes.get(hash)!.key ? { sameIdempotencyKey: true } : {}) } : {}),
          }, elicit),
        );
        this.log.info(`ask ${name}: ${approval.outcome}`);
        if (approval.outcome !== "approved") {
          finish({ outcome: "blocked", ...stopped, approval, ...(snapshot ? { snapshot } : {}), warnings: req.warnings });
          return textError(approvalMessage(b, approval), { ...shown, callHash: policy.callHash, approval });
        }
        if (b.confirmation) {
          // Check the call again with the confirmation; it runs only if every validator now allows it.
          const c = b.confirmation;
          const confirmations = [{
            interceptor: b.interceptor,
            id: c.id,
            callHash: c.callHash,
            ...(c.token !== undefined ? { token: c.token } : {}),
            decidedAt: new Date().toISOString(),
            ...(approval.approver ? { principal: { type: "user" as const, id: approval.approver } } : {}),
          }];
          req = await this.invoker.runRequest({ event: "tools/call", payload: requestPayload, config, context: { ...context, confirmations } });
          ran.push(...req.ran);
          const sent = callBindingHash({ event: "tools/call", phase: "request", target: route.upstream, payload: req.payload });
          // Say why the confirmation was refused (e.g. already used), not the reason that asked for it.
          const rechecked = infoOf(req, "adtl.policy");
          const rejected = rechecked.confirmationRejected;
          confirmation = confirmationOf(rechecked.confirmed);
          const recheck = req.blocked
            ? (typeof rejected === "string" ? rejected : req.blocked.reason)
            : sent !== c.callHash ? "the call changed after it was approved" : undefined;
          if (recheck !== undefined) {
            finish({ outcome: "blocked", ...stopped, approval, reason: recheck, ...(snapshot ? { snapshot } : {}), warnings: req.warnings });
            this.log.info(`ask ${name}: approved but blocked on recheck (${recheck})`);
            return textError(`ADTL blocked this call after it was approved: ${recheck}. The call was not run.`, { ...shown, callHash: policy.callHash, approval, reason: recheck });
          }
        }
        // Read the references again, last thing before sending: the approval covered what they pointed at then.
        if (snapshot) {
          const rule = this.snapshotRule!(route.upstream, route.tool)!;
          const after = await this.snapshot(client, rule, (req.payload as typeof requestPayload).params.arguments);
          snapshot = "error" in after ? { ...snapshot, error: after.error } : { ...snapshot, after: after.hash };
          const moved = "error" in after ? `could not read what this call refers to again (${after.error})` : after.hash !== snapshot.before ? "what this call refers to changed after it was approved" : undefined;
          if (moved !== undefined) {
            finish({ outcome: "blocked", ...stopped, approval, ...(confirmation ? { confirmation } : {}), reason: moved, snapshot, warnings: req.warnings });
            this.log.info(`ask ${name}: approved but blocked: ${moved}`);
            return textError(`ADTL blocked this call after it was approved: ${moved}. The call was not run.`, { ...shown, callHash: policy.callHash, approval, reason: moved });
          }
        }
      } else {
        finish({ outcome: "blocked", ...stopped, warnings: req.warnings });
        this.log.info(`${b.decision} ${name}: ${b.reason}`);
        this.approvals?.blocked({ sessionId: this.sessionId, server: route.upstream, tool: route.tool, reason: b.reason, matched });
        return textError(blockedMessage(b), { ...shown, callHash: policy.callHash });
      }
    }
    let forwarded = (req.payload as typeof requestPayload).params;
    const decision = policy["adtl/decision"] as string | undefined;
    const callHash = policyHash;
    const earlier = callHash !== undefined ? this.unknownOutcomes.get(callHash) : undefined;
    // The idempotency key: a retry after an unknown outcome reuses the earlier call's key. Added after every check,
    // so the call hash (and the approval) stay those of the agent's call.
    const idempotencyKey = idem ? (earlier?.key ?? randomUUID()) : undefined;
    if (idem && idempotencyKey) {
      try {
        forwarded = { ...forwarded, arguments: setPointer(forwarded.arguments ?? {}, idem.keyInto, idempotencyKey) };
      } catch (err) {
        const reason = `could not add the idempotency key (${(err as Error).message})`;
        finish({ outcome: "blocked", reason, callHash: policy.callHash, warnings: req.warnings });
        return textError(`ADTL stopped this call: ${reason}. The call was not run.`, { reason });
      }
    }
    const approved = {
      ...(approval ? { approval } : {}),
      ...(confirmation ? { confirmation } : {}),
      ...(snapshot ? { snapshot } : {}),
      ...(earlier ? { previousOutcomeUnknown: earlier.at } : {}),
      ...(idempotencyKey ? { idempotencyKey } : {}),
    };
    const audit = this.invoker.modeOverride === "audit";
    // Only set in audit mode, for calls the policy would have stopped.
    const wouldStop =
      audit && decision !== undefined && decision !== "allow"
        ? { reason: policy.reason as string | undefined, matched: policy.matched }
        : undefined;
    if (wouldStop) this.log.info(`audit: would ${decision} ${name}: ${wouldStop.reason}`);

    // 2. Forward to the upstream server.
    let result: CallToolResult;
    try {
      // A mutator may add request _meta (e.g. fides-gateway labels); pass it on.
      const meta = (forwarded as { _meta?: Record<string, unknown> })._meta;
      result = (await client.callTool({ name: forwarded.name, arguments: forwarded.arguments, ...(meta ? { _meta: meta } : {}) })) as CallToolResult;
    } catch (err) {
      const reason = (err as Error).message;
      const unknown = outcomeUnknown(err);
      // The connection failed after sending: reading back may show the call took effect.
      const found = unknown && idem?.readBack && idempotencyKey ? await this.readBack(client, idem.readBack, forwarded.arguments ?? {}, idempotencyKey) : undefined;
      if (found?.found) {
        if (callHash !== undefined) this.unknownOutcomes.delete(callHash);
        finish({ outcome: "forwarded", ...(decision ? { decision } : {}), ...approved, reason, readBack: found, callHash: policy.callHash, ...(audit ? { mode: "audit" as const } : {}), warnings: req.warnings });
        this.log.warn(`${name}: connection failed after sending, but reading back ${found.tool} shows it ran`);
        return {
          content: [{ type: "text", text: `The connection to the ${route.upstream} server failed after the call was sent (${reason}), but ADTL read back ${found.tool} and found the call: it ran once. Its result is not available. Don't send it again.` }],
          _meta: { [GATEWAY_DECISION_KEY]: { reason: "ran_result_lost" } },
        };
      }
      finish({ outcome: unknown ? "unknown" : "upstream_error", ...(decision ? { decision } : {}), ...approved, reason, ...(found ? { readBack: found } : {}), callHash: policy.callHash, ...(audit ? { mode: "audit" as const } : {}), warnings: req.warnings });
      if (!unknown) return textError(`The ${route.upstream} server returned an error: ${reason}`, { reason: "upstream_error" });
      if (callHash !== undefined) this.unknownOutcomes.set(callHash, { at: context.timestamp!, ...(idempotencyKey ? { key: idempotencyKey } : {}) });
      this.log.warn(`${name}: outcome unknown (${reason})`);
      return textError(
        `The connection to the ${route.upstream} server failed after the call was sent (${reason}), so ADTL can't tell whether it ran. ` +
          `Check whether it took effect before trying again${approval ? "; trying again needs a new approval" : ""}.`,
        { reason: "outcome_unknown" },
      );
    }
    if (callHash !== undefined) this.unknownOutcomes.delete(callHash);

    // 3. Response phase: adtl.label labels the result and records it in the session.
    const res = await this.invoker.runResponse({
      event: "tools/call",
      payload: { method: "tools/call", params: forwarded, result },
      config,
      context,
    });
    ran.push(...res.ran);
    if (res.blocked) {
      // Fail closed: an unlabeled result must not reach the agent.
      finish({ outcome: "blocked", decision: res.blocked.decision, reason: res.blocked.reason, callHash: policy.callHash, warnings: [...req.warnings, ...res.warnings] });
      this.log.warn(`result of ${name} withheld: ${res.blocked.reason}`);
      return textError(`ADTL could not label the result of this call, so it was withheld: ${res.blocked.reason}`, { ...res.blocked });
    }
    const label = infoOf(res, "adtl.label");
    finish({
      outcome: "forwarded",
      // Missing only if adtl.policy failed and was allowed to (audit mode); see warnings.
      ...(decision ? { decision } : {}),
      ...(wouldStop ?? {}),
      ...approved,
      ...(audit ? { mode: "audit" as const } : {}),
      callHash: policy.callHash,
      label: label.label,
      ...(label.ledger ? { ledger: label.ledger } : {}),
      ...(label.records ? { records: label.records } : {}),
      ...(label.recordIds ? { recordIds: label.recordIds } : {}),
      sessionLabel: label.sessionLabel,
      warnings: [...req.warnings, ...res.warnings],
    });
    return (res.payload as { result: CallToolResult }).result;
  }

  /** Run an approval request, reporting progress to the client while it waits. */
  private async waitForApproval(opts: CallOptions, ask: () => Promise<ApprovalResult>): Promise<ApprovalResult> {
    if (!opts.progress) return ask();
    let n = 0;
    const report = () => void opts.progress!(++n, "Waiting for a human to approve this call").catch(() => undefined);
    report();
    const timer = setInterval(report, PROGRESS_INTERVAL_MS);
    try {
      return await ask();
    } finally {
      clearInterval(timer);
    }
  }
}
