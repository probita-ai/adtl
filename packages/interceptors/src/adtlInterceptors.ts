/**
 * ADTL's two interceptors, independent of any transport:
 *
 * - `adtl.label` (mutation, response phase of tools/call, resources/read and prompts/get;
 *   request phase of tools/call for record stamps):
 *   labels the result, attaches the label under `_meta`, and records it in
 *   the session.
 * - `adtl.policy` (validation, request phase of tools/call): checks the call
 *   against the session's accumulated label and the policy, returning
 *   allow / ask / block.
 *
 * For tools whose rule sets `labelInto`, `adtl.label` also runs on the request
 * phase and stamps the session label into that argument, so the label travels
 * with the stored record. With `scopeInto`, a tainted session's writes get a
 * scope id of their own, so servers that resolve references from earlier
 * messages of the same scope don't mix its text into clean sessions' records. Results of tools with `readLabels` are joined with
 * the stamps they carry (stricter only). See @adtl/labels recordLabel.
 *
 * With a ledger, `adtl.label` also re-labels content that a tainted session
 * wrote earlier (looked up by content hash), and records the text of the
 * call's arguments when the session is tainted, so the label follows that
 * text into files, memory servers and other agents.
 *
 * An "ask" is a blocking result with a `confirmation` request (the SEP-2624
 * draft in experimental-ext-interceptors#45), so an invoker that does not
 * implement confirmations blocks the call. The request carries the call
 * binding hash and an HMAC token over its id, that hash, the session and the
 * expiry. When the invoker re-invokes adtl.policy with that confirmation in
 * `context.confirmations`, the call is allowed, once. ADTL also still sets
 * `info["adtl/decision"]` for invokers that read it.
 *
 * Both share one SessionStore keyed by `context.sessionId`. Sharing state
 * between interceptor calls is listed as "Future" in SEP-2624, so ADTL keeps it
 * inside this interceptor server for now.
 *
 * Per-invocation `config` (set by the invoker, e.g. adtl-gateway):
 *   server          upstream MCP server id, as named in the ADTL config
 *                   (default: `context.target`; one of the two is required)
 *   tool            tool name, if the payload does not carry it
 *   resource        resource URI, if the payload does not carry it
 *   prompt          prompt name, if the payload does not carry it
 *   toolAnnotations MCP tool annotations from tools/list, e.g. { openWorldHint: true }
 *   toolDefinitionHash  hash of the tool's tools/list entry (@adtl/labels toolDefinitionHash);
 *                   a confirmation is bound to it, so it stops working if the definition changes
 */
import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import {
  InMemorySessionStore,
  attachLabel,
  join,
  callBindingHash,
  evaluatePolicy,
  labelResult,
  readRecordLabels,
  recordIds,
  recordIdKeys,
  scopeRecord,
  stampRecordLabel,
  toolEgress,
  readActionMetadata,
  secretFingerprints,
  usesCopiesPrivate,
  FIDES_LABELS_KEY,
  fidesLabels,
  DEFAULT_CONFIRMATION_TTL_SECONDS,
  type AdtlConfig,
  type Decision,
  type Label,
  type SessionStore,
} from "@adtl/labels";
import { valueHashes, type Ledger } from "@adtl/ledger";
import { z } from "zod";
import type {
  ConfirmationRequest,
  InterceptorDefinition,
  InterceptorResult,
  InvocationParams,
  MutationResult,
  ValidationResult,
} from "./types.js";

export const LABEL_INTERCEPTOR = "adtl.label";
export const POLICY_INTERCEPTOR = "adtl.policy";

/** Key in `ValidationResult.info` carrying ADTL's decision, for invokers that predate `confirmation`. */
export const DECISION_INFO_KEY = "adtl/decision";

export const VERSION = "0.10.0";

/** JSON-RPC error codes used for invocation errors. */
export const ErrorCodes = {
  InvalidParams: -32602,
} as const;

export class InterceptorError extends Error {
  constructor(
    readonly code: number,
    message: string,
    readonly data?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "InterceptorError";
  }
}

const CONFIG_SCHEMA: InterceptorDefinition["configSchema"] = {
  type: "object",
  properties: {
    server: { type: "string", description: "Upstream MCP server id, as named in the ADTL config. Default: context.target" },
    tool: { type: "string", description: "Tool name, if the payload does not carry it" },
    resource: { type: "string", description: "Resource URI, if the payload does not carry it" },
    prompt: { type: "string", description: "Prompt name, if the payload does not carry it" },
    toolAnnotations: { type: "object", description: "MCP tool annotations from tools/list" },
    toolDefinitionHash: { type: "string", description: "Hash of the tool's tools/list entry; confirmations are bound to it" },
  },
};

const DEFINITIONS: InterceptorDefinition[] = [
  {
    name: LABEL_INTERCEPTOR,
    version: VERSION,
    description: "Labels tool, resource and prompt results with ADTL trust labels (MCP trust-annotations) and records them per session",
    type: "mutation",
    hooks: [
      { events: ["tools/call", "resources/read", "prompts/get"], phase: "response" },
      { events: ["tools/call"], phase: "request" },
    ],
    failOpen: false,
    // Run after other mutators: the label describes the final content, and no later mutator can drop the stamp.
    priorityHint: { request: 1000, response: 1000 },
    configSchema: CONFIG_SCHEMA,
  },
  {
    name: POLICY_INTERCEPTOR,
    version: VERSION,
    description: "Checks tool calls against the session's trust labels and the ADTL policy: allow, ask or block",
    type: "validation",
    hooks: [{ events: ["tools/call"], phase: "request" }],
    failOpen: false,
    configSchema: CONFIG_SCHEMA,
  },
];

const InvocationConfigSchema = z
  .object({
    server: z.string().min(1).optional(),
    tool: z.string().min(1).optional(),
    resource: z.string().min(1).optional(),
    prompt: z.string().min(1).optional(),
    toolAnnotations: z.object({ openWorldHint: z.boolean().optional() }).passthrough().optional(),
    toolDefinitionHash: z.string().regex(/^sha256:[0-9a-f]{64}$/).optional(),
  })
  .passthrough();
/** Config with the server resolved (from `config.server`, else `context.target`). */
type InvocationConfig = z.infer<typeof InvocationConfigSchema> & { server: string };

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function hookMatches(def: InterceptorDefinition, event: string, phase?: string): boolean {
  return def.hooks.some(
    (h) => (phase === undefined || h.phase === phase) && (h.events.includes(event) || h.events.includes("*")),
  );
}

export interface AdtlInterceptorsOptions {
  config: AdtlConfig;
  sessions?: SessionStore;
  /** Label ledger shared with other ADTL processes. */
  ledger?: Ledger;
  /** Clock for durationMs; injectable for tests. */
  now?: () => number;
  /** Wall clock for confirmation expiry; injectable for tests. */
  clock?: () => Date;
  /**
   * Key for confirmation tokens. Defaults to a random key per process, so a
   * restart invalidates every outstanding confirmation. With a fixed key, pass
   * a durable `usedConfirmations` store as well: otherwise, after a restart, a
   * confirmation that was already used is accepted again until it expires.
   */
  confirmationSecret?: Buffer;
  /** Where used confirmation ids are kept. Default: in memory. */
  usedConfirmations?: UsedConfirmationStore;
  /** How long a confirmation stays valid, from when it is asked. Default: config `confirmations.ttlSeconds`, else 15 minutes. */
  confirmationTtlMs?: number;
}

/** Confirmation ids already used, so each one allows one call. */
export interface UsedConfirmationStore {
  /** Whether `id` was used. */
  has(id: string): boolean;
  /** Record `id` as used. `expiresAt` (ms) is when its token expires: the store may forget it after that. */
  add(id: string, expiresAt: number): void;
}

/** The default store: in memory, forgetting ids once their tokens have expired. */
export class InMemoryUsedConfirmations implements UsedConfirmationStore {
  private readonly ids = new Map<string, number>();
  constructor(private readonly clock: () => number = () => Date.now()) {}
  has(id: string): boolean {
    const now = this.clock();
    for (const [k, until] of this.ids) if (until < now) this.ids.delete(k);
    return this.ids.has(id);
  }
  add(id: string, expiresAt: number): void {
    this.ids.set(id, expiresAt);
  }
}

/**
 * Token format: adtlc2.<issued at, s>.<expires at, s>.<tool definition>.<HMAC>,
 * where the tool definition is the first 32 hex digits of its hash, or "-" if the invoker sent none.
 */
const CONFIRMATION_TOKEN_PREFIX = "adtlc2";

/** What an accepted confirmation was: recorded in the audit log, so the bound that applied travels with the call. */
export interface ConfirmedCall {
  id: string;
  decidedAt?: string;
  principal?: { type: string; id?: string };
  issuedAt: string;
  expiresAt: string;
  /** How long the confirmation was valid for, and whether that came from the config or the default. */
  ttlMs: number;
  ttlFrom: "config" | "default";
  /** Time from asking to this use. */
  ageMs: number;
  /** The tool definition hash the confirmation was bound to, if the invoker sent one. */
  toolDefinitionHash?: string;
}

/** The tool definition as it appears in a token. */
function definitionTag(hash: string | undefined): string {
  return hash === undefined ? "-" : hash.slice("sha256:".length, "sha256:".length + 32);
}

export class AdtlInterceptors {
  readonly config: AdtlConfig;
  readonly sessions: SessionStore;
  readonly ledger: Ledger | undefined;
  private readonly now: () => number;
  private readonly clock: () => Date;
  private readonly secret: Buffer;
  private readonly ttlMs: number;
  private readonly ttlFrom: "config" | "default";
  private readonly usedConfirmations: UsedConfirmationStore;

  constructor(options: AdtlInterceptorsOptions) {
    this.config = options.config;
    this.sessions = options.sessions ?? new InMemorySessionStore();
    this.ledger = options.ledger;
    this.now = options.now ?? (() => performance.now());
    this.clock = options.clock ?? (() => new Date());
    this.secret = options.confirmationSecret ?? randomBytes(32);
    const configured = options.confirmationTtlMs ?? (this.config.confirmations?.ttlSeconds !== undefined ? this.config.confirmations.ttlSeconds * 1000 : undefined);
    this.ttlMs = configured ?? DEFAULT_CONFIRMATION_TTL_SECONDS * 1000;
    this.ttlFrom = configured === undefined ? "default" : "config";
    this.usedConfirmations = options.usedConfirmations ?? new InMemoryUsedConfirmations(() => this.clock().getTime());
  }

  /** Interceptor definitions, optionally filtered to those hooking `event`. */
  list(event?: string): InterceptorDefinition[] {
    const defs = event === undefined ? DEFINITIONS : DEFINITIONS.filter((d) => hookMatches(d, event));
    return structuredClone(defs);
  }

  /** Events declared in `capabilities.extensions["io.modelcontextprotocol/interceptors"].supportedEvents`. */
  supportedEvents(): string[] {
    return [...new Set(DEFINITIONS.flatMap((d) => d.hooks.flatMap((h) => h.events)))];
  }

  invoke(params: InvocationParams): InterceptorResult {
    const def = DEFINITIONS.find((d) => d.name === params.name);
    if (!def) {
      throw new InterceptorError(ErrorCodes.InvalidParams, `Unknown interceptor: ${params.name}`, {
        interceptor: params.name,
        available: DEFINITIONS.map((d) => d.name),
      });
    }
    if (!hookMatches(def, params.event, params.phase)) {
      throw new InterceptorError(
        ErrorCodes.InvalidParams,
        `${def.name} does not hook ${params.event} at the ${params.phase} phase`,
        { interceptor: def.name, event: params.event, phase: params.phase },
      );
    }
    const parsed = InvocationConfigSchema.safeParse(params.config ?? {});
    if (!parsed.success) {
      throw new InterceptorError(ErrorCodes.InvalidParams, `Invalid config for ${def.name}: ${parsed.error.issues.map((i) => `${i.path.join(".") || "config"}: ${i.message}`).join("; ")}`, {
        interceptor: def.name,
      });
    }

    // SEP-2624: without config, an interceptor uses its defaults. The upstream defaults to the invocation's target.
    const server = parsed.data.server ?? params.context?.target;
    if (server === undefined) {
      throw new InterceptorError(ErrorCodes.InvalidParams, `${def.name} needs the upstream server: set config.server or context.target`, {
        interceptor: def.name,
      });
    }
    const config: InvocationConfig = { ...parsed.data, server };

    const started = this.now();
    const result =
      def.name === POLICY_INTERCEPTOR
        ? this.policy(params, config)
        : params.phase === "request"
          ? this.stamp(params, config)
          : this.label(params, config);
    result.durationMs = Math.max(0, Math.round((this.now() - started) * 1000) / 1000);
    return result;
  }

  /**
   * Request phase: stamp the session label into the argument named by the
   * tool's `labelInto`, and scope a tainted session's write by `scopeInto`.
   */
  private stamp(params: InvocationParams, config: InvocationConfig): MutationResult {
    const payload = isRecord(params.payload) ? params.payload : {};
    const wrapped = isRecord(payload.params);
    const rpcParams = wrapped ? (payload.params as Record<string, unknown>) : payload;
    const tool = typeof rpcParams.name === "string" ? rpcParams.name : config.tool;
    const rule = tool === undefined ? undefined : this.config.servers[config.server]?.tools[tool];
    const field = rule?.labelInto;
    const scopeField = rule?.scopeInto;
    const fides = this.config.fides.emit;
    const unchanged: MutationResult = { interceptor: LABEL_INTERCEPTOR, type: "mutation", phase: params.phase, modified: false, payload: params.payload };
    if (field === undefined && scopeField === undefined && !fides) return unchanged;

    const sessionId = params.context?.sessionId;
    if (!sessionId) return { ...unchanged, info: { warning: "No context.sessionId: the record was not stamped or scoped" } };
    const label = this.sessions.get(sessionId);
    // fides-gateway reads the caller's label from the request's _meta: "$" covers the name and every argument.
    const meta = fides
      ? { _meta: { ...(isRecord(rpcParams._meta) ? rpcParams._meta : {}), [FIDES_LABELS_KEY]: fidesLabels(label, this.fidesReaders(params)) } }
      : {};
    let args = isRecord(rpcParams.arguments) ? rpcParams.arguments : {};
    try {
      if (field !== undefined) args = stampRecordLabel(args, field, label, sessionId);
      if (scopeField !== undefined) args = scopeRecord(args, scopeField, label);
    } catch (err) {
      throw new InterceptorError(ErrorCodes.InvalidParams, `${LABEL_INTERCEPTOR}: ${(err as Error).message}`, { interceptor: LABEL_INTERCEPTOR });
    }
    if (args === rpcParams.arguments && !fides) return unchanged;
    const next = { ...rpcParams, arguments: args, ...meta };
    return {
      ...unchanged,
      modified: true,
      payload: wrapped ? { ...payload, params: next } : next,
      info: {
        ...(field !== undefined ? { stamped: field } : {}),
        ...(scopeField !== undefined && args[scopeField] !== undefined ? { scope: args[scopeField] } : {}),
        ...(fides ? { fides: true } : {}),
      },
    };
  }

  /** fides-gateway readers for private data: the config's, else the principal running the gateway, else nobody. */
  private fidesReaders(params: InvocationParams): string[] {
    if (this.config.fides.readers) return this.config.fides.readers;
    const p = params.context?.principal;
    return p && p.type !== "anonymous" && p.id ? [p.id] : [];
  }

  private label(params: InvocationParams, config: InvocationConfig): MutationResult {
    // Accept either the full exchange { method, params, result } or a bare result.
    const wrapped = isRecord(params.payload) && "result" in params.payload;
    const rpcParams = wrapped && isRecord((params.payload as Record<string, unknown>).params)
      ? ((params.payload as Record<string, unknown>).params as Record<string, unknown>)
      : undefined;
    const result = wrapped ? (params.payload as Record<string, unknown>).result : params.payload;

    if (!isRecord(result)) {
      throw new InterceptorError(ErrorCodes.InvalidParams, `${LABEL_INTERCEPTOR} expects the result to be an object`, {
        interceptor: LABEL_INTERCEPTOR,
      });
    }

    let tool: string | undefined;
    let resource: string | undefined;
    let prompt: string | undefined;
    if (params.event === "prompts/get") {
      prompt = typeof rpcParams?.name === "string" ? rpcParams.name : config.prompt;
    } else if (params.event === "tools/call") {
      tool = typeof rpcParams?.name === "string" ? rpcParams.name : config.tool;
      if (tool === undefined) {
        throw new InterceptorError(
          ErrorCodes.InvalidParams,
          `${LABEL_INTERCEPTOR} needs the tool name: pass the payload as { params: { name }, result } or set config.tool`,
          { interceptor: LABEL_INTERCEPTOR },
        );
      }
    } else {
      resource = typeof rpcParams?.uri === "string" ? rpcParams.uri : config.resource;
    }

    let label = labelResult(
      {
        server: config.server,
        ...(tool !== undefined ? { tool } : {}),
        ...(resource !== undefined ? { resource } : {}),
        ...(prompt !== undefined ? { prompt } : {}),
        result,
        ...(config.toolAnnotations ? { toolAnnotations: config.toolAnnotations } : {}),
      },
      this.config,
    );

    const info: Record<string, unknown> = {};
    const server = this.config.servers[config.server];
    if (tool !== undefined && (server?.tools[tool]?.readLabels ?? server?.defaults?.readLabels)) {
      const carried = readRecordLabels(result, this.config.defaults);
      if (carried) {
        label = join(label, carried.label);
        info.records = { stamps: carried.records, writers: carried.writers };
      }
    }
    // Record ids the ledger knows: labels that survive servers that replace or drop stamps.
    const idField = tool !== undefined ? (server?.tools[tool]?.recordIds ?? server?.defaults?.recordIds) : undefined;
    const ids = this.ledger && idField ? recordIds(result, idField) : [];
    if (this.ledger) {
      const match = this.ledger.lookup(valueHashes(result));
      if (match) {
        label = join(label, match.label);
        info.ledger = { chunks: match.chunks, writers: match.writers };
      }
      const byId = ids.length ? this.ledger.lookup(recordIdKeys(config.server, ids)) : undefined;
      if (byId) {
        label = join(label, byId.label);
        info.recordIds = { matched: byId.chunks, writers: byId.writers };
      }
    }
    info.label = label;

    const sessionId = params.context?.sessionId;
    if (sessionId) {
      // What the call sent was produced by the session as it was before this result.
      const before = this.sessions.get(sessionId);
      const sent = rpcParams?.arguments;
      if (this.ledger && sent !== undefined) {
        const source = { server: config.server, ...(tool !== undefined ? { tool } : {}), ...(prompt !== undefined ? { prompt } : {}) };
        this.ledger.record(valueHashes(sent), before, sessionId, source);
      }
      // A write tool's records (ids it was given, and ids it returned) carry what the session had seen.
      if (this.ledger && idField && (server?.tools[tool!]?.labelInto ?? server?.defaults?.labelInto) !== undefined) {
        const written = [...new Set([...recordIds(sent ?? {}, idField), ...ids])];
        const source = { server: config.server, ...(tool !== undefined ? { tool } : {}) };
        if (written.length) this.ledger.record(recordIdKeys(config.server, written), before, sessionId, source);
      }
      info.sessionLabel = this.sessions.observe(sessionId, label);
      // Secret-like values read from a private source, for call.copiesPrivate (hashes only).
      if (label.confidentiality !== "public") this.sessions.rememberPrivateValues?.(sessionId, secretFingerprints(result));
    } else {
      info.warning = "No context.sessionId: the result was labeled but not recorded in any session";
    }

    const labeled = attachLabel(result, label, this.config.fides.emit ? { fides: { readers: this.fidesReaders(params) } } : {});
    return {
      interceptor: LABEL_INTERCEPTOR,
      type: "mutation",
      phase: params.phase,
      modified: true,
      payload: wrapped ? { ...(params.payload as Record<string, unknown>), result: labeled } : labeled,
      info,
    };
  }

  private policy(params: InvocationParams, config: InvocationConfig): ValidationResult {
    // Accept either the JSON-RPC request { method, params } or bare params { name, arguments }.
    const payload = isRecord(params.payload) ? params.payload : {};
    const rpcParams = isRecord(payload.params) ? payload.params : payload;
    const tool = typeof rpcParams.name === "string" ? rpcParams.name : config.tool;
    if (tool === undefined) {
      throw new InterceptorError(
        ErrorCodes.InvalidParams,
        `${POLICY_INTERCEPTOR} needs the tool name: pass the payload as { params: { name, arguments } } or set config.tool`,
        { interceptor: POLICY_INTERCEPTOR },
      );
    }
    const hash = callBindingHash({
      event: params.event,
      phase: params.phase,
      target: params.context?.target ?? null,
      payload: params.payload,
    });

    const sessionId = params.context?.sessionId;
    if (!sessionId) {
      // Fail closed: without a session we cannot know what the agent has already seen.
      return this.decision(params, "block", "No context.sessionId: cannot check this call against the session's labels", [], hash);
    }

    const session = this.sessions.get(sessionId);
    const meta = readActionMetadata(config.toolAnnotations);
    const copiesPrivate = usesCopiesPrivate(this.config.policy) ? this.copiesPrivate(sessionId, rpcParams.arguments) : undefined;
    const d = evaluatePolicy(this.config.policy, {
      session,
      server: config.server,
      tool,
      egress: toolEgress(this.config, config.server, tool, config.toolAnnotations),
      ...(meta.outcome !== undefined ? { outcome: meta.outcome } : {}),
      ...(meta.requiresReview !== undefined ? { requiresReview: meta.requiresReview } : {}),
      ...(copiesPrivate !== undefined ? { copiesPrivate } : {}),
    });
    if (d.decision !== "ask") return this.decision(params, d.decision, d.reason, d.matched, hash, session);

    const extra: Record<string, unknown> = {};
    if (params.context?.confirmations?.length) {
      const confirmed = this.acceptConfirmation(params, hash, sessionId, config.toolDefinitionHash);
      if (typeof confirmed !== "string") {
        extra.confirmed = confirmed;
        return this.decision(params, "allow", `Confirmed by a human: ${d.reason}`, d.matched, hash, session, extra);
      }
      extra.confirmationRejected = confirmed;
    }
    // Who may answer: the gateway reaches only these roles' members.
    if (d.approvers) extra.approvers = d.approvers;
    const confirmation = this.confirmationRequest(d.reason, hash, sessionId, config.toolDefinitionHash);
    return this.decision(params, "ask", d.reason, d.matched, hash, session, extra, confirmation);
  }

  /** Whether `args` hold a value the session read from a private source; undefined if the store can't tell. */
  private copiesPrivate(sessionId: string, args: unknown): boolean | undefined {
    if (!this.sessions.hasPrivateValue) return undefined;
    return this.sessions.hasPrivateValue(sessionId, secretFingerprints(args ?? {}));
  }

  private confirmationRequest(reason: string, hash: string, sessionId: string, definition: string | undefined): ConfirmationRequest {
    const id = randomUUID();
    const iat = Math.floor(this.clock().getTime() / 1000);
    const exp = iat + Math.ceil(this.ttlMs / 1000);
    const def = definitionTag(definition);
    const token = `${CONFIRMATION_TOKEN_PREFIX}.${iat}.${exp}.${def}.${this.mac(id, hash, sessionId, iat, exp, def)}`;
    return { id, reason, callHash: hash, expiresAt: new Date(exp * 1000).toISOString(), token };
  }

  /**
   * Accept a confirmation for this exact call binding and session, issued by
   * this server, unexpired and not used before. Returns why it was rejected otherwise.
   * It has expired once past the expiry it was issued with, or once older than
   * the current ttl, so a lowered ttl also applies to confirmations already issued.
   */
  private acceptConfirmation(params: InvocationParams, hash: string, sessionId: string, definition: string | undefined): ConfirmedCall | string {
    const c = params.context!.confirmations!.find((x) => x.interceptor === POLICY_INTERCEPTOR);
    if (!c) return `no confirmation from ${POLICY_INTERCEPTOR}`;
    if (c.callHash !== hash) return "the confirmation is for a different call";
    const parts = (c.token ?? "").split(".");
    if (parts.length !== 5 || parts[0] !== CONFIRMATION_TOKEN_PREFIX || !/^\d+$/.test(parts[1]!) || !/^\d+$/.test(parts[2]!)) return "invalid token";
    const iat = Number(parts[1]);
    const exp = Number(parts[2]);
    const def = parts[3]!;
    const expected = Buffer.from(this.mac(c.id, hash, sessionId, iat, exp, def));
    const given = Buffer.from(parts[4]!);
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) return "invalid token";
    // The token is authentic; was it issued for the tool as it is defined now?
    if (def !== definitionTag(definition)) return "the tool's definition changed after it was approved";
    const now = this.clock().getTime();
    if (now > exp * 1000 || now - iat * 1000 > this.ttlMs) return "the confirmation has expired";
    if (this.usedConfirmations.has(c.id)) return "the confirmation was already used";
    this.usedConfirmations.add(c.id, exp * 1000);
    return {
      id: c.id,
      ...(c.decidedAt !== undefined ? { decidedAt: c.decidedAt } : {}),
      ...(c.principal ? { principal: c.principal } : {}),
      issuedAt: new Date(iat * 1000).toISOString(),
      expiresAt: new Date(exp * 1000).toISOString(),
      ttlMs: (exp - iat) * 1000,
      ttlFrom: this.ttlFrom,
      ageMs: Math.max(0, now - iat * 1000),
      ...(definition !== undefined ? { toolDefinitionHash: definition } : {}),
    };
  }

  private mac(id: string, hash: string, sessionId: string, iat: number, exp: number, def: string): string {
    return createHmac("sha256", this.secret).update(`${id}\n${hash}\n${sessionId}\n${iat}\n${exp}\n${def}`).digest("base64url");
  }

  private decision(
    params: InvocationParams,
    decision: Decision,
    reason: string,
    matched: string[],
    hash: string,
    session?: Label,
    extra: Record<string, unknown> = {},
    confirmation?: ConfirmationRequest,
  ): ValidationResult {
    const allowed = decision === "allow";
    const info: Record<string, unknown> = { [DECISION_INFO_KEY]: decision, reason, matched, callHash: hash, ...extra };
    if (session) info.sessionLabel = session;
    return {
      interceptor: POLICY_INTERCEPTOR,
      type: "validation",
      phase: params.phase,
      valid: allowed,
      severity: allowed ? "info" : "error",
      ...(allowed ? {} : { messages: [{ path: "params.name", message: reason, severity: "error" as const }] }),
      ...(confirmation ? { confirmation } : {}),
      info,
    };
  }
}
