/**
 * Gateway configuration: how each upstream server's results are labeled, what
 * kind of egress each tool has, and the policy rules.
 *
 * Example (YAML, parsed by the gateway and validated here):
 *
 *   defaults: { integrity: untrusted, confidentiality: private }
 *   servers:
 *     github:
 *       acceptServerClaims: false
 *       tools:
 *         read_issue:   { integrity: untrusted, confidentiality: public }
 *         get_file:     { integrity: trusted,   confidentiality: private }
 *         post_comment: { egress: public }
 *   policy:
 *     default: allow
 *     rules:
 *       - name: no-exfil-after-untrusted
 *         when: { session.integrity: untrusted, tool.egress: [public, external] }
 *         then: ask
 */
import { z } from "zod";
import { CONFIDENTIALITY_LEVELS, INTEGRITY_LEVELS } from "./label.js";

export const EGRESS_KINDS = ["none", "internal", "external", "public", "unknown"] as const;
export type Egress = (typeof EGRESS_KINDS)[number];

export const DECISIONS = ["allow", "ask", "block"] as const;
export type Decision = (typeof DECISIONS)[number];

const integrity = z.enum(INTEGRITY_LEVELS);
const confidentiality = z.enum(CONFIDENTIALITY_LEVELS);
const egress = z.enum(EGRESS_KINDS);
const oneOrMany = <T extends z.ZodTypeAny>(t: T) => z.union([t, z.array(t).nonempty()]);

/** RFC 6901 JSON Pointer: "" (the whole document) or "/"-separated tokens. */
const jsonPointer = z.string().regex(/^(\/.*)?$/, 'must be a JSON Pointer: "" or start with "/"');

/**
 * How to read what a call's arguments point at, e.g. the issue an issue
 * number names. `tool` is a read tool on the same server; `arguments` maps
 * each of its arguments to a JSON Pointer into the call's arguments.
 */
export const SnapshotRuleSchema = z
  .object({
    tool: z.string().min(1),
    arguments: z.record(z.string(), jsonPointer).default({}),
  })
  .strict();
export type SnapshotRule = z.infer<typeof SnapshotRuleSchema>;

/**
 * Retrying write tools safely. ADTL writes a key into each call at `keyInto`
 * (a JSON Pointer into the arguments) and reuses it when an identical call is
 * sent again after its outcome was unknown, so an upstream that deduplicates
 * on it runs the call once. With `readBack`, ADTL looks for the key in what a
 * read tool on the same server returns, to recognise a call that already ran.
 */
export const IdempotencyRuleSchema = z
  .object({
    keyInto: z.string().regex(/^\/.+/, 'must be a JSON Pointer to an argument, e.g. "/client_token"'),
    readBack: SnapshotRuleSchema.optional(),
  })
  .strict();
export type IdempotencyRule = z.infer<typeof IdempotencyRuleSchema>;

export const ToolRuleSchema = z
  .object({
    /** Integrity of this tool's results. */
    integrity: integrity.optional(),
    /** Confidentiality of this tool's results. */
    confidentiality: confidentiality.optional(),
    /** Where this tool can send data when called. */
    egress: egress.optional(),
    /** Write tools: argument (an object the server stores with each record, e.g. `metadata`) to stamp the session label into. */
    labelInto: z.string().min(1).optional(),
    /** Read tools: join labels stamped on the records in the result (stricter only). */
    readLabels: z.boolean().optional(),
    /** Write tools: scope-id argument (e.g. `run_id`) that keeps a tainted session's writes in a scope of their own. */
    scopeInto: z.string().min(1).optional(),
    /**
     * Field naming record ids (e.g. `id`; `ids` lists are read too). With the ledger, a tainted session's
     * writes are remembered by record id, and reads join the label back by id, even if the server
     * replaced or dropped the record's stamps.
     */
    recordIds: z.string().min(1).optional(),
    /**
     * Calls whose arguments are references (an issue number, a record id): when the call needs
     * approval, the gateway reads what they point at with this read tool before asking, and again
     * just before sending, and stops the call if it changed in between.
     */
    snapshot: SnapshotRuleSchema.optional(),
    /** Write tools: an idempotency key, and optionally a read tool to recognise a call that already ran. */
    idempotency: IdempotencyRuleSchema.optional(),
  })
  .strict();
export type ToolRule = z.infer<typeof ToolRuleSchema>;

export const ServerConfigSchema = z
  .object({
    /**
     * Accept this server's own trust-annotations claims that *relax* a label
     * (e.g. `untrusted: false`). Claims that make a label stricter are always
     * accepted, from any server.
     */
    acceptServerClaims: z.boolean().default(false),
    /** Rule applied to every tool of this server unless the tool overrides it. */
    defaults: ToolRuleSchema.optional(),
    tools: z.record(z.string(), ToolRuleSchema).default({}),
  })
  .strict();
export type ServerConfig = z.infer<typeof ServerConfigSchema>;

export const PolicyRuleSchema = z
  .object({
    name: z.string().min(1),
    when: z
      .object({
        "session.integrity": oneOrMany(integrity).optional(),
        "session.confidentiality": oneOrMany(confidentiality).optional(),
        "tool.egress": oneOrMany(egress).optional(),
        /** `server.tool` names; `*` matches any run of characters, e.g. `github.*`. */
        tool: oneOrMany(z.string().min(1)).optional(),
        /** The tool's action-metadata `outcome`, e.g. `irreversible`. Tools that declare none never match. */
        "tool.outcome": oneOrMany(z.string().min(1)).optional(),
        /** The tool's action-metadata `requiresReview`. Tools that declare none count as false. */
        "tool.requiresReview": z.boolean().optional(),
        /**
         * The call's arguments hold a secret-like value (16+ characters with letters and digits, not plain hex)
         * that the session read from a private or secret source.
         */
        "call.copiesPrivate": z.boolean().optional(),
      })
      .strict(),
    then: z.enum(DECISIONS),
    reason: z.string().optional(),
    /** For `then: ask`: roles (from `gateway.roles`) whose members may answer. Default: whoever the shared channel reaches. */
    approvers: z.array(z.string().min(1)).nonempty().optional(),
  })
  .strict()
  .refine((r) => r.approvers === undefined || r.then === "ask", { message: 'approvers only applies to rules with then: ask', path: ["approvers"] });
export type PolicyRule = z.infer<typeof PolicyRuleSchema>;

export const PolicySchema = z
  .object({
    default: z.enum(DECISIONS).default("allow"),
    rules: z.array(PolicyRuleSchema).default([]),
    /** Ask a human before tools whose action-metadata says `requiresReview: true`, when no rule blocks them. */
    honorRequiresReview: z.boolean().default(true),
  })
  .strict();
export type Policy = z.infer<typeof PolicySchema>;

export const LedgerConfigSchema = z
  .object({
    enabled: z.boolean().default(true),
    /** SQLite file. Default: ADTL_LEDGER, or ~/.adtl/ledger.db. Relative paths resolve against the config file. */
    path: z.string().min(1).optional(),
    /** Entries older than this are forgotten. */
    retentionDays: z.number().int().positive().default(90),
  })
  .strict();
export type LedgerConfig = z.infer<typeof LedgerConfigSchema>;

export const FidesConfigSchema = z
  .object({
    /** Attach fides-gateway labels to results, and the session's label to outgoing tool calls. */
    emit: z.boolean().default(false),
    /** Who may read private data, as fides-gateway reader ids. Default: the gateway principal's id, else nobody. */
    readers: z.array(z.string().min(1)).optional(),
  })
  .strict();
export type FidesConfig = z.infer<typeof FidesConfigSchema>;

export const ConfirmationsConfigSchema = z
  .object({
    /**
     * How long a human's approval stays usable, counted from when ADTL asks.
     * Must be longer than gateway.approvals.timeoutSeconds. Default 900 (15 minutes).
     */
    ttlSeconds: z.number().int().positive().max(86_400).optional(),
  })
  .strict();
export type ConfirmationsConfig = z.infer<typeof ConfirmationsConfigSchema>;

/** Default for confirmations.ttlSeconds. */
export const DEFAULT_CONFIRMATION_TTL_SECONDS = 900;

export const AdtlConfigSchema = z
  .object({
    /** Label for results with no matching rule. Restrictive by default. */
    defaults: z
      .object({ integrity, confidentiality })
      .strict()
      .default({ integrity: "untrusted", confidentiality: "private" }),
    servers: z.record(z.string(), ServerConfigSchema).default({}),
    policy: PolicySchema.prefault({}),
    /** Label ledger: remembers content written by tainted sessions and re-labels it when it is read back. */
    ledger: LedgerConfigSchema.prefault({}),
    /** Interop with FIDES / fides-gateway: also emit labels in its `_meta["com.github.ifc/labels"]` form. */
    fides: FidesConfigSchema.prefault({}),
    /** "ask" confirmations: how long an approval stays usable. */
    confirmations: ConfirmationsConfigSchema.prefault({}),
    /** Settings for adtl-gateway (upstream servers, audit log). Validated by the gateway, ignored here. */
    gateway: z.unknown().optional(),
  })
  .strict();
export type AdtlConfig = z.infer<typeof AdtlConfigSchema>;
export type AdtlConfigInput = z.input<typeof AdtlConfigSchema>;

/** Validate and fill defaults. Throws a ZodError describing every problem. */
export function parseConfig(input: unknown): AdtlConfig {
  return AdtlConfigSchema.parse(input ?? {});
}
