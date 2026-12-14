# @adtl/gateway

> **Experimental.** ADTL is a personal open-source project built on draft MCP proposals ([trust-annotations](https://github.com/modelcontextprotocol/experimental-ext-tool-annotations), [SEP-2624 interceptors](https://github.com/modelcontextprotocol/experimental-ext-interceptors)) that are still changing. It is not a security guarantee: don't rely on it to protect production systems yet. Feedback is very welcome.

![How ADTL fits between your agent and its tools](https://raw.githubusercontent.com/probita-ai/adtl/main/docs/adtl-sketch-v3.png)

An MCP gateway for AI agents. It sits between your agent (Claude Code, Cursor, any MCP client) and your MCP servers, and:

- **labels every tool result**: where it came from, whether it can be trusted, how sensitive it is (MCP's draft `trust-annotations` format)
- **checks every tool call** against what the session has already seen: allow, ask, or block
- **asks you on your phone** before risky calls, with Allow / Deny buttons (via [ntfy](https://ntfy.sh)), and can email you notices
- **writes an audit log** of every decision (no arguments or results are stored)

It stops attacks like the 2025 GitHub MCP exfiltration, where a public issue told an agent to post private repository contents in a comment.

## Playground

Try it without setting anything up:

```sh
npx -y @adtl/gateway playground          # opens http://localhost:4317
```

It runs the real gateway in front of fake GitHub and memory servers, with a page that walks through three test cases (a prompt injection in an issue, an injection remembered in memory and triggered in a later session, and ordinary work), with ADTL on and off. It shows every call's label and decision, the session label, what reached GitHub, approvals as Allow / Deny buttons, the config (edit it and press Apply) and the audit log. It listens on 127.0.0.1 only and keeps everything in a temporary folder. `--port <n>` picks another port; `--no-open` doesn't open the browser.

## Quick start

1. Describe your tools in `adtl.yaml`:

   ```yaml
   servers:
     github:
       tools:
         get_issue:   { integrity: untrusted, confidentiality: public,  egress: none }
         get_file:    { integrity: trusted,   confidentiality: private, egress: none }
         add_comment: { integrity: trusted,   confidentiality: public,  egress: public }

   policy:
     rules:
       - name: private-stays-private
         when: { session.confidentiality: [private, secret], tool.egress: public }
         then: block
         reason: Private data must not reach a public tool

   gateway:
     upstreams:
       github:
         command: npx
         args: ["-y", "@modelcontextprotocol/server-github"]
         env: { GITHUB_PERSONAL_ACCESS_TOKEN: "${GITHUB_TOKEN}" }
   ```

2. Point your MCP client at the gateway, for example in Claude Code:

   ```sh
   claude mcp add adtl -- npx -y @adtl/gateway --config /absolute/path/to/adtl.yaml
   ```

3. Your agent now sees the upstream tools as `github__get_issue`, `github__add_comment`, and so on. When a call is stopped, the agent receives an error result that explains why.

## Configuration

One file holds both the labels and the gateway settings.

### Labels: what each tool returns, and where it can send data

| Key | Values | Meaning |
|---|---|---|
| `integrity` | `trusted`, `untrusted` | Can the tool's *result* be trusted to influence actions? Content from strangers (issues, emails, web pages) is untrusted. |
| `confidentiality` | `public`, `private`, `secret` | Who may see the tool's *result*? |
| `egress` | `none`, `internal`, `external`, `public` | Where *calling* the tool can send data. |
| `labelInto` | an argument name, e.g. `metadata` | Write tools of servers that store an object per record: stamp the session label into it. See [labels on records](#labels-on-records). |
| `readLabels` | `true` | Read tools of those servers: join the stamps found on returned records into the result's label. |
| `scopeInto` | a scope-id argument, e.g. `run_id` | Write tools of servers that resolve references from earlier messages of the same scope (such as Mem0): give a tainted session's writes a scope of their own. |

Tools without a rule use the defaults (`untrusted`, `private`, egress `unknown`). That's safe but strict, so describe the tools you use. Resources and prompts use the server's `defaults`.

#### Tools that describe themselves: action-metadata

Some servers annotate their tools with the Tool Annotations IG's draft [`action-metadata`](https://github.com/modelcontextprotocol/experimental-ext-tool-annotations/blob/main/specification/draft/action-metadata.mdx) extension (`annotations["io.modelcontextprotocol/action-metadata"]`). The gateway reads it as the server's own claim:

| Field | Used as | From any server | Only with `acceptServerClaims: true` |
|---|---|---|---|
| `returnMetadata.source` | result integrity | `open-world` makes it `untrusted` | `first-party` makes it `trusted` |
| `returnMetadata.sensitivity` | result confidentiality | anything but `public` makes it at least `private` (`credentials` / `secret`: `secret`) | `public` |
| `inputMetadata.destination` | egress | `external` / `public`, or anything stricter than your rule | `local` / `internal` (as `internal`), `none` |
| `outcome` | policy condition `tool.outcome` | yes | |
| `requiresReview` | `ask` before the call | yes | |

Your rules still come first: a claim can make them stricter, never looser. Unknown values are ignored. The extension is a draft, so its values may change.

#### Drafting rules with `init`

List your servers under `gateway.upstreams`, then let `init` draft a rule for every tool:

```sh
adtl-gateway init -c adtl.yaml           # print the updated config, change nothing
adtl-gateway init -c adtl.yaml --write   # update the file (original kept as adtl.yaml.bak)
```

`init` connects to each upstream and lists its tools.

- **Presets** cover the GitHub (`github-mcp-server`), filesystem and fetch servers, Slack (`@modelcontextprotocol/server-slack` and `slack-mcp-server`) and Gmail (`@gongrzhe/server-gmail-autoauth-mcp`). A preset says what the server's reads and writes mean; the server's `readOnlyHint` decides which tools are reads, so new tools are covered too. For servers without hints, the preset lists their tools by name. Slack messages and email are untrusted and private; posting to Slack is external egress, and so are sending email and Gmail filters, which can forward mail.
- **Other servers** get rules from their action-metadata destination if they declare one, else their MCP tool hints. Either only sets egress, because they are the server's own claims: every result stays `untrusted` and `private` until you change it. These lines are marked `review`.
- Entries already in the file are never changed, so you can re-run `init` after a server adds tools. Tools the server no longer offers are reported, not removed.
- Edits keep your comments, but the YAML may be reformatted slightly (e.g. `[a]` becomes `[ a ]`).

Always review the result: a preset is a starting point, not a judgment about your data.

#### Starting from Claude Code's `.mcp.json`

If your servers are already set up in Claude Code, import them:

```sh
adtl-gateway init -c adtl.yaml --from .mcp.json           # print both files, change nothing
adtl-gateway init -c adtl.yaml --from .mcp.json --write   # write them (originals kept as .bak)
```

- Every stdio and HTTP server in `.mcp.json` becomes an upstream, with its command, args, env, url and headers. `${VAR}` and `${VAR:-default}` keep working, because the gateway expands them the same way. Names that aren't valid upstream ids are adjusted (`docs.api` becomes `docs-api`).
- `adtl.yaml` is created if it doesn't exist, with restrictive defaults and the two example policy rules; then rules are drafted for every tool as above.
- With `--write`, the imported servers in `.mcp.json` are replaced by one `adtl` entry that runs `npx -y @adtl/gateway@<version> --config adtl.yaml`. Everything else in the file is kept. Restart Claude Code afterwards.
- SSE servers stay in `.mcp.json`, because the gateway only speaks Streamable HTTP. So do entries that already run the gateway, and upstreams already in `adtl.yaml` are never changed. Re-running is safe.
- Any file with `mcpServers` works, such as Claude Desktop's `claude_desktop_config.json`. Servers added with `claude mcp add` live in `~/.claude.json` instead; list them with `claude mcp list`.

The gateway starts upstream servers with a minimal environment plus their `env:` entries, not your whole shell environment. If a server relied on a variable from your shell, add it under its `env:`, e.g. `GITHUB_TOKEN: "${GITHUB_TOKEN}"`.

Labels only get stricter as a session goes on. A session that has read anything untrusted stays untrusted until the session ends.

### Policy

Rules match on `session.integrity`, `session.confidentiality`, `tool.egress`, `tool` (`server.tool` globs such as `github.*`), [`call.copiesPrivate`](#copied-private-values), and, for tools that declare [action-metadata](#tools-that-describe-themselves-action-metadata), `tool.outcome` (`benign`, `consequential`, `irreversible`) and `tool.requiresReview`. They decide `allow`, `ask` or `block`. When several rules match, the most restrictive decision wins. A tool that says `requiresReview: true` gets `ask` when no rule blocks it; set `policy.honorRequiresReview: false` to turn that off. `ask` waits for a human when [approvals](#approvals) are configured, and blocks otherwise.

#### Copied private values

`call.copiesPrivate: true` matches a call whose arguments hold a value the session read earlier from a `private` or `secret` result: a token from `.env` pasted into a report, a password written into a script. A session label can't tell that write from a normal one, because nearly every session is already private; copied values can.

```yaml
policy:
  rules:
    - name: ask-before-copying-private-values
      when: { call.copiesPrivate: true, tool.egress: [internal, external, public, unknown] }
      then: ask
```

- Only secret-like values count: 16 or more letters, digits, `_`, `-` or `+` in a row, with both letters and digits, not plain hex (so git commit ids, hashes and UUIDs don't count), and not a folder name in a path.
- The session keeps hashes of those values, never the values (`<session>.values` next to the session's label file). `ADTL_SESSIONS_DIR` and the hooks' self-protection cover it.
- It works for calls through the gateway and for the Claude Code hooks, which share the session. A sub-agent's calls are checked against its parent's values too.
- It only sees verbatim copies. A value that was re-encoded, split or paraphrased doesn't match.
- A session store that can't tell (a custom `SessionStore` without `hasPrivateValue`) counts every call as copying, so the rule fails closed.

On [MCPHunt's traces](../../examples/mcphunt-eval/), this rule on top of the example policy stops 78.0% of leaks with 12.7% of clean runs interrupted, against 95.2% and 95.7% for asking before every write once the session is private.

### Gateway

| Key | Meaning |
|---|---|
| `gateway.upstreams.<id>` | A stdio server (`command`, `args`, `env`, `cwd`) or an HTTP server (`url`, `headers`). The `<id>` must match the key under `servers:`. |
| `gateway.audit` | Path of a JSONL audit log, relative to the config file. Hash-chained; see [Checking the audit log](#checking-the-audit-log). |
| `gateway.mode` | `active` (default) or `audit`. See [Trying a policy safely](#trying-a-policy-safely). |
| `gateway.approvals` | Ask a human about `ask` decisions. See [Approvals](#approvals). |
| `gateway.interceptorTimeoutMs` | Timeout per interceptor call (default 5000) |
| `gateway.interceptorOverrides.<name>` | Execution policy for one interceptor, overriding what it declares: `failOpen`, `priorityHint`, `mode`, `timeoutMs`, and `hooks` (may only narrow the declared hooks). See [Interceptor overrides](#interceptor-overrides). |
| `gateway.interceptors` | Custom interceptor server command (default: the bundled `@adtl/interceptors`) |
| `gateway.interceptorServers.<id>` | More interceptor servers, stdio or Streamable HTTP, whose interceptors run beside ADTL's. See [More interceptor servers](#more-interceptor-servers). |
| `gateway.principal` | Who runs this gateway: `{ id, type?, claims? }`. `${VAR}` works in `id`. Default: anonymous. See [Authorization](#authorization). |
| `gateway.roles` | Who may use which tools, prompts and resources. Deny by default once present. See [Authorization](#authorization). |
| `gateway.cedar` | Cedar policies for attribute-based rules: `{ policies, entities?, timeZone? }`. See [Cedar policies](#cedar-policies). |
| `gateway.openfga` | OpenFGA checks for relationship rules: `{ url, storeId, modelId?, token?, relation?, timeoutMs?, tools? }`. See [OpenFGA](#openfga). |

#### More interceptor servers

SEP-2624 interceptors can come from several servers. Add other people's interceptors (PII redaction, logging, your own checks) next to ADTL's:

```yaml
gateway:
  interceptorServers:
    pii: { command: npx, args: ["-y", "some-pii-interceptor"] }   # local, over stdio
    audit: { url: https://audit.example.com/mcp, headers: { Authorization: "Bearer ${AUDIT_TOKEN}" } }
```

- Each interceptor is invoked on the server that advertised it, in the usual order: mutators by priority then name, validators in parallel.
- They get the call's payload and context, but not ADTL's per-call `config` (server, tool, annotations), so their own defaults apply.
- The gateway refuses to start if a server can't be reached, doesn't declare the interceptors extension, or offers an interceptor whose name another server already uses.
- `adtl.label` runs late (priority 1000) so its label describes the final content. A mutator that would run after it gets a warning at startup, since it could change or drop the label; give it a lower `priorityHint` with an [override](#interceptor-overrides).
- Sinks (`type: "sink"`, proposed in [experimental-ext-interceptors#28](https://github.com/modelcontextprotocol/experimental-ext-interceptors/pull/28)) react to a call without affecting it: an activity feed, an avatar, a background indexer. They run in parallel once validation has passed (after the validators when sending, before the mutators when receiving) and the gateway never waits for them. A sink that fails or times out is logged as a warning and never blocks, whatever its `failOpen`. A call a validator stops never reaches a sink. The gateway refuses to start if a sink declares `mode: "audit"` or an override gives it one.

#### Interceptor overrides

SEP-2624 lets the gateway owner change how each interceptor runs without changing the interceptor server. Key them by interceptor name:

```yaml
gateway:
  interceptorOverrides:
    adtl.label: { timeoutMs: 10000 }          # a slow ledger on a network drive
    pii.redact:                                 # a third-party interceptor
      priorityHint: -50000
      hooks: [{ events: ["tools/call"], phase: response }]
```

The gateway refuses to start if an override names an interceptor the server doesn't offer, or lists hooks the interceptor doesn't declare: hooks can only be narrowed. `gateway.mode: audit` (or `--audit`) still wins over a per-interceptor `mode`. Overrides that relax `adtl.policy` or `adtl.label` (`mode: audit`, `failOpen: true`, or narrowed `hooks`) are allowed, with a warning at startup.

#### Checking the audit log

Each entry lists the interceptors that ran for the call, with the execution policy each ran under, as SEP-2624 asks: `interceptors: [{ name, phase, mode, modeFrom, failOpen, failOpenFrom, timeoutMs, failed? }]`, where `*From` is `override` (set by the gateway: `--audit` or `interceptorOverrides`) or `default` (declared by the interceptor).

Each line carries `prev`, the hash of the line before, and `hash`, over the line itself. Check the chain with:

```sh
adtl-gateway audit verify -c adtl.yaml      # or: adtl-gateway audit verify ./adtl-audit.jsonl
```

It exits 1 if a line was edited, removed, reordered or inserted, and prints the hash of the last line. Cutting lines off the end is not detected, so note that hash somewhere else if you need to check later. Lines written by 0.4 or earlier are reported as written before the chain. The gateway and the Claude Code hook append through a lock file (`<log>.lock`), so their lines stay in one chain. The hook blocks `Write`/`Edit` on the log and asks before shell commands that mention it. The chain has no secret: an agent with shell access could still rewrite the whole file consistently. A signed receipt fixes what a session did at the time you take it (see below).

#### Session receipts

A receipt is a signed summary of every call one session made through the gateway and the Claude Code hooks, taken from the audit log: for each call the tool, outcome, decision, approver, call hash, result label and the hash of its log line, plus counts. Arguments and results are never included.

```sh
adtl-gateway receipt list -c adtl.yaml                     # sessions in the log, newest first
adtl-gateway receipt <session> -c adtl.yaml -o receipt.json
adtl-gateway receipt verify receipt.json --log adtl-audit.jsonl --key ed25519:...
adtl-gateway key                                           # this machine's public key
```

- Receipts are signed with this machine's Ed25519 key, `~/.adtl/signing-key.pem` (or `ADTL_SIGNING_KEY`), created on first use and readable only by you. `adtl-gateway key` prints the public key to give to whoever checks your receipts.
- `verify` checks the signature; with `--key`, that your key made it; with `--log`, that the log is intact and the receipt lists every line the session wrote between its first and last call, so a call can't be left out.
- A receipt is refused if the audit log's chain is broken.
- The same key signs ledger entries and declassifications (see [Label ledger](#label-ledger)). The Claude Code hook blocks `Write`/`Edit` on the key file and asks before shell commands that mention it. A signature shows which key signed and that nothing changed since; it doesn't stop someone who can read the key, such as an agent with shell access as you, from signing records of their own. Keep the key out of the agent's reach if that matters, for example by pointing `ADTL_SIGNING_KEY` at a file the agent's user can't read.

`${VAR}` in commands, args, env, URLs and headers is read from the environment, so secrets stay out of the file.

### Approvals

With approvals configured, an `ask` decision holds the call and sends you a push notification with **Allow** and **Deny** buttons. Allow runs the call; Deny, or no answer before the timeout, stops it.

```yaml
gateway:
  approvals:
    timeoutSeconds: 50              # no answer means deny (default 50)
    ntfy:
      topic: ${ADTL_NTFY_TOPIC}     # a long random name; subscribe to it in the ntfy app
      # server: https://ntfy.example.com   # default https://ntfy.sh
      # token: ${NTFY_TOKEN}               # for access-controlled topics
    email:                          # optional, notify only
      smtp: { host: smtp.example.com, port: 465, user: "${SMTP_USER}", pass: "${SMTP_PASS}" }
      from: adtl@example.com
      to: you@example.com
      on: [pending, blocked]        # also: approved, denied, timeout, undeliverable
```

Setup: install the [ntfy app](https://ntfy.sh), subscribe to your topic, and set `ADTL_NTFY_TOPIC` in the gateway's environment, for example in Claude Code's `.mcp.json` `env`.

How it works and what to know:

- **No open ports.** The buttons post your answer to a reply topic (`<topic>-reply`) on the same ntfy server, and the gateway listens there.
- **Answers are signed.** Each button carries a token that only answers that one call (it's bound to the call's hash), only once, and only until it expires. Forged, reused or late answers are ignored.
- **Approvals expire.** An approval stays usable for 15 minutes from when ADTL asks, and is spent on the one call it approved. Change it with `confirmations.ttlSeconds` at the top level of `adtl.yaml`; it must be longer than `timeoutSeconds`, or the gateway won't start. Restarting the gateway invalidates every outstanding approval.
- **Keep the topic private.** Anyone who can read your topic can press your buttons. Use a long random topic name on ntfy.sh, or an access-controlled topic on your own ntfy server.
- **Nothing sensitive is sent.** Notifications and emails name the tool, the server, the reason and a short call reference (the first 12 hex digits of the call hash, which match `callHash` in the audit log), never the call's arguments or results. To see the arguments before you answer, approve in the MCP client (below).
- **Email never contains approve links,** because mail security scanners open links automatically and would approve calls by themselves.
- **Mind client timeouts.** Many MCP clients give up on a request after 60 seconds, so the default timeout is 50. The gateway sends progress notifications while it waits, which lets clients that reset their timeout on progress wait longer.
- **Every outcome is logged.** The audit log records `approval: { outcome, channel, waitedMs }` for each call that was asked, and `approver` when the answer came from a named approver. A call that ran on an approval also records `confirmation: { issuedAt, expiresAt, ttlMs, ttlFrom, ageMs }`: the expiry that applied, whether it was the default, and how old the approval was when used.
- **A lost connection isn't a block.** If the connection to the upstream fails or times out after a call was sent, the call may have run. It's logged as `"outcome": "unknown"`, never `blocked` (which says it didn't run) or `upstream_error` (which means the server answered). The agent is told to check before trying again. If it does try the identical call again, the approval request warns that the earlier one may already have run, and that entry records `previousOutcomeUnknown`. Receipts count these calls under `unknown`.

#### Calls that point at things

An approval covers the call's bytes, but some arguments are references: `post_comment(number: 42)` can stay byte-identical while issue 42 is edited into something else. For such tools, name a read tool that resolves the reference:

```yaml
servers:
  github:
    tools:
      post_comment:
        snapshot:
          tool: read_issue                         # a read tool on the same server
          arguments: { repo: /repo, number: /number }   # JSON Pointers into the call's arguments
```

When the call needs approval, the gateway calls `read_issue` before asking and again just before sending, and stops the call if the result changed in between (`what this call refers to changed after it was approved`). If the reference can't be read, nobody is asked and the call doesn't run. The snapshot results go to nobody, so they don't label the session; the audit log records `snapshot: { tool, before, after }` as hashes. A read tool whose result changes on every call (a view counter, a timestamp) would stop every approved call, so pick one that returns only what the approval is about.

#### Retrying writes safely

When the connection fails after a call was sent, the call may have run (`"outcome": "unknown"`). For write tools that can carry a key, ADTL can do better:

```yaml
servers:
  github:
    tools:
      post_comment:
        idempotency:
          keyInto: /client_token                  # JSON Pointer: where ADTL writes the key
          readBack:                               # optional: how to look for a call that ran
            tool: list_comments
            arguments: { repo: /repo, number: /number }
```

- **A key on every call.** ADTL writes a fresh random key at `keyInto`, after every check, so the call hash and the approval are those of the agent's call. A key the agent set itself is replaced. The audit entry records `idempotencyKey`.
- **The same key on a retry.** If an identical call is sent again after its outcome was unknown, it carries the earlier call's key, so an upstream that deduplicates on the key runs it once. The approval request says so.
- **Reading back.** With `readBack`, when the connection fails after sending, ADTL calls the read tool once and looks for the key in what it returns. If the key is there, the call ran: the agent is told not to send it again, and the entry is logged as `forwarded` with `readBack: { found: true, afterMs }`. If it isn't there yet (some stores take a moment to show a write), the call stays `unknown`. A later identical call reads back again first. If the key shows up then, that call is logged as `"outcome": "recognized"`, is not run again, and nobody is asked to approve it.
- Read-back results go to nobody, so they don't label the session. ADTL only remembers unknown outcomes while the gateway is running. After a restart, a retry gets a new key, and only the audit log still has the `unknown` entry.

#### Approving in the MCP client

Clients that support MCP elicitation (a server asking the user a question in the client) can show the request in place, so you don't need a phone:

```yaml
gateway:
  approvals:
    elicitation: true     # off by default
```

- The request appears in the client with Allow and Deny, and shows the call's arguments exactly as ADTL checked them: the canonical JSON of the payload the call hash covers, not a reformatted version, with the start of that hash. Arguments longer than 4000 characters are cut, and the prompt says how much is not shown. This is the only channel that shows arguments, because it appears in your own client rather than going through a third party.
- Allow runs that one call; Deny, declining, dismissing or no answer stops it. The answer goes through the same signed token as a push button, so it can only answer the call it was asked about.
- If ntfy is configured too, both are asked and the first answer wins. Clients without elicitation support are simply not asked.
- It's off by default because a client that accepts elicitations by itself, without a person, would approve calls. Turn it on only for clients that always show the prompt to you.
- It's never used for rules with named approvers: the client can't say who answered.

#### Approving with an authenticator app

For a stronger answer than a click, ask for a 6-digit code from an authenticator app (Google Authenticator, 1Password, ...). Codes are made offline on your phone, and a client that accepts prompts by itself can't produce one.

```sh
adtl-gateway totp setup          # shows a QR code to scan; --force replaces an existing secret
adtl-gateway totp check 123456   # does this code match right now? (doesn't use it up)
```

```yaml
gateway:
  approvals:
    totp: true            # wins over elicitation: true
```

- The prompt appears in the client, as with elicitation, and asks for the code. The model never sees the prompt or the code. Three wrong codes, declining or no answer stops the call.
- A code works for the one pending call, once, within one 30-second step either way. The last used step is kept next to the secret, so a code can't be replayed after a restart.
- The secret is kept in the macOS Keychain, or elsewhere in a file only you can read (`ADTL_TOTP_FILE`, default `~/.adtl/totp-secret`). The gateway won't start with `totp: true` and no secret.
- Clients without elicitation support aren't asked: other configured channels still work, and with none the call is blocked. It's never used for rules with named approvers.
- An agent with shell access as the same user may still be able to read the secret. The hooks refuse writes to these files and ask before commands that mention them, but that's a speed bump. To rule it out, run the gateway on another machine.

#### Who may approve

By default, whoever can read the shared topic can approve, and ADTL can't tell who did. A policy rule can name the roles whose members may answer instead. Each member gets their own topic:

```yaml
policy:
  rules:
    - name: no-public-write-after-untrusted
      when: { session.integrity: untrusted, tool.egress: [public, external, unknown] }
      then: ask
      approvers: [security-leads]       # roles from gateway.roles

gateway:
  roles:
    security-leads: { members: [alice, bob], tools: ["*.*"] }
  approvals:
    approvers:
      alice: { ntfy: { topic: "${ALICE_NTFY_TOPIC}" } }
      bob:   { ntfy: { topic: "${BOB_NTFY_TOPIC}" } }
```

- The request goes only to the approvers' own topics, never to the shared one. Each person's buttons carry tokens signed for them, and an answer counts only if it comes back on that person's reply topic, so the audit log records who approved (`approver: alice`) and nobody else can. Email notices still go out.
- If several matching rules name approvers, a person may answer only if they are in one of the roles of every rule.
- The gateway refuses to start if a rule names a role that isn't under `gateway.roles`, a role with member `"*"`, or a member without a channel under `gateway.approvals.approvers`.
- Rules without `approvers:` use the shared topic as before. One approval is enough; requiring two, and stopping people from approving their own calls, are not supported yet.
- Under Claude Code's hooks an "ask" goes to Claude Code's own permission prompt, which doesn't know about approvers.

### Trying a policy safely

Run in audit mode first to see what your policy would stop, without stopping anything:

```sh
adtl-gateway --config adtl.yaml --audit
```

or set `gateway.mode: audit` in the file. In audit mode every call goes through and results are not changed. Labels are still tracked, so the decisions are the same as in active mode. Each line in the audit log gets `"mode": "audit"`, and a call the policy would have stopped is logged as `"outcome": "forwarded"` with `"decision": "ask"` or `"block"`, the reason and the matching rules. Once the log looks right, remove the flag.

## Claude Code: cover the built-in tools too

The gateway only sees MCP calls. Claude Code's own tools (`WebFetch`, `WebSearch`, `Bash`, `Read`, ...) don't go through it, so a page fetched with `WebFetch` would not taint the session, and `Bash` could send data anywhere. `adtl-gateway hook` closes that gap. Add it to `.claude/settings.json` (or `~/.claude/settings.json` for every project):

```json
{
  "hooks": {
    "PreToolUse":         [{ "matcher": "*", "hooks": [{ "type": "command", "command": "npx -y @adtl/gateway hook --config /absolute/path/to/adtl.yaml", "timeout": 10, "onFailure": "block" }] }],
    "PostToolUse":        [{ "matcher": "*", "hooks": [{ "type": "command", "command": "npx -y @adtl/gateway hook --config /absolute/path/to/adtl.yaml", "timeout": 10 }] }],
    "PostToolUseFailure": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "npx -y @adtl/gateway hook --config /absolute/path/to/adtl.yaml", "timeout": 10 }] }],
    "SubagentStart":      [{ "matcher": "*", "hooks": [{ "type": "command", "command": "npx -y @adtl/gateway hook --config /absolute/path/to/adtl.yaml", "timeout": 10 }] }]
  }
}
```

(A global install, `npm i -g @adtl/gateway` and then `adtl-gateway hook ...`, starts faster than `npx`.)

What it does:

- **After each tool runs**, it labels the output and adds it to the session label. Built-in tools are labeled as the server `claude-code`.
- **Before each tool runs**, it checks the call against the same policy as the gateway. `block` denies the call. `ask` shows Claude Code's own permission prompt, so you approve in the terminal. `allow` gives no answer, so your normal Claude Code permissions still apply. ADTL never approves a call on its own.
- **It shares one session label with the gateway.** Claude Code gives the gateway its session id (`CLAUDE_CODE_SESSION_ID`), and both keep the label in `~/.adtl/sessions/<id>.jsonl` (set `ADTL_SESSIONS_DIR` to change the directory). A `WebFetch` taints the session for `github__add_comment`, and a private file read through the gateway counts against a later `Bash` call. Labels last for the whole Claude Code session, including `--resume`.
- **It covers MCP servers that skip the gateway**, such as connectors added in claude.ai. Their tools are labeled as their server name (`mcp__<server>__<tool>` → server `<server>`), so you can describe them under `servers:` like any upstream. The gateway's own tools (`mcp__adtl__*`) are skipped; pass `--gateway-server <name>` if you registered the gateway under another name.
- **It fails closed.** If the hook can't decide, it exits with code 2, which stops the call.
- **It writes to the same audit log** (`gateway.audit`) with `"via": "claude-code-hook"`, and follows `gateway.mode: audit`. Calls made inside a sub-agent carry `"agent": { id, type }`; see [Sub-agents](#sub-agents). The config needs no `gateway:` section if you only use the hooks.

Built-in labels, which you can override under `servers.claude-code.tools`:

| Tools | Result | Egress |
|---|---|---|
| `Read`, `Grep`, `Glob` | trusted, private | none |
| `WebFetch`, `WebSearch` | untrusted, public | external (a URL or query can carry data out) |
| `Bash`, `Monitor` | unknown, private | unknown |
| `Agent` / `Task` | unknown, private | none (the sub-agent's own calls are checked too) |
| `Write`, `Edit`, `TodoWrite`, other bookkeeping tools | trusted, public | none |
| anything else | your `defaults` | unknown |

With the [example policy](../../examples/adtl.yaml), `Bash` and `WebFetch` run freely in a fresh session, but ask first once the session has read untrusted content, because `no-public-write-after-untrusted` matches `tool.egress: [public, external, unknown]`.

The hook also refuses `Write` and `Edit` on your ADTL config and session files, and asks before shell commands that mention the session directory, so the agent can't simply clear its own taint. This is a speed bump, not a sandbox.

### Sub-agents

A sub-agent starts from its parent's label, and what it reads taints the parent: the two share one session label. A sub-agent's answer mixes everything it saw, so sharing is the only safe default.

- **Claude Code.** MCP calls from sub-agents go through the same gateway, so they share its session anyway. For built-in tools, the `SubagentStart` hook (in the snippet above) records which session each sub-agent was started in. Its later hook calls then use the parent's label even if Claude Code reports a session id of its own for them; Claude Code's docs suggest it reports the parent's. Audit entries name the sub-agent: `"agent": { "id": "…", "type": "Explore" }`.
- **Other frameworks.** Start each sub-agent's gateway with its parent's session id and its own agent id:

  ```sh
  ADTL_SESSION_ID=<parent session> ADTL_AGENT_ID=researcher-1 ADTL_AGENT_TYPE=researcher \
    npx -y @adtl/gateway --config adtl.yaml
  ```

  `ADTL_SESSION_ID` keeps the label in the shared session files (`ADTL_SESSIONS_DIR`, default `~/.adtl/sessions`), like `CLAUDE_CODE_SESSION_ID` does, and wins over it. `ADTL_AGENT_ID` and `ADTL_AGENT_TYPE` go on every audit entry.

## Label ledger

Session labels end with the session. If an agent writes untrusted content to a file, a fresh session reading that file tomorrow would trust it. The ledger remembers who wrote what:

- After a call by a session that has read untrusted or private data, the text the call sent (tool arguments; with the Claude Code hooks also `Write` and `Edit` content, `Task` prompts and lines a shell command added to files) is recorded by content hash with the session's label. Clean sessions record nothing.
- Every result the gateway or the hooks label is looked up. If it contains recorded text, that label is joined in, with the origin `adtl-ledger` / `session:<id>`, and the audit entry gets `ledger: { chunks, writers }`.
- It is on by default and shared by the gateway, the interceptors and the hooks: one SQLite file at `~/.adtl/ledger.db` (or `ADTL_LEDGER`). Configure it in `adtl.yaml`:

  ```yaml
  ledger:
    enabled: true          # default
    path: ./ledger.db      # optional; relative to this file
    retentionDays: 90      # default
  ```

Look after it with:

```sh
adtl-gateway ledger stats
adtl-gateway ledger verify                  # exit 1 if an entry was changed, removed, or signed by another key
adtl-gateway ledger declassify notes.md --reason "checked by hand, no instructions"
                                            # after checking it: clear the label of its current content
adtl-gateway ledger declassified            # recent declassifications: when, who, what and why
```

`--reason` is required. Declassifying is where taint tracking tends to erode, as it turns into a reflex, so each one is kept with who did it, the file and the reason, for review with `declassified`.

Matching is by normalized chunks (whole text, paragraphs, lines of 32+ characters), so text copied into a bigger file still matches, and text the agent rewrote was already recorded with its session's label. Text a person rewrites by hand, binary files, and content an MCP server returns in another encoding (such as base64) are not matched. The Claude Code hook blocks `Write`/`Edit` on the ledger file and asks before shell commands that mention it or `ledger declassify`. Entries are hash-chained and, from 0.6, signed with this machine's key (the same one as [receipts](#session-receipts)), declassifications included, so a reader elsewhere can check who labeled content. `verify` reports entries signed by another key, bad signatures, and unsigned entries after signed ones; entries written before signing are counted, not refused. Someone who can read the key can still sign a rebuilt file.

See [the delayed-injection demo](../../examples/delayed-injection-demo) (`npm run demo:ledger`).

### Labels on records

Some memory servers extract facts with a model on write, or merge records, so what comes back matches no text the session sent and the ledger can't recognize it. If the server stores a metadata object with each record and returns it on read, let the label travel with the record:

```yaml
servers:
  memory:
    tools:
      add_memory:    { egress: internal, labelInto: metadata, scopeInto: run_id, recordIds: id }
      update_memory: { egress: internal, labelInto: metadata, recordIds: id }
      search_memory: { integrity: trusted, confidentiality: public, egress: none, readLabels: true, recordIds: id }
```

- **Write.** On every `add_memory` and `update_memory` call the gateway sets `metadata["adtl/record-label/<session>"]` to `{ integrity, confidentiality, writer }` from the session, and drops any stamp keys the agent put there. Each session stamps under its own key, so on a server that lays an update's metadata over the stored metadata (as Mem0 does), a clean session's update adds a stamp instead of replacing a tainted one.
- **Read.** On `search_memory`, stamps anywhere in the result (also inside JSON text) are joined into its label, with the origin `adtl-record` / `session:<id>`, and the audit entry gets `records: { stamps, writers }`. Anyone who can write to the store can write a stamp, so stamps only make a label stricter. A malformed stamp counts as the global defaults.
- **Scope.** Some servers also keep recent raw messages per scope, without metadata, and resolve references in a new message from them: Mem0 keeps the last 10 per `user_id`/`agent_id`/`run_id` and asks its extractor to resolve pronouns from them. A clean session writing under a tainted session's ids could then store a fact built from the tainted text, with a clean stamp. With `scopeInto: run_id`, a tainted session's writes get a run id named after its label (`<run_id>:adtl-untrusted-public`, or just `adtl-untrusted-public`), so the server keeps its messages apart. Clean sessions keep their ids, minus any label mark the agent added, so they can't join a tainted scope. Mem0 filters searches by the ids a call sets: a read that names the agent's own `run_id` doesn't see the tainted session's records, and one by `user_id` alone sees them all, with their stamps.
- **Tools that return text without metadata** can't carry the label, and the ledger can't recognize extracted text. Give them a strict rule, such as `integrity: untrusted`. In Mem0 that is `history()`, and on Mem0's hosted MCP server `list_events` and `get_event_status`.
- **Record ids.** With `recordIds: id` (and the ledger on), the gateway also remembers a tainted session's writes by record id: the ids a write tool is given (`update_memory`'s `id`) and returns (`add_memory`'s `ids`). Reads join the label back for any id they return, and the audit entry gets `recordIds: { matched, writers }`. This keeps the label when a server's update replaces the metadata instead of merging it, which [Mem0's hosted docs](https://github.com/probita-ai/adtl/issues/48) describe for `update_memory`.
- **Merges.** A server that folds records together (Mem0's hosted Merge) keeps the label when the merged text still holds the tainted text as a whole line or paragraph (the ledger recognizes it), and the hidden, merged-away record keeps it by id. A merge that rewords the text loses it: if your account runs Merge, give the read tools a strict rule.
- **Servers that drop or replace metadata** without returning record ids (when they consolidate records into new ones, for example) can't carry the label either. Give their read tools a strict rule.

## FIDES and fides-gateway

ADTL's labels map onto [FIDES](https://arxiv.org/abs/2505.23643), the information-flow model behind Microsoft's [fides-gateway](https://github.com/microsoft/fides-gateway), so the two can sit in one chain.

- **Reading** is always on. Results that carry fides-gateway labels (`_meta["com.github.ifc/labels"]`, JSONPath → `{ integrity, confidentiality: [readers] }`) count as the server's own claims, like trust-annotations: they can make a label stricter, and relax it only with `acceptServerClaims: true`. Any reader list without `"public"` means `private`, and the strictest path wins.
- **Writing** is opt-in:

  ```yaml
  fides:
    emit: true
    readers: [alice@example.com]   # optional: who may read private data; default: gateway.principal.id, else nobody
  ```

  Results then also carry the label in fides-gateway's form, and every outgoing tool call carries the session's label in its `_meta` (one `"$"` entry, which covers the name and every argument), so a fides-gateway behind ADTL can enforce on it.

FIDES has two integrity levels, so `unknown` becomes `untrusted`. It has reader sets instead of levels, so `private` and `secret` both become the configured readers. To check the mapping against fides-gateway's own code, see [examples/fides-interop](../../examples/fides-interop).

## How it works

```
agent ──▶ adtl-gateway ──▶ upstream MCP servers
              │
              └─▶ adtl-interceptors (separate process, SEP-2624)
                    adtl.policy  checks the call before it runs
                    adtl.label   labels the result after it returns
```

### Authorization

Labels and the policy decide whether a call may run given what the session has seen. Authorization decides before that whether the caller may use the tool, resource or prompt at all.

Roles in the config:

```yaml
gateway:
  principal: { id: "${USER}" }      # who runs this gateway
  roles:
    maintainers: { members: [alice, bob], tools: ["github.*"] }
    readers:     { members: ["*"],        tools: ["github.read_*", "github.get_*"], resources: ["github://acme/website/*"] }
```

- A call is allowed if a role the caller belongs to grants it. Once `roles:` is present, everything else is denied.
- `tools` and `prompts` are `server.name` patterns with `*`, as in policy rules; `resources` are URI patterns. Members are principal ids; `"*"` means everyone, including an anonymous caller.
- Over stdio the caller is whoever started the gateway, set with `gateway.principal`. Without it the caller is anonymous and only roles with `members: ["*"]` apply (the gateway warns at startup).
- `tools/list`, `prompts/list` and `resources/list` leave out what the caller may not use, so the agent doesn't try it. Hiding is a convenience, not the security boundary: a call to a hidden tool is still checked and denied. Lists are checked without arguments, and nothing is hidden in audit mode. Resource templates are always listed.

#### Cedar policies

For rules roles can't express (working hours, tool arguments, groups kept in another system), write [Cedar](https://www.cedarpolicy.com/) policies:

```sh
npm install @cedar-policy/cedar-wasm      # optional dependency, only needed for gateway.cedar
```

```yaml
gateway:
  principal: { id: "${USER}" }
  cedar:
    policies: ./adtl.cedar        # relative to adtl.yaml
    entities: ./entities.json     # optional: groups and attributes, in Cedar's entities JSON
    timeZone: Europe/Berlin       # optional: for context.time (default: the gateway's)
```

```cedar
// Everyone may read issues.
permit (principal, action == Action::"tools/call", resource == Tool::"github.issue_read");

// Maintainers may use any GitHub tool, on weekdays during working hours.
permit (principal in Group::"maintainers", action, resource)
when { context.server == "github" && context.time.hour >= 9 && context.time.hour < 18
       && !["Sat", "Sun"].contains(context.time.weekday) };

// Anyone may comment in the orgs listed on their entity (entities.json: "attrs": { "orgs": ["acme"] }).
permit (principal, action == Action::"tools/call", resource == Tool::"github.add_issue_comment")
when { context.listing || (principal has orgs && principal.orgs.contains(context.arguments.owner)) };

// Nobody reads secrets files.
forbid (principal, action, resource == Tool::"github.get_file_contents")
when { context has arguments && context.arguments has path && context.arguments.path like "*secret*" };
```

Each call becomes a Cedar request:

| | |
|---|---|
| principal | `User::"<id>"`, `Service::"<id>"`, or `Anonymous::"anonymous"` without an id |
| action | `Action::"tools/call"`, `Action::"resources/read"` or `Action::"prompts/get"` |
| resource | `Tool::"<server>.<tool>"`, `Prompt::"<server>.<prompt>"` or `Resource::"<uri>"` |
| context | `server`, `principalId`, `listing`, `time: { hour, minute, weekday }`, and `arguments` |

- Cedar denies unless a policy permits, and a `forbid` beats any `permit`. The denial names the forbidding policy (`policy0`, `policy1`, … in file order).
- Lists are checked with `listing: true` and no `arguments`. Start a policy that reads arguments with `context.listing ||`, or the tool is hidden from lists (calls are still checked with arguments).
- Arguments are passed without nulls, with fractions as strings. Objects with `__entity` or `__extn` are passed as JSON strings, so a tool argument can't name an entity.
- With `roles` set too, both must allow. A policy file that doesn't parse stops the gateway at startup; an evaluation error denies the call.

#### OpenFGA

For relationship rules such as "bob can comment on repos in org acme", point the gateway at an [OpenFGA](https://openfga.dev/) server (or Auth0 FGA). It needs no extra package.

```yaml
gateway:
  principal: { id: "${USER}" }
  openfga:
    url: http://localhost:8080
    storeId: "${FGA_STORE_ID}"
    modelId: "${FGA_MODEL_ID}"      # optional: pin an authorization model
    token: "${FGA_TOKEN}"           # optional: bearer token
    relation: can_use               # optional: the default relation
    tools:                          # optional: per-resource rules, from the call's arguments
      github.add_issue_comment: { relation: can_comment, object: "repo:{owner}/{repo}" }
```

Each call becomes one OpenFGA check:

| | Value |
|---|---|
| user | `user:<id>`, `service:<id>`, or `user:anonymous` |
| relation | the tool's rule, else `relation` |
| object | the tool's rule, else `tool:<server>.<tool>`, `prompt:<server>.<name>` or `resource:<uri>` |

Ids are percent-encoded, since OpenFGA ids can't hold `:`, `#`, `@` or spaces, so `{owner}/{repo}` is stored as `repo:acme%2Fwebsite`; write your tuples the same way. A missing or non-scalar `{argument}` denies the call. Tool lists have no arguments, so tools whose object needs them stay listed and are checked when called. If OpenFGA errors or can't be reached within `timeoutMs` (2000 by default), the call is denied. With `roles` or `cedar` as well, every one must allow.

#### Your own authorizer

Or your own `Authorizer` in code:

```ts
import { AdtlGateway, type Authorizer } from "@adtl/gateway";

const readOnly: Authorizer = {
  name: "read-only",
  check: ({ principal, server, tool }) =>
    tool?.startsWith("get_") || tool?.startsWith("read_")
      ? { allow: true }
      : { allow: false, reason: `${principal.id ?? "anonymous"} may only read from ${server}` },
};

new AdtlGateway({ upstreams, invoker, authorizer: readOnly, principal: { type: "user", id: "alice" } });
```

Pass an array (`authorizer: [roles, readOnly]`) to ask several in turn: the first denial wins.

- It runs on every `tools/call`, `resources/read` and `prompts/get`, before the interceptors. A denial stops the call whatever the policy says; an allow still leaves the call to the policy.
- It gets `{ principal, event, server, tool | resource | prompt, arguments }`. The principal is also passed to the interceptors as SEP-2624 `context.principal`. Over stdio it is whoever started the gateway (anonymous unless set).
- Denials are audited with `denied: { by, reason }`. An authorizer that throws denies the call. In audit mode denials are logged and the call still runs.
- The Claude Code hooks don't use it yet.

The gateway fails closed. If an interceptor errors or times out, the call is stopped. If a result can't be labeled, it is withheld. If the interceptors are missing, the gateway refuses to start. (In audit mode such failures are logged as warnings instead.)

## Limits of this version

- Tools, resources and prompts are proxied. Resource subscriptions, `list_changed` notifications and completions are not passed through yet.
- Resources and prompts are labeled by server defaults (`servers.<id>.defaults`) or the global defaults; there are no per-resource or per-prompt rules yet. A resource URI that two upstreams could serve is refused rather than guessed.
- Approvals come from ntfy, email notices and, through the MCP client, a prompt (`elicitation: true`) or an authenticator code (`totp: true`).
- Session labels last for one agent session: one gateway process, or under Claude Code one Claude Code session (shared with the hooks). The [label ledger](#label-ledger) carries them into files, memory servers and sub-agents by content, and [sub-agents](#sub-agents) share their parent's label, but the gateway doesn't sign or read [A2A](../../docs/a2a-trust-labels-v1.md) messages itself yet. Memory servers that extract facts or merge records on write return text the ledger cannot recognize; use [labels on records](#labels-on-records), or a strict rule for servers that don't keep metadata.
- The Claude Code hooks label tools by name, not by what they touched: a `Read` of a downloaded file is as trusted as a `Read` of your own code.
- Labels are set by your config. Servers' own trust claims can only make labels stricter, unless you set `acceptServerClaims: true`.
- [action-metadata](#tools-that-describe-themselves-action-metadata) needs the tool's annotations from `tools/list`, so it applies to tools behind the gateway. MCP tools that only the Claude Code hooks see are checked without it: `requiresReview` and `tool.outcome` have no effect on them.
- The playground takes `gateway.interceptorOverrides` from your config but no other `gateway:` setting, and never `interceptorServers`, so a web page can't start commands.

## Links

- Repository, demo and examples: https://github.com/probita-ai/adtl
- Related packages: [`@adtl/interceptors`](https://www.npmjs.com/package/@adtl/interceptors), [`@adtl/labels`](https://www.npmjs.com/package/@adtl/labels)

License: Apache-2.0
