# amep-mcp-evidence: signed call statements for MCP tool calls

The MCP extension `io.modelcontextprotocol/call-statements`, **revision 0.6**, on the MCP TypeScript SDK's extension API: `{ id, setup(ctx) }`, from typescript-sdk#2820. It's proposed in modelcontextprotocol/agents-ig#31 (`proposals/0000-amep-evidence-extension.md`).

**What it does:** for each tool call a client opts in for, a server that installs the extension signs one **call statement**. The statement says:
- whether the call ran: `completed`, `not_executed` or `failed_after_effects`;
- how many effects it had;
- the SHA-256 digest of the arguments exactly as the server received them.

The server stores the statement before it returns the result, so a client whose response was lost can fetch it. Anyone holding the statement can check it offline with the server's published key.

**Status: experimental.** The extension API ships in `@modelcontextprotocol/server` and `client` **2.5.0**, and the API itself is marked experimental. This package is tested against 2.5.0.

## Names and negotiation

| | |
|---|---|
| Extension | `io.modelcontextprotocol/call-statements` |
| Request `_meta` | `io.modelcontextprotocol/invocation-id` |
| Result `_meta` | `io.modelcontextprotocol/call-statement` |
| Server settings | `{ "revision": "0.6", "receiptRecovery": "amep-receipt://{invocation}", "keys": "https://…" }`. `receiptRecovery` is optional; there is no `callStatements` member. |
| Client settings | `{ "revision": "0.6", "wantsReceipts": true }` |

**Protocol eras:**
- **Protocol `2026-07-28` and later:** the server advertises its settings in `server/discover`. The client sends its settings on each request, in `_meta["io.modelcontextprotocol/clientCapabilities"]`, and those are authoritative for that request.
- **Protocol `2025-11-25` and earlier:** both sides use `capabilities.extensions` in `initialize`.

**Revisions:** a peer that advertises another revision is treated as not supporting the extension.

**Revision 0.3 names are not accepted.** That means the extension `io.github.stafordtituss/amep-evidence` and its `io.github.stafordtituss/amep-*` keys. Peers that use them don't see this extension and get core MCP behaviour. Whether to accept them during a transition is Open Question 4 of the proposal, and this package has no option for it.

## Server

```js
import { McpServer } from "@modelcontextprotocol/server";
import { amepEvidence, recordEffect, NotExecuted } from "@stafordtituss/amep-mcp-evidence";
import { jwkSet, toJwk } from "@stafordtituss/amep-mcp-evidence/keys";

const evidence = amepEvidence({ observerKey, observedBy: "server:tickets.example",
  keysUrl: "https://tickets.example/.well-known/call-statement-keys.json" });
const mcp = new McpServer({ name: "tickets", version: "1.0.0" }, { extensions: [evidence] });

// Publish at keysUrl: a JWK Set (RFC 7517) with roles, nbf/exp and revoked.
const published = jwkSet(toJwk(observerKey, { nbf: 1767225600, exp: 1798761600, revoked: false }));

mcp.registerTool("update_ticket", { inputSchema }, async ({ ticket_id, status }) => {
  if (locked(ticket_id)) throw new NotExecuted("ticket is locked");    // refused before acting: signed not_executed
  await tickets.update(ticket_id, status);
  recordEffect("saas.update", `tickets:issue/${ticket_id}`, "write_shared", { reversible: true });   // counted
  return { content: [{ type: "text", text: "updated" }] };
});
```

Tools are ordinary `registerTool` tools. The extension wraps `tools/call` with `ctx.use(...)`, and it only adds the statement to the result's `_meta`.

**Options:**
- `receiptRecovery: false` serves no statements through `resources/read` and leaves `receiptRecovery` out of the settings.
- `store` replaces the in-memory statement store (`MemoryStatementStore`) with a durable one. A production server documents how long it keeps statements.

## Key set

The `keys` URL serves a JWK Set (RFC 7517, section 5). Ed25519 keys are OKP keys on the Ed25519 curve (RFC 8037), with `x` in base64url. Each key carries:
- `kid` and `alg`;
- the members the extension adds: `roles` (a key signs statements only with `observer`), `nbf` (inclusive) and `exp` (exclusive), and `revoked` (a key is revoked when `revoked` is present and not `false`).

`toJwk` and `jwkSet` publish AMEP keys this way. `keySetFromJwks` reads a JWK Set back into AMEP's key-set form, with `x` in hex.

## Signatures: Ed25519 only

`proof.alg` must equal the `alg` of the signing key in the key set, and both must be `Ed25519`. The signature covers `"AMEP-v0.3" 0x00 "call_statement" 0x00` followed by the JCS form of the statement without `proof` (`proof.v` is `2`). Acceptance follows AMEP's strict rule: canonical `R` and `S`, and no small-order keys.

**This package does not implement ML-DSA-65.** The proposal makes ML-DSA-65 optional for servers and checkers, and this package neither signs nor checks with it:
- a JWK of another algorithm is kept only to name it;
- a statement with any algorithm other than Ed25519 is not evidence, and the check records `unsupported algorithm: <alg>`;
- the call's outcome is then not established, exactly as if no statement had arrived.

## Client and gateway

```js
import { Client } from "@modelcontextprotocol/client";
import { amepEvidenceClient, supportsStatements } from "@stafordtituss/amep-mcp-evidence";
import { Gateway, checkStatement } from "@stafordtituss/amep-mcp-evidence/gateway";

const client = new Client(info, { extensions: [amepEvidenceClient()] });
// after connecting:
if (supportsStatements(client)) {
  const gw = new Gateway(client, await Gateway.discoverKeys(client));
  await gw.call("update_ticket", { ticket_id: "4821", status: "closed" },
    { action: "saas.update", resource: "tickets:issue/4821", effect: "write_shared" });
  gw.outcome(gw.lastInvocationId);   // { established: true, disposition: "completed", effectCount: 1 }
}
```

**Invocation ids.** Each call gets a fresh id from `newInvocationId()`: `i-` followed by 128 bits from the CSPRNG in base64url, for example `i-RjQ2kcUM5rdq4lgZo4xZKw`. It is a nonce. Nobody recomputes it; the value checkers recompute is `args_digest`.

**Checking a statement.** `checkStatement` follows the proposal's four steps:
1. `invocation` equals the id sent;
2. `args_digest` equals the SHA-256 of the JCS form of the arguments sent. A statement with `args_unbound: "non_ijson_number"` instead, for arguments that hold numbers outside I-JSON at exactly the paths in `args_unbound_paths`, leaves the binding not established (`argumentsBound: false`, with `argsUnboundPaths`), never a mismatch. If the arguments sent hold no such number, or hold them at other paths, the server received other arguments;
3. the key is in the set, declares the same `alg`, has `observer`, is not revoked, is inside its `nbf`–`exp` window at the statement's `t`, and the signature verifies;
4. the disposition and count are well formed, and `effects_basis` is present exactly for `completed` with 0, with a known value; otherwise the statement is malformed. The result carries it as `effectsBasis`, so a completed/0 outcome is never read without its source.

A statement that fails any step is not evidence, and the gateway records why in `gw.rejected` and `gw.outcome(id)`.

**AMEP evaluation.** The reference `Gateway` also signs an AMEP invocation for each call and keeps the accepted statements as an AMEP 0.3 packet, so `gw.evaluate()` returns AMEP's verdict.
- A statement whose arguments differ from those sent is not evidence of the outcome. It does go into the packet, because AMEP reads it as `violated` (I2): the call was changed in transit (vector `arguments-rewritten-in-transit`).
- Revision 0.6 carries no per-effect receipts, so a `completed` call is `unresolved` (I7) in AMEP. The statement shows the call ran, not what it did.
- A verified `not_executed` statement is `preserved`. A `completed` statement with 0 effects says the call ran, so the invocation's declared effect, with no receipt, stays `unresolved` (I7).

**Recovery.** After a lost response, the gateway reads the statement with `resources/read` at the server's `receiptRecovery` URI, with `{invocation}` replaced by the URL-encoded id. The resource body is `{"call_statement": {...}}`. The outcome is **not established** when the statement can't be recovered:
- the server doesn't advertise `receiptRecovery` (no read is attempted);
- the read fails;
- the resource is not found.

Not established is never evidence that the call did not run, nor that it did.

## When "nothing was executed" is signed

`not_executed` is signed only when the server knows the tool did not run. A tool that ran and forgot `recordEffect` must never get a signed claim that nothing ran (the same premature-closure class as the Tasks finding below).
- **The tool threw `NotExecuted` before acting:** signed `not_executed`.
- **A normal result with no effect recorded, from a tool the server knows has none:** signed `completed` with `effect_count` 0. The statement says how the server knows, in `effects_basis`, inside the signature: `tool_affirmed` when the tool called `recordNoEffect()` during the call, else `declared_readonly` when it is registered with MCP's `readOnlyHint: true` annotation. Neither is proof that nothing happened; `ledger_observed`, an effect ledger independent of the tool, would be, and this package has none, so it never signs it. The gateway reports the basis as `effectsBasis` in `gw.outcome(id)`.
- **A normal result with no effect recorded, and nothing known:** the tool may have acted without recording it. The outcome is unknown, so **no statement is signed or stored**, and the gateway grades the call unattested (`reason: "no statement returned: unattested"`), never `not_executed`.
- **An error result with nothing recorded:** the same. The SDK turns a thrown tool error into an error result before middleware sees it, so the client finds the outcome not established.
- **Effects recorded, then an error:** `failed_after_effects`, with the count.
- **Effects recorded in a call that also called `recordNoEffect()`:** a tool bug. The effects are signed, and the `report` option (default `console.warn`) is told.

## Arguments with numbers outside I-JSON

A number beyond ±(2^53 − 1), or one that isn't finite (`1e400`), canonicalizes differently across implementations (spec 12.1, "Number range"), so no digest over it can be shared. `1e400` is the worst case: JavaScript parses it to `Infinity`, and `JSON.stringify` writes that as `null`, so a careless pipeline changes its type, not only its precision. The extension never fails the call for it: the statement carries `args_unbound: "non_ijson_number"` instead of `args_digest`, with `args_unbound_paths`, the JSON Pointer (RFC 6901) of each such number, sorted by UTF-16 code units and never its value, and the gateway's own invocation leaves `args_digest` out too (`test/no-effects-and-numbers.test.mjs`).

The gateway, holding the arguments it sent, accepts the unbound statement only when its own numbers outside I-JSON are at exactly those paths. A hop that moved one, or added one at a new path, fails step 2 as a rewrite. A third party holding only the statement can't verify that: for it, no binding was established, for a reason the signer asserts. `effects_basis`, `args_unbound_paths` and the unattested grade were suggested by Brandon (Voicescape) in review of the proposal.

## Calls run as tasks

The proposal's "Composition with Tasks" (agents-ig#31, clarification 3). The SDK owns the Tasks wire (from 2.6.0, `TasksExtension` and a `TaskStore`) and leaves running the work to the server, so the extension provides two pieces and the server's task runner supplies the rest:
- **One task per invocation.** When the server may answer with a task, the invocation id is the idempotency key for task creation. That's when the request declares `io.modelcontextprotocol/tasks` in its capabilities (protocol 2026-07-28, SDK 2.6.0) or carries an earlier draft's `params.task`. A repeat of an accepted id returns the existing task, even when the repeats arrive together, and never creates a second one. A repeat whose arguments differ is rejected with `InvalidParams`. Direct calls are not deduplicated: a lost direct response is recovered with `resources/read`.
- **The statement at the terminal status.** A response that hands back a task is never signed, whatever told the server to create it. That covers SDK 2.6.0's flat handle (`resultType: "task"`, top-level `taskId`) and the earlier nested `task.taskId`. The call hasn't finished, so "no effect recorded" says nothing yet. The work runs through `extension.runTask(taskId, work)`, where tools report effects with `recordEffect` as usual. At the end it signs the statement with `task` set to the task id, inside the signature, so a statement for one task can't be presented for another. It stores the statement under the invocation id, so the statement outlives the task, and returns the final result with the statement in `_meta`.

With SDK 2.6.0, start the work inside the tool handler, as the SDK's Tasks example does, and complete the task with what `runTask` returns:

```js
const store = new InMemoryTaskStore();
const evidence = amepEvidence({ observerKey, observedBy, keysUrl, taskStore: store });
const tasks = new TasksExtension(store);
const mcp = new McpServer(info, { extensions: [tasks, evidence] });

mcp.registerTool("update_ticket", { inputSchema }, async (input, ctx) => {
  const task = await tasks.create(ctx, { ttlMs: 60_000 });
  const handle = store.handle(task.taskId);
  void evidence.runTask(task.taskId, async () => {
    recordEffect("saas.update", "tickets:issue/4821", "write_shared");
    return { content: [{ type: "text", text: "closed" }] };
  }, { complete: final => handle.complete(final) });
  return task;
});
```

Pass `complete` so the task store records the terminal status before the statement becomes recoverable: otherwise `resources/read` could return a completed statement while `tasks/get` still says working (found by Maxim Frolov's second run). A runner that starts the work later, after the handle came back, calls `runTask` the same way. Effects the handler recorded before handing back the task count in the task's statement. A thrown `NotExecuted` ends the task as `not_executed`. Any other throw, such as a failure or a cancellation whose effects aren't known, ends it with no statement, as for direct calls. If the server answers directly instead of creating a task, the call is signed like any direct call, without `task`.

A repeat of an accepted invocation id returns the task handle, never the result. Without `taskStore`, that's the handle from creation time, so its `status` can be stale: a repeat after the task completed still says `working`, and the client learns the current status with `tasks/get`. Pass the Tasks extension's store as `taskStore` and the repeat carries the task's current `status`, `statusMessage` and `lastUpdatedAt`, read with `taskStore.get(taskId, { principal })`. If you set the Tasks extension's `principal` option, pass the same function as `taskPrincipal`. A task the store doesn't return, or a store that throws, leaves the creation-time handle. Either way the answer is marked as a replay, in `_meta["io.modelcontextprotocol/invocation-replay"]` as `{ replayed: true, status, as_of }`: `status` is the status the handle reports, and `as_of` is when the server recorded the creation-time handle, or when it read the store for this answer, so "working when created" is never read as "working now". The answer that creates the task carries no marker. A client should take no status as current beyond its `as_of`, and should read a repeat's answer without the marker, from a server written before revision 0.6, as a status of unknown age. Found in a later run by Maxim Frolov (agents-ig#31), where the repeat returned `working` and the next `tasks/get` showed `completed`; the handler still ran once (`test/tasks-sdk26.test.mjs`). Naming the state was Brandon's (Voicescape) pin.

Found by Maxim Frolov running this extension on SDK 2.6.0 (agents-ig#31). The middleware didn't recognise the flat handle, so it signed `not_executed` on each creation response while the task was still working, and didn't deduplicate a repeated invocation id. `test/tasks-sdk26.test.mjs` reproduces that run.

## Changes for revision 0.6

- **Revision:** `revision` is `"0.6"`. The proposal folded its clarifications to revision 0.5 into the text and took a new number, because peers match the revision exactly. A 0.6 server and a 0.5 client don't negotiate statements, so the failure is no statements, never misread ones.
- **Replay marker:** the answer to a repeat of an accepted invocation id carries `_meta["io.modelcontextprotocol/invocation-replay"]`, `{ replayed: true, status, as_of }`, in place of the earlier `snapshot` member, `{ status, as_of }`. The export `SNAPSHOT_KEY` is now `REPLAY_KEY`.

## Changes from revision 0.3 (package 0.1.0-alpha.1)

- **Names:**
  - the extension is now `io.modelcontextprotocol/call-statements`, with `_meta` keys `io.modelcontextprotocol/invocation-id` and `io.modelcontextprotocol/call-statement`;
  - the 0.3 names are not accepted;
  - `receiptSettings` and `supportsReceipts` are now `statementSettings` and `supportsStatements`, and `MemoryReceiptStore` is now `MemoryStatementStore`.
- **Settings:** `revision` is `"0.5"`. `effectReceipts` and `callStatements` are gone, and `receiptRecovery` is optional.
- **Scope:** per-effect receipts, the invocation digest and the mandate reference are no longer sent. In the proposal they are later pieces. `recordEffect` now only counts effects, and the `assurance` option is gone.
- **Invocation ids:** 128 CSPRNG bits in base64url, with an `i-` prefix. The old ids were UUIDv4, 122 random bits.
- **Key set:** a JWK Set in place of AMEP's own key-set format. Key validity is checked at the statement's `t`, and `revoked` counts when it is present and not `false`.
- **Unsupported algorithms:** recorded as such. The outcome is then not established.

## The SDK 2.4.0 prototype

The prototype (`prototypes/mcp-amep-evidence-ts`) wrapped each tool handler, so its argument digest covered the arguments *after* schema validation. The middleware sees the raw request, so `args_digest` covers the arguments exactly as the client sent them, even when the schema fills in defaults (`test/raw-arguments.test.mjs`).

## Tests

```bash
npm test
```

There are 104 tests. They run real MCP sessions on both protocol eras (`initialize`, and `2026-07-28` with `server/discover`), over in-memory, HTTP and stdio transports. They cover:
- the key set and each step of checking a statement, including an ML-DSA-65 statement, which is not evidence;
- recovery and the cases where it fails;
- when a call with no effect recorded is signed (`readOnlyHint`, `recordNoEffect()`, a refusal, or nothing) and its `effects_basis`, and arguments holding a number outside I-JSON (`args_unbound`, `args_unbound_paths`, and a rewrite that moves a big number);
- calls run as tasks: the statement at the terminal status, `task` inside the signature, recovery after the task, one task per invocation (including concurrent repeats), a repeat after completion with and without `taskStore`, and a repeat with other arguments rejected (`test/tasks.test.mjs` and `test/tasks-sdk26.test.mjs`, which drive the middleware directly, since the SDK runs no tasks itself);
- a cross-check of the verdicts against AMEP's Python verifier.

Install `@modelcontextprotocol/server` and `@modelcontextprotocol/client` 2.5.0 or later first (peer dependencies).
