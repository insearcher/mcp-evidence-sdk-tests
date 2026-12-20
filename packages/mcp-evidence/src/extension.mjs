// The MCP extension `io.modelcontextprotocol/call-statements` (revision 0.5, modelcontextprotocol/agents-ig#31), on
// the MCP TypeScript SDK's extension API (`{ id, setup(ctx) }`, typescript-sdk#2820).
//
// Server side: `amepEvidence(options)` is a server extension. Its setup advertises the extension with
// `ctx.capability(...)`, registers statement recovery as a resource template (unless turned off), and wraps
// `tools/call` with `ctx.use(...)`. Tools stay plain `mcp.registerTool` tools; they report each effect they actually
// execute with `recordEffect(...)`, on the execution path, as it happens. Around each call the middleware:
//   1. digests the arguments exactly as the client sent them (the raw request, before schema validation);
//   2. signs one call statement (AMEP spec 5.14): whether the call ran, how many effects it had, and that digest.
//      "Nothing was executed" (not_executed) is signed only when it is known: the call returned a normal result with
//      no effect recorded, or the tool refused before acting by throwing `NotExecuted`. An error result with nothing
//      recorded may come from a tool that acted without recording it (the SDK turns thrown errors into error results
//      before middleware sees them), so its outcome is unknown and no statement is signed;
//   3. stores the statement before the result is returned, so a client whose response was lost can fetch it with
//      resources/read at the advertised `receiptRecovery` URI;
//   4. returns it in the result's `_meta` under `io.modelcontextprotocol/call-statement`.
// It does so only when the client advertised revision 0.5 with `wantsReceipts: true`, and the request carries an
// invocation id under `io.modelcontextprotocol/invocation-id`.
//
// Calls run as tasks (proposal, "Composition with Tasks"). A response that hands back a task (SDK 2.6's flat
// `resultType: "task"` handle, or an earlier draft's nested `task.taskId`) is never signed: the call hasn't finished.
// When the server may answer with a task (the request declares the Tasks extension, or carries `params.task`), the
// invocation id is the idempotency key for task creation: a repeat of an accepted id returns the existing task and
// never creates a second one, and a repeat whose arguments differ is rejected. The work runs through
// `extension.runTask(taskId, work)`, which signs the statement at the terminal status, naming the task in `task`,
// stores it under the invocation id (so it outlives the task and stays recoverable), and returns the final result
// with the statement in its `_meta`.
//
// Client side: `amepEvidenceClient()` is a client extension that advertises `wantsReceipts`; `statementSettings()`
// and `supportsStatements()` let a client discover, before calling any tool, whether a server signs call statements.
//
// The revision 0.3 names (`io.github.stafordtituss/amep-evidence` and its `amep-*` `_meta` keys) are not accepted:
// whether to accept them during a transition is Open Question 4 of the proposal, and revision 0.5 doesn't require it.
import { AsyncLocalStorage } from "node:async_hooks";
import { randomBytes } from "node:crypto";
import { ProtocolError, ProtocolErrorCode, ResourceTemplate } from "@modelcontextprotocol/server";
import { sdk } from "@stafordtituss/amep";

export const EXTENSION_ID = "io.modelcontextprotocol/call-statements";
export const INVOCATION_ID_KEY = "io.modelcontextprotocol/invocation-id";
export const CALL_STATEMENT_KEY = "io.modelcontextprotocol/call-statement";
export const CLIENT_CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities";
export const REVISION = "0.5";
export const RECOVERY_SCHEME = "amep-receipt";
export const RECOVERY_TEMPLATE = `${RECOVERY_SCHEME}://{invocation}`;
/** The dispositions a revision 0.5 server may sign. */
export const DISPOSITIONS = ["completed", "not_executed", "failed_after_effects"];

const MAX_ID_LENGTH = 256;

/**
 * A fresh invocation identifier: `i-` followed by 128 bits from the CSPRNG in base64url (22 characters), as in the
 * proposal's example. It is a nonce: generated before the call, never computed from it, and never recomputed.
 */
export const newInvocationId = () => `i-${randomBytes(16).toString("base64url")}`;

// The call in progress: how many effects its tool recorded, and whether it refused before acting. AsyncLocalStorage
// keeps concurrent tool calls apart.
const recording = new AsyncLocalStorage();

/**
 * Called by a tool to report an effect it actually executed, as it executes it. The statement counts these
 * (`effect_count`). The arguments describe the effect as an AMEP effect (spec 5.9) and are checked as one; revision
 * 0.5 carries only the count, and per-effect receipts are a later piece of the proposal. Outside a call that asked for
 * a statement it does nothing.
 */
export function recordEffect(action, resource, effect, { released = [], reversible, accessed, recipient, value } = {}) {
  const call = recording.getStore();
  if (call) call.effects.push(sdk.effectBody(action, resource, effect, Math.floor(Date.now() / 1000),
    { released, reversible, accessed, recipient, value }));
}

/**
 * Thrown by a tool that refuses before doing anything (validation failed, a precondition wasn't met): the only error
 * the extension reports as "nothing was executed". Throw it before any effect, never after one. Creating it marks the
 * call in progress as refused, because the SDK turns the thrown error into an error result before middleware sees it.
 */
export class NotExecuted extends Error {
  constructor(message = "refused before execution") {
    super(message);
    this.name = "NotExecuted";
    const call = recording.getStore();
    if (call && call.effects.length === 0) call.refused = true;
  }
}

/**
 * Where a server keeps the statements of recent calls, so a client whose response was lost can fetch them. The
 * default keeps the most recent `max` calls in memory; a production server supplies a durable store with the same
 * interface and documents its retention period.
 */
export class MemoryStatementStore {
  #m = new Map();
  constructor({ max = 10_000 } = {}) { this.max = max; }
  async put(invocationId, statement) {
    this.#m.delete(invocationId);
    this.#m.set(invocationId, statement);
    while (this.#m.size > this.max) this.#m.delete(this.#m.keys().next().value);
  }
  async get(invocationId) { return this.#m.get(invocationId); }
}

/**
 * The extension settings the client advertised for this request, or undefined.
 * - Protocol 2026-07-28 and later: each request carries the client's capabilities in
 *   `_meta["io.modelcontextprotocol/clientCapabilities"]`, which is authoritative for that request.
 * - Protocol 2025-11-25 and earlier: the client advertised them once, in `initialize`.
 */
function clientSettings(request, ctx, server) {
  const envelope = ctx?.mcpReq?.envelope ?? request?.params?._meta;
  if (envelope && CLIENT_CAPABILITIES_KEY in envelope) return envelope[CLIENT_CAPABILITIES_KEY]?.extensions?.[EXTENSION_ID];
  return server.getClientCapabilities()?.extensions?.[EXTENSION_ID];
}

export const TASKS_EXTENSION_ID = "io.modelcontextprotocol/tasks";

/**
 * The task id of a response that hands back a task, or undefined. SDK 2.6 and the Tasks extension (SEP-2663) answer
 * with a flat handle: `resultType: "task"` and a top-level `taskId`. Earlier drafts nested it under `task.taskId`.
 */
export function taskIdOf(result) {
  if (result?.resultType === "task" && typeof result.taskId === "string") return result.taskId;
  if (typeof result?.task?.taskId === "string") return result.task.taskId;
  return undefined;
}

/**
 * True when the server may answer this call with a task: the request declared the Tasks extension in its per-request
 * capabilities (protocol 2026-07-28, SDK 2.6), or carried an earlier draft's `params.task`. The server decides whether
 * a task is created, so this only says the invocation id must work as the idempotency key for task creation.
 */
function mayCreateTask(request, ctx) {
  const params = request?.params ?? {};
  if (params.task && typeof params.task === "object") return true;
  const envelope = ctx?.mcpReq?.envelope ?? params._meta;
  const extensions = envelope?.[CLIENT_CAPABILITIES_KEY]?.extensions;
  return !!(extensions && typeof extensions === "object" && Object.hasOwn(extensions, TASKS_EXTENSION_ID));
}

/** True when a client's settings ask for statements under a revision this implementation knows. */
const wantsStatements = s => !!(s && typeof s === "object" && s.revision === REVISION && s.wantsReceipts === true);

/**
 * The server half, as an MCP server extension: `new McpServer(info, { extensions: [amepEvidence({...})] })`.
 *
 * @param {object} o
 * @param {import("@stafordtituss/amep").Key} o.observerKey  this server's Ed25519 signing key; its roles must include
 *   `observer`. Publish it in the JWK Set at `keysUrl` (see `toJwk` and `jwkSet`).
 * @param {string} o.observedBy  identifier of this server, for example `server:tickets.example`
 * @param {string} o.keysUrl     HTTPS URL where this server publishes its JWK Set
 * @param {boolean} [o.receiptRecovery]  serve statements through resources/read (default true); false omits
 *   `receiptRecovery` from the settings
 * @param {object} [o.store]     statement store with async put(id, statement) / get(id); in memory by default
 */
export function amepEvidence({ observerKey, observedBy, keysUrl, receiptRecovery = true, store = new MemoryStatementStore() }) {
  if (!observerKey?.roles?.includes("observer")) throw new Error("observerKey must hold the observer role");
  if (typeof observerKey.publicEntry !== "function" || observerKey.publicEntry().alg !== "Ed25519")
    throw new Error("observerKey must be an Ed25519 key: this implementation signs with Ed25519 only");
  if (!/^https:\/\//.test(keysUrl ?? "")) throw new Error("keysUrl must be an HTTPS URL");
  let counter = 0;
  // Task-augmented calls: invocation id -> { argsDigest, response (a promise of the task-creating result) }, and
  // task id -> the call that created it, until the task's statement is signed.
  const accepted = new Map(), pending = new Map();
  // Signs and stores one statement, or returns undefined when the outcome is unknown (proposal, requirement 2).
  const mint = async (invocationId, argsDigest, call, result, taskId, { persist = true } = {}) => {
    const count = call.effects.length;
    const failed = result?.isError === true;
    // "No effect recorded" means "no effect occurred" only for a normal result, or a refusal before acting.
    // An error result with nothing recorded may hide an effect the tool didn't record: the outcome is unknown,
    // so no statement is signed (proposal, requirement 2), and none is stored.
    if (count === 0 && failed && !call.refused) return undefined;
    const disposition = count === 0 ? "not_executed" : failed ? "failed_after_effects" : "completed";
    const body = sdk.callStatement(`${observedBy}:c-${++counter}`, invocationId, observedBy,
      disposition, count, Math.floor(Date.now() / 1000), { argsDigest });
    if (taskId !== undefined) body.task = taskId;   // inside the signature: a statement for one task can't serve another
    const statement = observerKey.sign(body, { v: 2 });
    if (persist) await store.put(invocationId, statement);   // persisted before the result leaves the server
    return statement;
  };
  const withStatement = (result, statement) =>
    statement ? { ...result, _meta: { ...(result?._meta ?? {}), [CALL_STATEMENT_KEY]: statement } } : result;
  const settings = { revision: REVISION, ...(receiptRecovery ? { receiptRecovery: RECOVERY_TEMPLATE } : {}), keys: keysUrl };

  return {
    id: EXTENSION_ID,
    settings,
    store,
    /**
     * Runs a task's work and, if the call that created the task asked for a statement, signs one at the terminal
     * status with `task` set. `work` returns the CallToolResult the task ends with; tools inside it report effects with
     * `recordEffect`. A thrown `NotExecuted` ends the task as not executed; any other throw (a failure or a
     * cancellation whose effects aren't known) ends it as an error result with no statement. Returns the final
     * CallToolResult, with the statement in its `_meta` when one was signed: the result `tasks/result` returns.
     *
     * Pass `complete` (for SDK 2.6, `final => handle.complete(final)`) and runTask records the terminal status first
     * and makes the statement recoverable only after that resolves, so `resources/read` never returns a completed
     * statement for a task that `tasks/get` still reports as working (proposal, Composition with Tasks, item 2). If
     * `complete` throws, the statement is not stored and the error propagates: the task did not reach a terminal
     * status. Without `complete`, the statement is stored before runTask returns, as before.
     */
    async runTask(taskId, work, { complete } = {}) {
      // The call that created the task. A tool handler that starts the work itself, before it returns the task
      // handle (the SDK 2.6 pattern), runs inside that call, so it is the call in progress; a runner that starts the
      // work later finds it in `pending`, where the middleware put it when the handle came back.
      const current = recording.getStore();
      const created = typeof current?.invocationId === "string"
        ? { invocationId: current.invocationId, argsDigest: current.argsDigest, creator: current }
        : pending.get(taskId);
      if (!created) {
        const plain = await work();
        if (complete) await complete(plain);
        return plain;
      }
      created.creator.ranTask = taskId;   // the middleware then doesn't park the task in `pending`
      const call = { effects: [], refused: false };
      let result;
      try { result = await recording.run(call, work); }
      catch (e) { result = { isError: true, content: [{ type: "text", text: String(e?.message ?? e) }] }; }
      pending.delete(taskId);
      // Effects the handler recorded before it handed back the task belong to this call too.
      call.effects = [...created.creator.effects, ...call.effects];
      const statement = await mint(created.invocationId, created.argsDigest, call, result, taskId, { persist: !complete });
      const final = withStatement(result, statement);
      if (complete) {
        await complete(final);   // the task store records the terminal status first
        if (statement) await store.put(created.invocationId, statement);   // only then is the statement recoverable
      }
      return final;
    },
    setup(ctx) {
      ctx.capability(settings);
      // Recovery through the existing resources/read method: no new protocol method. Invocation ids are
      // unguessable (128 random bits), the resources are never listed, and a statement carries a digest of the
      // arguments, never the arguments.
      if (receiptRecovery) ctx.mcp.registerResource("call-statement", new ResourceTemplate(RECOVERY_TEMPLATE, { list: undefined }),
        { title: "Signed call statement for one tool call", mimeType: "application/json" },
        async (uri, { invocation }) => {
          const statement = await store.get(decodeURIComponent(String(invocation)));
          if (!statement) throw new Error(`no call statement for ${uri.href}`);
          return { contents: [{ uri: uri.href, mimeType: "application/json", text: JSON.stringify({ call_statement: statement }) }] };
        });

      ctx.use("tools/call", async (request, requestCtx, next) => {
        const params = request?.params ?? {};
        const invocationId = params._meta?.[INVOCATION_ID_KEY];
        const optedIn = typeof invocationId === "string" && invocationId.length > 0 && invocationId.length <= MAX_ID_LENGTH &&
          wantsStatements(clientSettings(request, requestCtx, ctx.mcp.server));
        if (!optedIn) return next(request, requestCtx);

        // The raw arguments, as the client sent them, before any defaults are applied.
        const argsDigest = sdk.argsDigest(params.arguments ?? {});

        // A response that hands back a task is never signed: the call hasn't finished, so "no effect recorded" says
        // nothing yet (proposal, Composition with Tasks, item 2). The task's statement is signed at its terminal
        // status by runTask. Returns the result unchanged.
        const createdTask = (result, call, taskId) => {
          if (call.ranTask !== taskId) pending.set(taskId, { invocationId, argsDigest, creator: call });
          return result;
        };

        if (mayCreateTask(request, requestCtx)) {
          // One task per invocation (proposal, Composition with Tasks, item 5).
          const prior = accepted.get(invocationId);
          if (prior) {
            if (prior.argsDigest !== argsDigest)
              throw new ProtocolError(ProtocolErrorCode.InvalidParams, "this invocation id was already accepted with different arguments");
            const earlier = await prior.response.catch(() => undefined);
            if (taskIdOf(earlier) !== undefined) return earlier;   // the existing task, never a second one
            // The earlier call ran directly, so no task exists: run this one as a direct call, below.
          } else {
            const call = { effects: [], refused: false, invocationId, argsDigest };
            const response = Promise.resolve(recording.run(call, () => next(request, requestCtx)));
            accepted.set(invocationId, { argsDigest, response });   // set before awaiting, so concurrent repeats wait for it
            let result;
            try { result = await response; } catch (e) { accepted.delete(invocationId); throw e; }
            const taskId = taskIdOf(result);
            if (taskId !== undefined) return createdTask(result, call, taskId);
            accepted.delete(invocationId);   // the server ran it directly: no task was created, so sign as for any call
            return withStatement(result, await mint(invocationId, argsDigest, call, result));
          }
        }

        const call = { effects: [], refused: false, invocationId, argsDigest };
        const result = await recording.run(call, () => next(request, requestCtx));
        // A task handle is never signed, whatever told the server to create it.
        const taskId = taskIdOf(result);
        if (taskId !== undefined) return createdTask(result, call, taskId);
        return withStatement(result, await mint(invocationId, argsDigest, call, result));
      });
    },
  };
}

// ---- client side ----

/** The client half, as an MCP client extension: `new Client(info, { extensions: [amepEvidenceClient()] })`. */
export function amepEvidenceClient({ wantsReceipts = true } = {}) {
  return {
    id: EXTENSION_ID,
    setup(ctx) { ctx.capability({ revision: REVISION, wantsReceipts }); },
  };
}

/** The server's advertised settings for the extension (from `initialize` or `server/discover`), or undefined. */
export function statementSettings(client) {
  return client.getServerCapabilities()?.extensions?.[EXTENSION_ID];
}

/**
 * Discovery and filtering: true when a connected server advertises revision 0.5 with an HTTPS key set. A server that
 * advertises a revision this client doesn't know is treated as not supporting the extension.
 */
export function supportsStatements(client) {
  const s = statementSettings(client);
  return !!(s && s.revision === REVISION && typeof s.keys === "string" && /^https:\/\//.test(s.keys));
}
