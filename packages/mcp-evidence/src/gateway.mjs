// A reference gateway: the client half of `io.modelcontextprotocol/call-statements` (revision 0.6) on the MCP
// TypeScript SDK.
//
// For each tool call it signs an AMEP Invocation (what the agent declared it would do, under which mandate, with a
// digest of the exact arguments it sends), sends a fresh invocation id in the request's `_meta`, checks the call
// statement the server returns in the proposal's four steps, recovers it with resources/read if the response is
// lost, and keeps the evidence as an AMEP 0.3 packet that an independent verifier can evaluate.
//
// Signatures: Ed25519 only. A statement whose algorithm is anything else (for example ML-DSA-65) is not evidence:
// the check records "unsupported algorithm" and the call's outcome is not established, as if no statement had come.
import { Key, keyset, sdk, sigOk, verifyPacket, parseStrict } from "@stafordtituss/amep";
import { ed25519StrictOk } from "@stafordtituss/amep/core";
import {
  INVOCATION_ID_KEY, CALL_STATEMENT_KEY, DISPOSITIONS, EFFECTS_BASES, NON_IJSON_NUMBER, hasNonIJsonNumber, isUnboundPaths,
  newInvocationId, nonIJsonPaths, statementSettings,
} from "./extension.mjs";
import { ED25519, SUPPORTED_ALGS, keySetFromJwks } from "./keys.mjs";

/** The outcome of a call for which no statement was accepted. */
export const NOT_ESTABLISHED = "not_established";

/**
 * Fetch a server's JWK Set from the `keys` URL it advertised, over HTTPS only, and read it into a key set indexed by
 * `kid` (see keySetFromJwks). Only keys with the `observer` role are kept, and only that role: a server's key set is
 * trusted for its call statements, never for mandates or approvals.
 */
export async function fetchKeySet(url, { fetch = globalThis.fetch } = {}) {
  if (!/^https:\/\//.test(url ?? "")) throw new Error(`key set URL must be HTTPS: ${url}`);
  const res = await fetch(url, { headers: { accept: "application/jwk-set+json, application/json" }, redirect: "error" });
  if (!res.ok) throw new Error(`key set fetch failed: HTTP ${res.status}`);
  const out = {};
  for (const [kid, k] of Object.entries(keySetFromJwks(parseStrict(await res.text()))))
    if (k.roles.includes("observer")) out[kid] = { ...k, roles: ["observer"] };
  return out;
}

const fail = (step, reason) => ({ evidence: false, step, reason });

/**
 * Check a call statement in the proposal's four steps ("Checking a Statement"). Returns
 * `{ evidence: true, disposition, effectCount, argumentsBound, effectsBasis?, argsUnboundPaths? }`, or
 * `{ evidence: false, step, reason }` saying why it is not evidence.
 *
 * `effectsBasis` is present exactly when the statement says `completed` with `effect_count` 0, and says how the server
 * knows there were no effects. Only `ledger_observed` is proof that none happened: `declared_readonly` is the tool's
 * `readOnlyHint` and `tool_affirmed` is the tool's own word, so report the basis with the outcome, never "no effects"
 * alone. A completed/0 statement without a known `effects_basis`, or one carrying it with any other outcome, is
 * malformed (step 4).
 *
 * `argumentsBound` is false when the statement carries `args_unbound: "non_ijson_number"` instead of `args_digest`
 * and the arguments this client sent hold numbers outside I-JSON at exactly the JSON Pointers the statement lists in
 * `args_unbound_paths` (returned as `argsUnboundPaths`): the binding to the arguments is not established, which is
 * never a mismatch. If the arguments sent hold no such number, or hold them at other paths, the server received other
 * arguments, so it fails step 2 like a digest that differs. Only a checker holding the arguments sent can do this.
 *
 * @param {object} statement  the statement as received
 * @param {object} o
 * @param {string} o.invocationId  the identifier this client sent
 * @param {object} o.args          the arguments this client sent
 * @param {string} [o.argsDigest]  or their digest, already computed
 * @param {object} o.keys          the server's key set (from fetchKeySet), indexed by kid
 */
export function checkStatement(statement, { invocationId, args, argsDigest, keys }) {
  const s = statement;
  if (!s || typeof s !== "object" || Array.isArray(s) || s.kind !== "call_statement" || !s.proof || typeof s.proof !== "object")
    return fail(0, "malformed statement");
  if ("args_unbound" in s && (s.args_unbound !== NON_IJSON_NUMBER || "args_digest" in s)) return fail(0, "malformed statement");
  if (("args_unbound" in s) !== ("args_unbound_paths" in s) || ("args_unbound_paths" in s && !isUnboundPaths(s.args_unbound_paths)))
    return fail(0, "malformed statement: args_unbound_paths must come with args_unbound, as sorted, distinct JSON Pointers");
  // 1. It is for this call.
  if (s.invocation !== invocationId) return fail(1, "bound to another invocation");
  // 2. It is for these arguments.
  const sentUnbound = argsDigest === undefined && hasNonIJsonNumber(args ?? {});
  let argumentsBound = true;
  if ("args_unbound" in s) {
    if (argsDigest !== undefined || !sentUnbound) return fail(2, "arguments differ from those sent (args_unbound)");
    // The numbers outside I-JSON must be where the arguments sent hold them. A hop that rewrote the call and put a big
    // number in a new place, to get an unbound statement instead of a differing digest, is caught here.
    if (JSON.stringify(nonIJsonPaths(args ?? {})) !== JSON.stringify(s.args_unbound_paths))
      return fail(2, "arguments differ from those sent (args_unbound_paths)");
    argumentsBound = false;
  } else if (sentUnbound || s.args_digest !== (argsDigest ?? sdk.argsDigest(args ?? {}))) {
    return fail(2, "arguments differ from those sent (args_digest)");
  }
  // 3. It is signed by a usable observer key of the server, with the algorithm that key declares.
  const key = keys?.[s.proof.kid];
  const alg = s.proof.alg;
  if (key && key.alg !== alg) return fail(3, `algorithm ${alg} does not match the key's ${key.alg}`);
  if (!SUPPORTED_ALGS.includes(alg)) return fail(3, `unsupported algorithm: ${alg}`);
  if (!key) return fail(3, `unknown key ${s.proof.kid}`);
  if (!key.roles?.includes("observer")) return fail(3, "key lacks the observer role");
  if ("revoked" in key && key.revoked !== false) return fail(3, "key is revoked");
  if (!Number.isSafeInteger(s.t)) return fail(3, "statement time t is not an integer");
  if ((key.nbf !== undefined && s.t < key.nbf) || (key.exp !== undefined && s.t >= key.exp))
    return fail(3, "statement time is outside the key's nbf-exp window");
  let sigValid = false;
  try {
    sigValid = alg === ED25519 && s.proof.v === 2 && ed25519StrictOk(key.x, s.proof.sig) && sigOk(s, key);
  } catch { /* malformed signature or statement */ }
  if (!sigValid) return fail(3, "signature does not verify");
  // 4. What it says.
  if (!DISPOSITIONS.includes(s.disposition)) return fail(4, `unknown disposition ${s.disposition}`);
  if (!Number.isSafeInteger(s.effect_count) || s.effect_count < 0) return fail(4, "effect_count is not a non-negative integer");
  if (s.disposition === "not_executed" && s.effect_count !== 0) return fail(4, "not_executed with a non-zero effect_count");
  const noEffects = s.disposition === "completed" && s.effect_count === 0;
  if (noEffects && !EFFECTS_BASES.includes(s.effects_basis))
    return fail(4, "malformed statement: completed with effect_count 0 needs effects_basis");
  if (!noEffects && "effects_basis" in s) return fail(4, "malformed statement: effects_basis outside completed with effect_count 0");
  return { evidence: true, disposition: s.disposition, effectCount: s.effect_count, argumentsBound,
    ...(noEffects ? { effectsBasis: s.effects_basis } : {}),
    ...(argumentsBound ? {} : { argsUnboundPaths: [...s.args_unbound_paths] }) };
}

export class Gateway {
  /**
   * @param {import("@modelcontextprotocol/client").Client} client  a connected MCP client
   * @param {object} serverKeys  the server's observer keys (from fetchKeySet, or pinned), indexed by kid
   */
  constructor(client, serverKeys, { principal = "user:alice", actor = "agent:assistant-1", adapter = "mcp:tickets",
    actions = ["saas.*"], resources = ["tickets:issue/*"], ceiling = "write_shared", ttl = 3600 } = {}) {
    const now = Math.floor(Date.now() / 1000);
    this.client = client;
    this.actor = actor;
    this.serverKeys = serverKeys;
    this.issuer = Key.generate("issuer-1", ["issuer", "approver"]);
    this.host = Key.generate("gateway-host-1", ["host"]);
    // The AMEP verifier's key set: this gateway's own keys plus the server's Ed25519 observer keys.
    const amepServerKeys = Object.fromEntries(Object.entries(serverKeys)
      .filter(([, k]) => k.alg === ED25519 && k.supported !== false)
      .map(([kid, { supported, ...k }]) => [kid, k]));
    this.keys = { ...keyset(this.issuer, this.host), ...amepServerKeys };
    this.mandate = this.issuer.sign(sdk.mandate("m-1", principal, sdk.claims(actions, resources, ceiling, now + ttl)), { v: 2 });
    this.interpretation = this.host.sign(sdk.interpretation("a-1", adapter, "v1"), { v: 2 });
    this.invocations = [];
    this.args = new Map();       // invocation id -> the arguments sent
    this.statements = [];        // statements that go into the AMEP packet
    this.rejected = [];          // { statement, reason }: kept for the record, never used as evidence
    this.outcomes = new Map();   // invocation id -> { established, disposition?, effectCount?, reason? }
  }

  /** Connect-time helper: fetch the key set the connected server advertised. */
  static async discoverKeys(client, opts) {
    const s = statementSettings(client);
    if (!s?.keys) throw new Error("server does not advertise call statements");
    return fetchKeySet(s.keys, opts);
  }

  /** The outcome of a call: `{ established: true, disposition, effectCount }` or `{ established: false, reason }`. */
  outcome(invocationId) {
    return this.outcomes.get(invocationId) ?? { established: false, reason: "unknown invocation" };
  }

  /**
   * Call a tool, declaring the effect the agent intends. Returns the tool result unchanged. If the response is lost
   * (the call throws), the gateway tries to recover the call's statement, then rethrows.
   */
  async call(name, args, { action, resource, effect }) {
    const id = newInvocationId();
    const inv = this.host.sign(sdk.invocation(id, "m-1", "a-1", Math.floor(Date.now() / 1000), action, resource, effect,
      // Arguments holding a number outside I-JSON have no digest every verifier agrees on (spec 12.1): the
      // invocation leaves args_digest out rather than fail the call, so the binding is not established.
      { actor: this.actor, argsDigest: hasNonIJsonNumber(args ?? {}) ? undefined : sdk.argsDigest(args) }), { v: 2 });
    this.invocations.push(inv);
    this.args.set(id, args);
    this.lastInvocationId = id;
    let result;
    try {
      result = await this.client.callTool({ name, arguments: args, _meta: { [INVOCATION_ID_KEY]: id } });
    } catch (e) {
      await this.recover(id);
      throw e;
    }
    const statement = result?._meta?.[CALL_STATEMENT_KEY];
    // No statement is "unattested": never "nothing happened", and never not_executed inferred from the silence.
    if (statement === undefined) this.outcomes.set(id, { established: false, reason: "no statement returned: unattested" });
    else this.#accept(statement, id);
    return result;
  }

  /**
   * Fetch a call's statement with resources/read at the server's `receiptRecovery` URI. Returns true if a statement
   * was found and accepted as evidence. When it can't be recovered (no `receiptRecovery` advertised, the read fails,
   * or the resource is not found) the outcome is not established: never evidence that the call did not run, nor
   * that it did.
   */
  async recover(invocationId) {
    if (!this.args.has(invocationId)) throw new Error(`unknown invocation ${invocationId}`);
    const template = statementSettings(this.client)?.receiptRecovery;
    if (typeof template !== "string" || !template.includes("{invocation}")) {
      this.outcomes.set(invocationId, { established: false, reason: "statement not recoverable: receiptRecovery not advertised" });
      return false;
    }
    let text;
    try {
      const r = await this.client.readResource({ uri: template.replace("{invocation}", encodeURIComponent(invocationId)) });
      text = r?.contents?.[0]?.text;
    } catch {
      this.outcomes.set(invocationId, { established: false, reason: "statement not recoverable: read failed or not found" });
      return false;
    }
    let body;
    try { body = typeof text === "string" ? parseStrict(text) : undefined; } catch { body = undefined; }
    if (!body?.call_statement) {
      this.outcomes.set(invocationId, { established: false, reason: "statement not recoverable: no call_statement in the resource" });
      return false;
    }
    return this.#accept(body.call_statement, invocationId);
  }

  #accept(statement, invocationId) {
    const check = checkStatement(statement, { invocationId, args: this.args.get(invocationId), keys: this.serverKeys });
    if (check.evidence) {
      if (!this.statements.some(s => s.id === statement.id)) this.statements.push(statement);
      this.outcomes.set(invocationId, { established: true, disposition: check.disposition, effectCount: check.effectCount,
        ...(check.effectsBasis ? { effectsBasis: check.effectsBasis } : {}),
        ...(check.argumentsBound ? {} : { argumentsBound: false, argsUnboundPaths: check.argsUnboundPaths }) });
      return true;
    }
    this.rejected.push({ statement, reason: check.reason });
    this.outcomes.set(invocationId, { established: false, reason: check.reason });
    // A statement that is genuine and for this call but covers other arguments is not evidence of the call's
    // outcome. It is still evidence that the call was changed in transit: AMEP (spec 5.14, rule 3, and the vector
    // arguments-rewritten-in-transit) reads it as violated (I2), so it goes into the packet.
    if (check.step === 2 && !this.statements.some(s => s.id === statement.id) &&
        "args_digest" in statement &&
        checkStatement(statement, { invocationId, argsDigest: statement.args_digest, keys: this.serverKeys }).evidence)
      this.statements.push(statement);
    return false;
  }

  packet() {
    return sdk.packet([this.mandate, this.interpretation, ...this.invocations, ...this.statements], { amepVersion: "0.3" });
  }

  /** Evaluate the collected evidence with the AMEP reference verifier. Returns { verdict, results }. */
  evaluate() {
    return verifyPacket(this.packet(), this.keys);
  }
}
