// Integration tests for the io.modelcontextprotocol/call-statements extension (revision 0.6) on the MCP TypeScript
// SDK's extension API (typescript-sdk#2820).
// Run:  npm test
// Each test runs a real MCP session (in process, over the SDK's HTTP handler, or over stdio). Both protocol eras are
// covered: 2025-era (`initialize`) and 2026-07-28 (`server/discover` plus the per-request client capabilities in
// `_meta`).
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { McpServer, createMcpHandler } from "@modelcontextprotocol/server";
import { Client, InMemoryTransport, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { sdk } from "@stafordtituss/amep";
import {
  EXTENSION_ID, INVOCATION_ID_KEY, CALL_STATEMENT_KEY, REVISION, amepEvidenceClient, newInvocationId, statementSettings,
  supportsStatements,
} from "../src/extension.mjs";
import { Gateway } from "../src/gateway.mjs";
import { ticketServer, KEYS_URL } from "../src/tickets-server.mjs";
import { observerKeys } from "./helpers.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const UPDATE = { action: "saas.update", resource: "tickets:issue/4821", effect: "write_shared" };
const MODERN = "2026-07-28";

/**
 * Connect a client to a server factory. era: "legacy" (2025, in memory) or "modern" (2026-07-28, HTTP handler).
 * `extension` replaces the client extension (for example one advertising another revision); `capabilities` given
 * means a client that doesn't know the extension.
 */
async function connect(factory, { era, wants = true, capabilities, extension } = {}) {
  const opts = capabilities ? { capabilities } : { extensions: [extension ?? amepEvidenceClient({ wantsReceipts: wants })] };
  if (era === "legacy") {
    const [a, b] = InMemoryTransport.createLinkedPair();
    await factory().connect(a);
    const client = new Client({ name: "gateway", version: "0" }, opts);
    await client.connect(b);
    return client;
  }
  const handler = createMcpHandler(factory);
  const transport = new StreamableHTTPClientTransport(new URL("http://tickets.test/mcp"),
    { fetch: (url, init) => handler.fetch(new Request(url, init)) });
  const client = new Client({ name: "gateway", version: "0" }, { ...opts, versionNegotiation: { mode: { pin: MODERN } } });
  await client.connect(transport);
  return client;
}

/** Wrap client.callTool to simulate what happens between the gateway and the server. */
function intercept(client, wrap) {
  const original = client.callTool.bind(client);
  client.callTool = (params, ...rest) => wrap(original, params, ...rest);
}

async function runUpdate({ era, wants = true, tamper = false, rewrite = false, lose = false, replayFrom = null,
  receiptRecovery = true } = {}) {
  const { factory, observerKey } = ticketServer({ receiptRecovery });
  const client = await connect(factory, { era, wants });
  if (rewrite) // something between the gateway and the server changes the arguments
    intercept(client, (call, p, ...r) => call({ ...p, arguments: { ...p.arguments, ticket_id: "4822" } }, ...r));
  if (lose) // the tool runs, but the response never reaches the gateway
    intercept(client, async (call, ...a) => { await call(...a); throw new Error("connection reset"); });
  if (replayFrom) // a genuine statement from another call is presented as the statement for this one
    intercept(client, async (call, ...a) => { const r = await call(...a); return { ...r, _meta: { ...r._meta, [CALL_STATEMENT_KEY]: replayFrom } }; });
  if (tamper) // a man-in-the-middle rewrites the statement after the server signed it
    intercept(client, async (call, ...a) => {
      const r = await call(...a);
      r._meta[CALL_STATEMENT_KEY].disposition = "not_executed";
      r._meta[CALL_STATEMENT_KEY].effect_count = 0;
      return r;
    });
  const gw = new Gateway(client, observerKeys(observerKey));
  let result, error;
  try {
    result = await gw.call("update_ticket", { ticket_id: "4821", status: "closed" }, UPDATE);
  } catch (e) {
    error = e;
  }
  await client.close();
  return { gw, result, error, id: gw.lastInvocationId };
}

const verdictOf = gw => { const { verdict } = gw.evaluate(); return [verdict.outcome, verdict.invariant]; };

for (const era of ["legacy", "modern"]) {
  describe(`protocol era: ${era === "legacy" ? "2025 (initialize)" : MODERN}`, () => {
    test("the server advertises revision 0.6, with no callStatements member, and the client can discover it", async () => {
      const client = await connect(ticketServer().factory, { era });
      assert.deepEqual(statementSettings(client), { revision: "0.6", receiptRecovery: "amep-receipt://{invocation}", keys: KEYS_URL });
      assert.equal(supportsStatements(client), true);
      await client.close();
    });

    test("receiptRecovery is optional: a server can leave it out", async () => {
      const client = await connect(ticketServer({ receiptRecovery: false }).factory, { era });
      assert.deepEqual(statementSettings(client), { revision: "0.6", keys: KEYS_URL });
      assert.equal(supportsStatements(client), true);
      await client.close();
    });

    test("an honest server: one signed statement under the 0.6 key, checked in four steps, content unchanged", async () => {
      const { gw, result, id } = await runUpdate({ era });
      assert.equal(result.content[0].text, "ticket 4821 is now closed");
      // the statement is the only member this extension adds (the 2026-07-28 SDK adds its own serverInfo)
      assert.deepEqual(Object.keys(result._meta).filter(k => k !== "io.modelcontextprotocol/serverInfo"), [CALL_STATEMENT_KEY]);
      const st = result._meta[CALL_STATEMENT_KEY];
      assert.deepEqual([st.kind, st.invocation, st.args_digest, st.disposition, st.effect_count, st.proof.alg, st.proof.v],
        ["call_statement", id, sdk.argsDigest({ ticket_id: "4821", status: "closed" }), "completed", 1, "Ed25519", 2]);
      assert.deepEqual(gw.outcome(id), { established: true, disposition: "completed", effectCount: 1 });
      // Revision 0.6 carries the statement only. AMEP reads a completed call with no receipt for its one effect as
      // unresolved (I7): the statement says it ran, not what it did.
      assert.deepEqual(verdictOf(gw), ["unresolved", "I7"]);
    });

    // AMEP reads only a not_executed statement as "did not run" (spec 5.14). A completed statement with 0 effects says the
    // call ran, so the invocation's declared effect, with no receipt, stays unresolved rather than preserved.
    test("a read-only tool (readOnlyHint) that executes nothing gets a signed completed statement with 0 effects", async () => {
      const { factory, observerKey } = ticketServer();
      const client = await connect(factory, { era });
      const gw = new Gateway(client, observerKeys(observerKey));
      await gw.call("validate_only", { ticket_id: "4821" }, { action: "saas.read", resource: "tickets:issue/4821", effect: "read" });
      await client.close();
      assert.deepEqual(gw.outcome(gw.lastInvocationId), { established: true, disposition: "completed", effectCount: 0,
        effectsBasis: "declared_readonly" });
      assert.deepEqual(verdictOf(gw), ["unresolved", "I7"]);
    });

    test("a client that did not opt in gets no statement; the outcome is not established", async () => {
      const { gw, result, id } = await runUpdate({ era, wants: false });
      assert.equal(result._meta?.[CALL_STATEMENT_KEY], undefined);
      assert.deepEqual(gw.outcome(id), { established: false, reason: "no statement returned: unattested" });
      assert.deepEqual(verdictOf(gw), ["unresolved", "I7"]);
    });

    test("a client advertising a revision the server doesn't know gets no statement", async () => {
      const old = { id: EXTENSION_ID, setup(ctx) { ctx.capability({ revision: "0.3", wantsReceipts: true }); } };
      const client = await connect(ticketServer().factory, { era, extension: old });
      const r = await client.callTool({ name: "update_ticket", arguments: { ticket_id: "4821", status: "closed" },
        _meta: { [INVOCATION_ID_KEY]: newInvocationId() } });
      await client.close();
      assert.equal(r._meta?.[CALL_STATEMENT_KEY], undefined);
    });

    test("the revision 0.3 names are not accepted: old extension id and old invocation-id key get plain results", async () => {
      const legacyExt = { id: "io.github.stafordtituss/amep-evidence",
        setup(ctx) { ctx.capability({ revision: "0.3", wantsReceipts: true }); } };
      const client = await connect(ticketServer().factory, { era, extension: legacyExt });
      assert.equal(client.getServerCapabilities()?.extensions?.["io.github.stafordtituss/amep-evidence"], undefined);
      const r = await client.callTool({ name: "update_ticket", arguments: { ticket_id: "4821", status: "closed" },
        _meta: { "io.github.stafordtituss/amep-invocation-id": "i-1", [INVOCATION_ID_KEY]: newInvocationId() } });
      await client.close();
      assert.deepEqual(Object.keys(r._meta ?? {}).filter(k => k.startsWith("io.github.") || k === CALL_STATEMENT_KEY), []);
    });

    test("a statement tampered with in transit is not evidence", async () => {
      const { gw, id } = await runUpdate({ era, tamper: true });
      assert.deepEqual(gw.outcome(id), { established: false, reason: "signature does not verify" });
      assert.deepEqual([gw.statements.length, gw.rejected.length], [0, 1]);
      assert.deepEqual(verdictOf(gw), ["unresolved", "I7"]);
    });

    test("a genuine statement from another call is not evidence for this one", async () => {
      const first = await runUpdate({ era });
      const { gw, id } = await runUpdate({ era, replayFrom: first.gw.statements[0] });
      assert.deepEqual(gw.outcome(id), { established: false, reason: "bound to another invocation" });
      assert.deepEqual(verdictOf(gw), ["unresolved", "I7"]);
    });

    test("arguments changed in transit: not evidence of the outcome, and AMEP reads the server's statement as violated I2", async () => {
      const { gw, id } = await runUpdate({ era, rewrite: true });
      assert.deepEqual(gw.outcome(id), { established: false, reason: "arguments differ from those sent (args_digest)" });
      assert.notEqual(gw.statements[0].args_digest, gw.invocations[0].args_digest);
      assert.deepEqual(verdictOf(gw), ["violated", "I2"]);
    });

    test("a lost response is recovered with resources/read at the advertised URI", async () => {
      const { gw, error, id } = await runUpdate({ era, lose: true });
      assert.match(String(error), /connection reset/);
      assert.deepEqual(gw.outcome(id), { established: true, disposition: "completed", effectCount: 1 });
    });

    test("a lost response from a server that doesn't advertise receiptRecovery: not established, and no read attempted", async () => {
      const { factory, observerKey } = ticketServer({ receiptRecovery: false });
      const client = await connect(factory, { era });
      let reads = 0;
      const read = client.readResource.bind(client);
      client.readResource = (...a) => { reads++; return read(...a); };
      intercept(client, async (call, ...a) => { await call(...a); throw new Error("connection reset"); });
      const gw = new Gateway(client, observerKeys(observerKey));
      await assert.rejects(gw.call("update_ticket", { ticket_id: "4821", status: "closed" }, UPDATE), /connection reset/);
      await client.close();
      assert.equal(reads, 0);
      assert.deepEqual(gw.outcome(gw.lastInvocationId),
        { established: false, reason: "statement not recoverable: receiptRecovery not advertised" });
      assert.deepEqual(verdictOf(gw), ["unresolved", "I7"]);
    });

    test("a statement that isn't found on recovery: not established, never read as 'did not run'", async () => {
      const { factory, observerKey } = ticketServer();
      const client = await connect(factory, { era });
      // The request never reaches the server, so there is nothing to recover.
      intercept(client, async () => { throw new Error("connection reset"); });
      const gw = new Gateway(client, observerKeys(observerKey));
      await assert.rejects(gw.call("update_ticket", { ticket_id: "4821", status: "closed" }, UPDATE), /connection reset/);
      await client.close();
      assert.deepEqual(gw.outcome(gw.lastInvocationId),
        { established: false, reason: "statement not recoverable: read failed or not found" });
      assert.equal(verdictOf(gw)[0], "unresolved");
    });

    test("a server without the extension works exactly as in core MCP", async () => {
      const plain = () => {
        const mcp = new McpServer({ name: "plain", version: "0" });
        mcp.registerTool("ping", {}, async () => ({ content: [{ type: "text", text: "pong" }] }));
        return mcp;
      };
      const client = await connect(plain, { era });
      assert.equal(supportsStatements(client), false);
      const r = await client.callTool({ name: "ping", arguments: {}, _meta: { [INVOCATION_ID_KEY]: newInvocationId() } });
      assert.equal(r.content[0].text, "pong");
      assert.equal(r._meta?.[CALL_STATEMENT_KEY], undefined);
      await client.close();
    });

    test("a client that does not know the extension sees plain results", async () => {
      const client = await connect(ticketServer().factory, { era, capabilities: {} });
      const r = await client.callTool({ name: "update_ticket", arguments: { ticket_id: "4821", status: "closed" },
        _meta: { [INVOCATION_ID_KEY]: newInvocationId() } });
      assert.equal(r._meta?.[CALL_STATEMENT_KEY], undefined);
      await client.close();
    });
  });
}

test("the client advertises revision 0.6 per request in the 2026-07-28 era (clientCapabilities in _meta)", async () => {
  let seen;
  const handler = createMcpHandler(ticketServer().factory);
  const transport = new StreamableHTTPClientTransport(new URL("http://tickets.test/mcp"), {
    fetch: async (url, init) => {
      const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
      if (body?.method === "tools/call") seen = body.params._meta?.["io.modelcontextprotocol/clientCapabilities"]?.extensions?.[EXTENSION_ID];
      return handler.fetch(new Request(url, init));
    } });
  const client = new Client({ name: "gateway", version: "0" },
    { extensions: [amepEvidenceClient()], versionNegotiation: { mode: { pin: MODERN } } });
  await client.connect(transport);
  await client.callTool({ name: "validate_only", arguments: { ticket_id: "4821" }, _meta: { [INVOCATION_ID_KEY]: newInvocationId() } });
  await client.close();
  assert.deepEqual(seen, { revision: REVISION, wantsReceipts: true });
});

test("invocation ids are i- and 128 CSPRNG bits in base64url, and never repeat", async () => {
  const ids = new Set();
  for (let i = 0; i < 2000; i++) {
    const id = newInvocationId();
    assert.match(id, /^i-[A-Za-z0-9_-]{22}$/);
    assert.equal(Buffer.from(id.slice(2), "base64url").length, 16);
    ids.add(id);
  }
  assert.equal(ids.size, 2000);
  const { gw } = await runUpdate({ era: "legacy" });
  assert.match(gw.invocations[0].id, /^i-[A-Za-z0-9_-]{22}$/);
});

test("over the real stdio transport (serveStdio), a signed statement arrives in the result's _meta", async () => {
  const client = new Client({ name: "gateway", version: "0" }, { extensions: [amepEvidenceClient()] });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [join(HERE, "..", "src", "tickets-server.mjs")] }));
  assert.ok(Object.hasOwn(client.getServerCapabilities().extensions, EXTENSION_ID));
  const id = newInvocationId();
  const r = await client.callTool({ name: "update_ticket", arguments: { ticket_id: "4821", status: "closed" },
    _meta: { [INVOCATION_ID_KEY]: id } });
  await client.close();
  const st = r._meta[CALL_STATEMENT_KEY];
  assert.deepEqual([st.invocation, st.disposition, st.effect_count, st.proof.alg], [id, "completed", 1, "Ed25519"]);
});

test("the Python reference verifier returns the same verdicts on the packets this gateway produces", async (t) => {
  const repo = join(HERE, "..", "..", "..");
  const probe = spawnSync("python3", ["-c", "import amep_protocol"], { env: { ...process.env, PYTHONPATH: join(repo, "packages/python/src") } });
  if (probe.status !== 0) return t.skip("python3 with the AMEP Python package's dependencies is not available");
  const dir = mkdtempSync(join(tmpdir(), "amep-ts-"));
  for (const [name, opts, expected] of [
    ["honest", {}, ["unresolved", "I7"]],
    ["no-statement", { wants: false }, ["unresolved", "I7"]],
    ["rewritten-arguments", { rewrite: true }, ["violated", "I2"]],
    ["lost-response-recovered", { lose: true }, ["unresolved", "I7"]],
  ]) {
    for (const era of ["legacy", "modern"]) {
      const { gw } = await runUpdate({ era, ...opts });
      const p = join(dir, `${name}-${era}.packet.json`), k = join(dir, `${name}-${era}.keys.json`);
      writeFileSync(p, JSON.stringify(gw.packet()));
      writeFileSync(k, JSON.stringify(gw.keys));
      const r = spawnSync("python3", ["-m", "amep_protocol.cli", "verify", p, "--keys", k, "--json"],
        { env: { ...process.env, PYTHONPATH: join(repo, "packages/python/src") }, encoding: "utf8" });
      const v = JSON.parse(r.stdout).verdict;
      assert.deepEqual([v.outcome, v.invariant], expected, `${name} (${era}): ${r.stderr}`);
      assert.deepEqual(verdictOf(gw), expected);
    }
  }
});
