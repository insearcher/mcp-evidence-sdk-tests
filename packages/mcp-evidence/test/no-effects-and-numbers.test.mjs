// Two rules the TypeScript and Python implementations of the extension first disagreed on (clarifications to
// revision 0.5, folded into revision 0.6):
//
// 1. A normal result with no effect recorded. `not_executed` is signed only when the server knows the tool did not
//    run (a refusal before acting). `completed` with 0 is signed only when the server knows the tool has no effects:
//    it is registered with `readOnlyHint: true`, or it called `recordNoEffect()` during the call. The statement says
//    which in `effects_basis` (Brandon, Voicescape), and a checker reports it. Otherwise the tool may have run and
//    forgotten `recordEffect`, so no statement is signed, and the gateway grades the call unattested.
// 2. Arguments holding a number outside I-JSON (beyond +/-(2^53 - 1), or not finite; spec 12.1). The call is never
//    failed: the statement carries `args_unbound: "non_ijson_number"` instead of `args_digest`, with
//    `args_unbound_paths`, and a checker that holds the arguments sent reads the binding as not established, never as
//    a mismatch, unless the paths differ from where its own big numbers are: then the call was rewritten.
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { McpServer } from "@modelcontextprotocol/server";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { Key, sdk } from "@stafordtituss/amep";
import { z } from "zod";
import {
  amepEvidence, amepEvidenceClient, recordEffect, recordNoEffect, hasNonIJsonNumber, NotExecuted, CALL_STATEMENT_KEY,
  INVOCATION_ID_KEY, isUnboundPaths, nonIJsonPaths,
} from "../src/extension.mjs";
import { Gateway, checkStatement } from "../src/gateway.mjs";
import { observerKeys } from "./helpers.mjs";

const UPDATE = { action: "saas.update", resource: "tickets:issue/1", effect: "write_shared" };

async function server() {
  const observerKey = Key.generate("rules-observer-1", ["observer"]);
  const reports = [];
  const ext = amepEvidence({ observerKey, observedBy: "server:rules.example", keysUrl: "https://rules.example/k",
    report: (message, detail) => reports.push({ message, detail }) });
  const mcp = new McpServer({ name: "rules", version: "0" }, { extensions: [ext] });
  const any = { inputSchema: z.object({}).passthrough() };
  const ok = { content: [{ type: "text", text: "ok" }] };
  const effect = () => recordEffect(UPDATE.action, UPDATE.resource, UPDATE.effect);
  mcp.registerTool("lookup", { ...any, annotations: { readOnlyHint: true } }, async () => ok);
  mcp.registerTool("dry_run", any, async () => { recordNoEffect(); return ok; });
  mcp.registerTool("forgets", any, async () => ok);   // ran, may have acted, recorded nothing
  mcp.registerTool("refuses", any, async () => { throw new NotExecuted("ticket is locked"); });
  mcp.registerTool("confused", any, async () => { effect(); recordNoEffect(); return ok; });
  mcp.registerTool("writes", any, async () => { effect(); return ok; });
  mcp.registerTool("lookup_fails", { ...any, annotations: { readOnlyHint: true } }, async () => { throw new Error("backend down"); });
  mcp.registerTool("lookup_affirms", { ...any, annotations: { readOnlyHint: true } }, async () => { recordNoEffect(); return ok; });
  mcp.registerTool("lookup_writes", { ...any, annotations: { readOnlyHint: true } }, async () => { effect(); return ok; });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await mcp.connect(a);
  const client = new Client({ name: "gateway", version: "0" }, { extensions: [amepEvidenceClient()] });
  await client.connect(b);
  return { client, ext, reports, gw: new Gateway(client, observerKeys(observerKey)) };
}

async function call(name, args = {}) {
  const s = await server();
  const result = await s.gw.call(name, args, UPDATE);
  await s.client.close();
  return { ...s, result, statement: result._meta?.[CALL_STATEMENT_KEY], outcome: s.gw.outcome(s.gw.lastInvocationId) };
}

describe("a call with no effects recorded", () => {
  test("read-only tool (readOnlyHint: true): completed, 0, effects_basis declared_readonly", async () => {
    const { statement, outcome } = await call("lookup");
    assert.deepEqual([statement.disposition, statement.effect_count, statement.effects_basis], ["completed", 0, "declared_readonly"]);
    assert.deepEqual(outcome, { established: true, disposition: "completed", effectCount: 0, effectsBasis: "declared_readonly" });
  });

  test("write tool that calls recordNoEffect(): completed, 0, effects_basis tool_affirmed", async () => {
    const { statement, outcome, gw } = await call("dry_run");
    assert.deepEqual([statement.disposition, statement.effect_count, statement.effects_basis], ["completed", 0, "tool_affirmed"]);
    assert.equal(outcome.effectsBasis, "tool_affirmed");
    assert.ok(gw.evaluate().verdict.outcome);   // AMEP's verifier still takes the statement into the packet
  });

  test("read-only tool that also calls recordNoEffect(): tool_affirmed, the claim about this call", async () => {
    const { statement } = await call("lookup_affirms");
    assert.equal(statement.effects_basis, "tool_affirmed");
  });

  test("effects_basis is inside the signature: changing it breaks the check", async () => {
    const { statement, gw } = await call("lookup");
    const check = checkStatement({ ...statement, effects_basis: "ledger_observed" },
      { invocationId: statement.invocation, args: {}, keys: gw.serverKeys });
    assert.deepEqual([check.evidence, check.step], [false, 3]);
  });

  test("a checker treats completed/0 without a known effects_basis, or effects_basis elsewhere, as malformed", () => {
    const key = Key.generate("rules-observer-2", ["observer"]), keys = observerKeys(key);
    const body = { id: "x:c-1", kind: "call_statement", invocation: "i-1", observed_by: "x", t: 1, args_digest: sdk.argsDigest({}) };
    const check = extra => checkStatement(key.sign({ ...body, ...extra }, { v: 2 }), { invocationId: "i-1", args: {}, keys });
    for (const extra of [{ disposition: "completed", effect_count: 0 },
      { disposition: "completed", effect_count: 0, effects_basis: "readOnlyHint" },
      { disposition: "completed", effect_count: 1, effects_basis: "tool_affirmed" },
      { disposition: "not_executed", effect_count: 0, effects_basis: "declared_readonly" }]) {
      const r = check(extra);
      assert.deepEqual([r.evidence, r.step, /^malformed statement/.test(r.reason)], [false, 4, true], JSON.stringify(extra));
    }
    assert.equal(check({ disposition: "completed", effect_count: 0, effects_basis: "ledger_observed" }).effectsBasis, "ledger_observed");
  });

  test("write tool that records nothing: no statement; the outcome is unattested, never not_executed", async () => {
    const { statement, ext, gw, outcome } = await call("forgets");
    assert.equal(statement, undefined);
    assert.equal(await ext.store.get(gw.lastInvocationId), undefined);
    assert.deepEqual(outcome, { established: false, reason: "no statement returned: unattested" });
  });

  test("a read-only tool that records an effect: completed, 1, no effects_basis (the hint loses to the record)", async () => {
    const { statement } = await call("lookup_writes");
    assert.deepEqual([statement.disposition, statement.effect_count, "effects_basis" in statement], ["completed", 1, false]);
  });

  test("refusal before acting (NotExecuted): not_executed, no effects_basis, and AMEP finds it preserved", async () => {
    const { statement, gw } = await call("refuses");
    assert.deepEqual([statement.disposition, statement.effect_count], ["not_executed", 0]);
    assert.equal("effects_basis" in statement, false);
    const { verdict } = gw.evaluate();
    assert.deepEqual([verdict.outcome, verdict.invariant], ["preserved", "-"]);
  });

  test("effects plus recordNoEffect(): the effects are signed, and the tool bug is reported", async () => {
    const { statement, reports } = await call("confused");
    assert.deepEqual([statement.disposition, statement.effect_count], ["completed", 1]);
    assert.equal(reports.length, 1);
    assert.equal(reports[0].detail.tool, "confused");
  });

  test("a read-only tool whose call fails with nothing recorded: no statement", async () => {
    const { statement } = await call("lookup_fails");
    assert.equal(statement, undefined);
  });
});

describe("arguments holding a number outside I-JSON", () => {
  const unbound = {
    "2^53 + 1": { n: 2 ** 53 + 1 },   // parses to 2^53, already beyond the range
    "-(2^53 + 1)": { n: -(2 ** 53 + 1) },
    "1e21, an integer": { n: 1e21 },
    "nested": { order: { lines: [{ qty: 1 }, { qty: 2 ** 60 }] } },
  };
  for (const [label, args] of Object.entries(unbound)) {
    test(`${label}: the call runs, the statement has args_unbound and no args_digest; the binding is not established`, async () => {
      const { result, statement, outcome, gw } = await call("writes", args);
      assert.equal(result.isError, undefined);
      assert.equal(statement.args_unbound, "non_ijson_number");
      assert.equal("args_digest" in statement, false);
      assert.deepEqual(statement.args_unbound_paths, nonIJsonPaths(args));
      assert.deepEqual(outcome, { established: true, disposition: "completed", effectCount: 1, argumentsBound: false,
        argsUnboundPaths: nonIJsonPaths(args) });
      // The gateway's own invocation leaves args_digest out too, and the packet still evaluates.
      assert.equal("args_digest" in gw.invocations[0], false);
      assert.ok(gw.evaluate().verdict.outcome);
    });
  }

  const bound = { "2^53 - 1": { n: 2 ** 53 - 1 }, "-(2^53 - 1)": { n: -(2 ** 53 - 1) }, "1.5": { n: 1.5 } };
  for (const [label, args] of Object.entries(bound)) {
    test(`${label}: args_digest as before`, async () => {
      const { statement, outcome } = await call("writes", args);
      assert.equal(statement.args_digest, sdk.argsDigest(args));
      assert.equal("args_unbound" in statement, false);
      assert.deepEqual(outcome, { established: true, disposition: "completed", effectCount: 1 });
    });
  }

  test("detection over parsed JSON text: big integers, exponents, 1e400, and nesting", () => {
    for (const text of ['{"n":9007199254740993}', '{"n":-9007199254740993}', '{"n":1000000000000000000000}', '{"n":1e21}',
      '{"n":1e400}', '{"a":[{"b":[9007199254740992]}]}'])
      assert.equal(hasNonIJsonNumber(JSON.parse(text)), true, text);
    for (const text of ['{"n":9007199254740991}', '{"n":-9007199254740991}', '{"n":1.5}', '{"n":1e-300}', '{"s":"9007199254740993"}'])
      assert.equal(hasNonIJsonNumber(JSON.parse(text)), false, text);
  });

  test("args_unbound_paths: JSON Pointers into nested objects and arrays, sorted, never the values", () => {
    assert.deepEqual(nonIJsonPaths({ order: { lines: [{ qty: 1 }, { qty: 2 ** 60 }] } }), ["/order/lines/1/qty"]);
    assert.deepEqual(nonIJsonPaths({ z: 2 ** 60, a: [1, Infinity, [-(2 ** 60)]], m: { n: 1.5 } }), ["/a/1", "/a/2/0", "/z"]);
    assert.deepEqual(nonIJsonPaths({ "a/b": 2 ** 60, "c~d": 1e21, "": [2 ** 60] }), ["//0", "/a~1b", "/c~0d"]);
    assert.deepEqual(nonIJsonPaths({ "\uff5e": 2 ** 60, "\u{1f600}": 2 ** 60 }), ["/\u{1f600}", "/\uff5e"]);
    assert.equal(isUnboundPaths(["/a", "/b"]), true);
    for (const bad of [[], ["/b", "/a"], ["/a", "/a"], ["a"], [""], ["/a~2"], [1], "/a"]) assert.equal(isUnboundPaths(bad), false, JSON.stringify(bad));
  });

  test("1e400 parses to Infinity and JSON.stringify writes it as null: flagged at its path, never digested", () => {
    const args = JSON.parse('{"amount":1e400,"memo":"x"}');
    assert.equal(JSON.stringify(args), '{"amount":null,"memo":"x"}');
    assert.deepEqual(nonIJsonPaths(args), ["/amount"]);
  });

  test("a caller-checker detects a rewrite that moves the big number to another path", async () => {
    const sent = { order: { lines: [{ qty: 2 ** 60 }, { qty: 1 }] } };
    for (const delivered of [{ order: { lines: [{ qty: 1 }, { qty: 2 ** 60 }] } }, { ...sent, fee: 2 ** 60 }]) {
      const rewritten = await call("writes", delivered);
      const check = checkStatement(rewritten.statement, { invocationId: rewritten.statement.invocation, args: sent,
        keys: rewritten.gw.serverKeys });
      assert.deepEqual([check.evidence, check.step, check.reason], [false, 2, "arguments differ from those sent (args_unbound_paths)"]);
    }
    const { statement, gw } = await call("writes", sent);
    const ok = checkStatement(statement, { invocationId: statement.invocation, args: sent, keys: gw.serverKeys });
    assert.deepEqual([ok.evidence, ok.argumentsBound, ok.argsUnboundPaths], [true, false, ["/order/lines/0/qty"]]);
  });

  test("args_unbound_paths is inside the signature, and required with args_unbound", async () => {
    const { statement, gw } = await call("writes", { n: 2 ** 60 });
    const edited = checkStatement({ ...statement, args_unbound_paths: ["/m"] },
      { invocationId: statement.invocation, args: { m: 2 ** 60 }, keys: gw.serverKeys });
    assert.deepEqual([edited.evidence, edited.step], [false, 3]);
    const key = Key.generate("rules-observer-3", ["observer"]), keys = observerKeys(key);
    const body = { id: "x:c-1", kind: "call_statement", invocation: "i-1", observed_by: "x", disposition: "completed",
      effect_count: 1, t: 1 };
    for (const extra of [{ args_unbound: "non_ijson_number" }, { args_digest: sdk.argsDigest({}), args_unbound_paths: ["/n"] },
      { args_unbound: "non_ijson_number", args_unbound_paths: [] }, { args_unbound: "non_ijson_number", args_unbound_paths: ["n"] }]) {
      const r = checkStatement(key.sign({ ...body, ...extra }, { v: 2 }), { invocationId: "i-1", args: { n: 2 ** 60 }, keys });
      assert.deepEqual([r.evidence, r.step], [false, 0], JSON.stringify(extra));
    }
  });

  test("args_unbound for arguments that hold no such number: the server received other arguments (step 2)", async () => {
    const { statement, gw } = await call("writes", { n: 2 ** 53 + 1 });
    const check = checkStatement(statement, { invocationId: statement.invocation, args: { n: 1 }, keys: gw.serverKeys });
    assert.deepEqual([check.evidence, check.step], [false, 2]);
    const both = checkStatement({ ...statement, args_digest: sdk.argsDigest({ n: 1 }) },
      { invocationId: statement.invocation, args: { n: 2 ** 53 + 1 }, keys: gw.serverKeys });
    assert.deepEqual([both.evidence, both.step], [false, 0]);
  });

  test("a statement recovered with resources/read carries args_unbound the same way", async () => {
    const s = await server();
    const id = "i-unbound-recovery-1";
    await s.client.callTool({ name: "writes", arguments: { n: 2 ** 53 + 1 }, _meta: { [INVOCATION_ID_KEY]: id } });
    const r = await s.client.readResource({ uri: `amep-receipt://${id}` });
    await s.client.close();
    const { call_statement } = JSON.parse(r.contents[0].text);
    assert.deepEqual([call_statement.args_unbound, call_statement.args_unbound_paths, "args_digest" in call_statement],
      ["non_ijson_number", ["/n"], false]);
  });
});
