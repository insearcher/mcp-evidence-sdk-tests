// Composition with Tasks, items 2, 5 and 6, through the SDK on protocol 2026-07-28.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { test } from "node:test";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { McpServer } from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { Key } from "@stafordtituss/amep";
import { z } from "zod";
import { amepEvidence, amepEvidenceClient, CALL_STATEMENT_KEY, EXTENSION_ID,
  INVOCATION_ID_KEY, newInvocationId, recordEffect } from "../src/extension.mjs";

// The package also supports SDK 2.5, which has no ext/tasks exports.
function exportsTasks(pkg) {
  try {
    createRequire(import.meta.url).resolve(pkg + "/ext/tasks");
    return true;
  } catch (e) {
    if (e.code === "ERR_PACKAGE_PATH_NOT_EXPORTED") return false;
    throw e;
  }
}
const supported = ["@modelcontextprotocol/client", "@modelcontextprotocol/server"].every(exportsTasks);
const options = { skip: supported ? false : "requires SDK client and server with ext/tasks (2.6+)", timeout: 5000 };
const statement = result => result?._meta?.[CALL_STATEMENT_KEY];

function gate() {
  let open;
  const wait = new Promise(resolve => { open = resolve; });
  return { wait, open };
}

async function counter(t) {
  const { TasksExtension, InMemoryTaskStore } = await import("@modelcontextprotocol/server/ext/tasks");
  const { TasksClientExtension } = await import("@modelcontextprotocol/client/ext/tasks");
  const invocation = newInvocationId(), jobs = [], requests = [];
  const start = gate(), atWrite = gate(), allowWrite = gate();
  let handlers = 0, created = 0, value = 0;
  const store = new InMemoryTaskStore({ createTaskId: () => "task-" + ++created });
  const tasks = new TasksExtension(store), remote = new TasksClientExtension();
  const evidence = amepEvidence({ observerKey: Key.generate("observer", ["observer"]),
    observedBy: "server:counter", keysUrl: "https://counter.example/keys" });
  const server = new McpServer({ name: "counter", version: "1" }, { extensions: [tasks, evidence] });
  server.registerTool("increment", { inputSchema: z.object({ by: z.literal(1) }) }, async ({ by }, ctx) => {
    handlers++;
    const task = await tasks.create(ctx, { ttlMs: null });
    const handle = store.handle(task.taskId);
    const work = async () => {
      await start.wait;
      value += by;
      recordEffect("counter.increment", "counter:main", "write_shared");
      return { content: [{ type: "text", text: String(value) }] };
    };
    const complete = async final => {
      atWrite.open(final); // work has returned, but the TaskStore has not recorded completion
      await allowWrite.wait;
      await handle.complete(final);
    };
    jobs.push(evidence.runTask(task.taskId, work, { complete }));
    return task;
  });

  const version = "2026-07-28";
  const client = new Client({ name: "test", version: "1" }, {
    versionNegotiation: { mode: { pin: version } }, extensions: [remote, amepEvidenceClient()] });
  const [a, b] = InMemoryTransport.createLinkedPair();
  const send = a.send.bind(a);
  a.send = (message, opts) => {
    if (message.method === "tools/call") requests.push(structuredClone(message));
    return send(message, opts);
  };
  const service = serveStdio(() => server, { transport: b, legacy: "reject" });
  function release() { start.open(); allowWrite.open(); }
  async function finish() { release(); await Promise.all(jobs); }
  async function pauseAtWrite() {
    start.open();
    const final = await Promise.race([atWrite.wait, Promise.all(jobs).then(() => undefined)]);
    assert.ok(final, "runTask returned without calling complete");
    return final;
  }
  t.after(async () => {
    release();
    await Promise.allSettled(jobs);
    await client.close();
    await service.close();
    store.close();
  });
  await client.connect(a);
  assert.equal(client.getNegotiatedProtocolVersion(), version);
  const caps = client.getServerCapabilities().extensions;
  assert.ok(caps[tasks.id] && caps[EXTENSION_ID].revision === "0.6");
  const uri = caps[EXTENSION_ID].receiptRecovery.replace("{invocation}", encodeURIComponent(invocation));
  const call = async () => {
    const out = await remote.callTool({
      name: "increment", arguments: { by: 1 }, _meta: { [INVOCATION_ID_KEY]: invocation }
    });
    assert.equal(out.kind, "task");
    return out.task;
  };
  async function recover() {
    let resource;
    try {
      resource = await client.readResource({ uri });
    } catch (e) {
      // SDK 2.6 reports this extension's missing resource as an internal error.
      if (e.name === "ProtocolError" && e.code === -32603 && e.message === "no call statement for " + uri) return undefined;
      throw e;
    }
    const [item] = resource.contents;
    assert.equal(item.uri, uri);
    const receipt = JSON.parse(item.text).call_statement;
    assert.equal(receipt?.invocation, invocation);
    return receipt;
  }
  return { invocation, requests, call, finish, pauseAtWrite, recover, get: id => remote.get(id),
    stored: () => evidence.store.get(invocation), counts: () => ({ handlers, created, value }) };
}

test("a task has no statement while held and its final statement is recoverable by invocation", options, async t => {
  const f = await counter(t);
  const task = await f.call(), live = await f.get(task.taskId);
  assert.equal(f.requests.length, 1);
  assert.equal(live.status, "working");
  assert.equal(live.result, undefined);
  const describe = s => s === undefined ? "absent" : s?.disposition ?? "unexpected statement";
  const early = { creation: describe(statement(task)), working: describe(statement(live)),
    stored: describe(await f.stored()) };
  const missing = (await f.recover()) === undefined;
  await f.finish();
  const recovered = await f.recover(); // before the first terminal tasks/get
  const done = await f.get(task.taskId), final = statement(done.result);
  assert.equal(done.status, "completed");
  assert.equal(done.result.content[0].text, "1");
  assert.notEqual(done.result.isError, true);
  assert.deepEqual({ ...early, missing, final: final?.disposition },
    { creation: "absent", working: "absent", stored: "absent", missing: true, final: "completed" });
  assert.equal(final.invocation, f.invocation);
  assert.equal(final.task, task.taskId);
  assert.equal(final.effect_count, 1);
  assert.deepEqual(recovered, final);
  assert.deepEqual(await f.stored(), final);
});

test("one retry while working returns the same task and executes the tool once", options, async t => {
  const f = await counter(t);
  const first = await f.call();
  assert.equal((await f.get(first.taskId)).status, "working");
  const retry = await f.call();
  const replay = retry._meta?.["io.modelcontextprotocol/invocation-replay"];
  assert.equal(replay?.replayed, true);
  assert.equal(replay?.status, "working");
  assert.equal(f.requests.length, 2);
  const [a, b] = f.requests;
  assert.notEqual(a.id, b.id);
  assert.equal(a.params._meta[INVOCATION_ID_KEY], f.invocation);
  assert.deepEqual(a.params, b.params);
  assert.equal((await f.get(retry.taskId)).status, "working");
  assert.equal(f.counts().value, 0);
  await f.finish();
  assert.deepEqual({ task: retry.taskId, ...f.counts() }, { task: first.taskId, handlers: 1, created: 1, value: 1 });
  assert.equal((await f.get(first.taskId)).status, "completed");
});

test("a finished tool has no recoverable statement until the task store records completion", options, async t => {
  const f = await counter(t);
  const { taskId } = await f.call();
  const ready = await f.pauseAtWrite();
  assert.equal(f.requests.length, 1);
  assert.deepEqual(f.counts(), { handlers: 1, created: 1, value: 1 });
  assert.equal(ready.content[0].text, "1");
  assert.notEqual(ready.isError, true);

  const before = await f.get(taskId);
  const during = await f.recover();
  const after = await f.get(taskId);

  await f.finish();
  const done = await f.get(taskId), recovered = await f.recover();
  const final = statement(done.result);
  assert.equal(done.status, "completed");
  assert.equal(done.result.content[0].text, "1");
  assert.equal(final?.disposition, "completed");
  assert.equal(final.invocation, f.invocation);
  assert.equal(final.task, taskId);
  assert.equal(final.effect_count, 1);
  assert.deepEqual(recovered, final);
  assert.deepEqual(await f.stored(), final);
  assert.deepEqual(statement(ready), final);
  for (const snapshot of [before, after]) {
    assert.equal(snapshot.taskId, taskId);
    assert.equal(snapshot.status, "working");
    assert.equal(snapshot.result, undefined);
  }
  const read = during === undefined ? "absent" : "visible: " + during.disposition;
  t.diagnostic([before.status, read, after.status].join(" / ") + " -> completed, recovered the final statement");
  assert.equal(read, "absent", "resources/read exposed a statement before handle.complete");
});
