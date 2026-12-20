// Calls run as tasks, in the shape of MCP TypeScript SDK 2.6.0 and the Tasks extension (SEP-2663): the client declares
// `io.modelcontextprotocol/tasks` in the request's capabilities (there is no `params.task`), the tool handler creates
// the task, starts the work itself and answers with a flat handle (`resultType: "task"`, top-level `taskId`), and the
// work later completes the task through the store.
//
// From Maxim Frolov's run of this extension on SDK 2.6.0 (modelcontextprotocol/agents-ig#31): two identical calls
// created two tasks, each creation response carried a not_executed statement while the task was still working, the
// counter reached two, neither final result had a statement, and resources/read returned the early not_executed.
// Items 2 and 5 of the proposal's "Composition with Tasks".
import { test } from "node:test";
import assert from "node:assert/strict";
import { Key, keyset, sigOk } from "@stafordtituss/amep";
import { amepEvidence, recordEffect, EXTENSION_ID, INVOCATION_ID_KEY, CALL_STATEMENT_KEY, CLIENT_CAPABILITIES_KEY, REVISION,
  TASKS_EXTENSION_ID, taskIdOf, newInvocationId } from "../src/extension.mjs";

function harness({ declareTasks = true } = {}) {
  const observerKey = Key.generate("tasks26-observer-1", ["observer"]);
  const ext = amepEvidence({ observerKey, observedBy: "server:tasks.example", keysUrl: "https://tasks.example/keys" });
  let middleware;
  ext.setup({
    capability() {},
    use(method, fn) { if (method === "tools/call") middleware = fn; },
    mcp: { registerResource() {}, server: { getClientCapabilities: () => undefined } },
  });
  // A 2026-07-28 request: the client's capabilities travel with each request, in the envelope.
  const extensions = { [EXTENSION_ID]: { revision: REVISION, wantsReceipts: true }, ...(declareTasks ? { [TASKS_EXTENSION_ID]: {} } : {}) };
  const requestCtx = { mcpReq: { envelope: { [CLIENT_CAPABILITIES_KEY]: { extensions } } } };

  // The server side of the counter tool, as the SDK 2.6.0 Tasks example writes it.
  let created = 0, counter = 0, release;
  const gate = new Promise(r => { release = r; });
  const finals = new Map();   // task id -> the result the task completed with (what tasks/get returns)
  const done = [];
  const handler = async () => {
    const taskId = `task-${++created}`;
    const handle = { resultType: "task", taskId, status: "working", createdAt: "2026-12-20T00:00:00Z", lastUpdatedAt: "2026-12-20T00:00:00Z", ttlMs: 60000 };
    done.push(ext.runTask(taskId, async () => {
      await gate;   // held open until the test releases it
      counter++;
      recordEffect("counter.increment", "counter:main", "write_shared");
      return { content: [{ type: "text", text: String(counter) }] };
    }).then(final => finals.set(taskId, final)));
    return handle;
  };
  const call = (invocationId, args, next = handler) => middleware({ method: "tools/call", params: { name: "increment",
    arguments: args, _meta: { [INVOCATION_ID_KEY]: invocationId } } }, requestCtx, next);
  const finish = async () => { release(); await Promise.all(done); };
  const verifies = s => sigOk(s, keyset(observerKey)[observerKey.kid]);
  return { ext, call, finish, finals, verifies, created: () => created, counter: () => counter };
}

test("taskIdOf reads the SDK 2.6 flat handle and the earlier nested one", () => {
  assert.equal(taskIdOf({ resultType: "task", taskId: "t-1", status: "working" }), "t-1");
  assert.equal(taskIdOf({ task: { taskId: "t-2" } }), "t-2");
  assert.equal(taskIdOf({ taskId: "t-3" }), undefined, "a taskId without resultType: task is not a task handle");
  assert.equal(taskIdOf({ content: [] }), undefined);
});

test("Maxim's run: two identical calls create one task, and no statement is signed until it ends", async () => {
  const h = harness();
  const id = newInvocationId();
  const [a, b] = await Promise.all([h.call(id, { by: 1 }), h.call(id, { by: 1 })]);
  assert.equal(a.taskId, b.taskId, "one task per invocation");
  assert.equal(h.created(), 1);
  assert.equal(a._meta?.[CALL_STATEMENT_KEY], undefined, "the response that creates a task carries no statement");
  assert.equal(b._meta?.[CALL_STATEMENT_KEY], undefined);
  assert.equal(await h.ext.store.get(id), undefined, "nothing to recover while the task is working");
  assert.equal(h.counter(), 0);

  await h.finish();
  assert.equal(h.counter(), 1, "the work ran once");
  const s = h.finals.get(a.taskId)._meta[CALL_STATEMENT_KEY];
  assert.equal(s.disposition, "completed");
  assert.equal(s.effect_count, 1);
  assert.equal(s.task, a.taskId);
  assert.equal(s.invocation, id);
  assert.ok(h.verifies(s));
  assert.deepEqual(await h.ext.store.get(id), s, "resources/read returns the terminal statement");
});

test("a repeat after the task was created returns the same task", async () => {
  const h = harness();
  const id = newInvocationId();
  const first = await h.call(id, { by: 1 });
  const again = await h.call(id, { by: 1 });
  assert.equal(again.taskId, first.taskId);
  assert.equal(h.created(), 1);
  await assert.rejects(h.call(id, { by: 2 }), /different arguments/);
  await h.finish();
  assert.equal(h.counter(), 1);
});

test("a task handle is never signed, even when the request didn't declare the Tasks extension", async () => {
  const h = harness({ declareTasks: false });
  const r = await h.call(newInvocationId(), { by: 1 });
  assert.equal(r.resultType, "task");
  assert.equal(r._meta?.[CALL_STATEMENT_KEY], undefined, "never not_executed for a call that is still working");
  await h.finish();
  assert.equal(h.finals.get(r.taskId)._meta[CALL_STATEMENT_KEY].disposition, "completed");
});

test("a runner that starts the work after the handle came back still signs at the terminal status", async () => {
  const h = harness();
  const id = newInvocationId();
  const handle = { resultType: "task", taskId: "task-later", status: "working", createdAt: "x", lastUpdatedAt: "x", ttlMs: null };
  const r = await h.call(id, { by: 1 }, async () => handle);
  assert.equal(r._meta?.[CALL_STATEMENT_KEY], undefined);
  const final = await h.ext.runTask("task-later", async () => {
    recordEffect("counter.increment", "counter:main", "write_shared");
    return { content: [] };
  });
  const s = final._meta[CALL_STATEMENT_KEY];
  assert.equal(s.task, "task-later");
  assert.equal(s.effect_count, 1);
});

test("an effect recorded before the handle came back counts in the task's statement", async () => {
  const h = harness();
  const id = newInvocationId();
  let work;
  const r = await h.call(id, { by: 1 }, async () => {
    recordEffect("counter.reserve", "counter:main", "write_shared");
    work = h.ext.runTask("task-pre", async () => ({ content: [] }));
    return { resultType: "task", taskId: "task-pre", status: "working", createdAt: "x", lastUpdatedAt: "x", ttlMs: null };
  });
  assert.equal(r._meta?.[CALL_STATEMENT_KEY], undefined);
  const s = (await work)._meta[CALL_STATEMENT_KEY];
  assert.equal(s.disposition, "completed", "not not_executed: the handler acted before handing back the task");
  assert.equal(s.effect_count, 1);
});

test("a call declaring the Tasks extension that the server runs directly is signed as before", async () => {
  const h = harness();
  const id = newInvocationId();
  const r = await h.call(id, { by: 1 }, async () => {
    recordEffect("counter.read", "counter:main", "read");
    return { content: [{ type: "text", text: "0" }] };
  });
  const s = r._meta[CALL_STATEMENT_KEY];
  assert.equal(s.disposition, "completed");
  assert.equal("task" in s, false);
});

// From Maxim Frolov's second run (agents-ig#31): with the README's pattern, runTask resolved and stored the statement
// before handle.complete(final) ran, so resources/read returned a completed statement while tasks/get said working.
test("with complete, the statement is recoverable only after the task store records completion", async () => {
  const h = harness();
  const id = newInvocationId();
  let release, status = "working";
  const paused = new Promise(r => { release = r; });
  let run;
  await h.call(id, { by: 1 }, async () => {
    run = h.ext.runTask("task-c", async () => {
      recordEffect("counter.increment", "counter:main", "write_shared");
      return { content: [] };
    }, { complete: async final => { await paused; status = "completed"; } });
    return { resultType: "task", taskId: "task-c", status: "working", createdAt: "x", lastUpdatedAt: "x", ttlMs: null };
  });
  await new Promise(r => setTimeout(r, 10));
  assert.equal(status, "working");
  assert.equal(await h.ext.store.get(id), undefined, "nothing to recover while the task store still says working");
  release();
  const final = await run;
  assert.equal(status, "completed");
  assert.deepEqual(await h.ext.store.get(id), final._meta[CALL_STATEMENT_KEY]);
});

test("if recording completion fails, the statement is not stored", async () => {
  const h = harness();
  const id = newInvocationId();
  let run;
  await h.call(id, { by: 1 }, async () => {
    run = h.ext.runTask("task-f", async () => ({ content: [] }), { complete: async () => { throw new Error("store down"); } });
    return { resultType: "task", taskId: "task-f", status: "working", createdAt: "x", lastUpdatedAt: "x", ttlMs: null };
  });
  await assert.rejects(run, /store down/);
  assert.equal(await h.ext.store.get(id), undefined);
});
