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
  TASKS_EXTENSION_ID, taskIdOf, currentTaskHandle, defaultTaskPrincipal, REPLAY_KEY, newInvocationId } from "../src/extension.mjs";

function harness({ declareTasks = true, withTaskStore = false } = {}) {
  const observerKey = Key.generate("tasks26-observer-1", ["observer"]);
  // A stand-in for the SDK 2.6.0 TaskStore's `get`: the task's current record, from the runner's own state.
  const lookups = [];
  const taskStore = {
    async get(taskId, access) {
      lookups.push({ taskId, access });
      if (!handles.has(taskId)) return undefined;
      const h = handles.get(taskId);
      return finals.has(taskId)
        ? { ...h, status: "completed", lastUpdatedAt: "2026-12-20T00:00:05Z", result: finals.get(taskId) }
        : h;
    },
  };
  const ext = amepEvidence({ observerKey, observedBy: "server:tasks.example", keysUrl: "https://tasks.example/keys",
    ...(withTaskStore ? { taskStore } : {}) });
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
  const handles = new Map();  // task id -> the handle the task was created with
  const done = [];
  const handler = async () => {
    const taskId = `task-${++created}`;
    const handle = { resultType: "task", taskId, status: "working", createdAt: "2026-12-20T00:00:00Z", lastUpdatedAt: "2026-12-20T00:00:00Z", ttlMs: 60000 };
    handles.set(taskId, handle);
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
  return { ext, call, finish, finals, verifies, lookups, created: () => created, counter: () => counter };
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

// From a later run by Maxim Frolov (agents-ig#31): a repeat after the task completed returned the task's creation-time
// status, `working`, and only the next tasks/get showed `completed`. One task per invocation still held.
test("a repeat after completion returns the creation-time handle, and names it, when no task store is given", async () => {
  const h = harness();
  const id = newInvocationId();
  const first = await h.call(id, { by: 1 });
  assert.equal(first._meta?.[REPLAY_KEY], undefined, "the response that creates the task is not a replay");
  await h.finish();
  const again = await h.call(id, { by: 1 });
  assert.equal(again.taskId, first.taskId);
  assert.equal(again.status, "working", "the handle from creation: the client learns the current status with tasks/get");
  const named = again._meta[REPLAY_KEY];
  assert.deepEqual([named.replayed, named.status], [true, "working"], "marked as a replay, with the state it reports");
  assert.ok(Date.parse(named.as_of) <= Date.now(), "as_of: when the server recorded the creation-time handle");
  assert.equal(again._meta[REPLAY_KEY].as_of, (await h.call(id, { by: 1 }))._meta[REPLAY_KEY].as_of,
    "every repeat names the same recorded state, not the time of the repeat");
  assert.equal(again._meta?.[CALL_STATEMENT_KEY], undefined, "a task handle is never signed");
  assert.equal(h.created(), 1);
  assert.equal(h.counter(), 1, "the work ran once");
});

test("a repeat after completion returns status completed when the task store is given", async () => {
  const h = harness({ withTaskStore: true });
  const id = newInvocationId();
  const first = await h.call(id, { by: 1 });
  const whileWorking = await h.call(id, { by: 1 });
  assert.equal(whileWorking.status, "working");
  await h.finish();
  const again = await h.call(id, { by: 1 });
  assert.equal(again.resultType, "task", "still the task handle: the result and its statement come from tasks/get");
  assert.equal(again.taskId, first.taskId);
  assert.equal(again.status, "completed");
  assert.equal(again.lastUpdatedAt, "2026-12-20T00:00:05Z");
  assert.equal(again.createdAt, first.createdAt);
  assert.equal(again.result, undefined);
  assert.equal(again._meta?.[CALL_STATEMENT_KEY], undefined);
  assert.deepEqual(again._meta[REPLAY_KEY].replayed, true);
  assert.equal(again._meta[REPLAY_KEY].status, "completed", "the answer names the state it reports");
  assert.equal(again._meta[REPLAY_KEY].status, again.status, "and the handle's own status says the same");
  assert.ok(Date.parse(again._meta[REPLAY_KEY].as_of) >= Date.parse(whileWorking._meta[REPLAY_KEY].as_of),
    "as_of: when the store was read for this answer");
  assert.deepEqual(h.lookups.at(-1), { taskId: first.taskId, access: { principal: undefined } });
  assert.equal(h.created(), 1);
  assert.equal(h.counter(), 1);
  await assert.rejects(h.call(id, { by: 2 }), /different arguments/, "a repeat with other arguments is still rejected");
});

test("currentTaskHandle keeps the creation-time handle, named, when the store doesn't return the task", async () => {
  const handle = { resultType: "task", taskId: "t-1", status: "working", statusMessage: "starting", createdAt: "x", lastUpdatedAt: "x", ttlMs: null };
  const recorded = { ...handle, _meta: { [REPLAY_KEY]: { replayed: true, status: "working", as_of: "r" } } };
  assert.deepEqual(await currentTaskHandle(handle, { recordedAt: "r" }), recorded);
  assert.deepEqual((await currentTaskHandle(handle))._meta[REPLAY_KEY], { replayed: true, status: "working", as_of: "x" }, "else the handle's lastUpdatedAt");
  for (const get of [async () => undefined, async () => { throw new Error("down"); }, async () => ({ taskId: "t-2", status: "completed" })])
    assert.deepEqual(await currentTaskHandle(handle, { taskStore: { get }, recordedAt: "r" }), recorded, "unknown, expired, another principal, or down");
  const failed = await currentTaskHandle(handle, { taskStore: { get: async () => ({ taskId: "t-1", status: "failed", lastUpdatedAt: "y" }) }, now: () => "n" });
  assert.deepEqual(failed, { resultType: "task", taskId: "t-1", status: "failed", createdAt: "x", lastUpdatedAt: "y", ttlMs: null,
    _meta: { [REPLAY_KEY]: { replayed: true, status: "failed", as_of: "n" } } }, "a stale statusMessage is dropped with the stale status");
  assert.equal(defaultTaskPrincipal({ http: { authInfo: { clientId: "c", extra: { sub: "u" } } } }), JSON.stringify(["c", "u"]));
  assert.equal(defaultTaskPrincipal({}), undefined);
});
