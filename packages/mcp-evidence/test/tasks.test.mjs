// Calls run as tasks (proposal, "Composition with Tasks"): the statement names the task, is minted at the terminal
// status, outlives the task, and the invocation id is the idempotency key for task creation.
//
// The SDK carries the Tasks wire types but leaves running tasks to the server, so these tests drive the extension's
// tools/call middleware directly, with a stand-in for the server's task runner.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Key, keyset, sigOk } from "@stafordtituss/amep";
import { amepEvidence, recordEffect, recordNoEffect, NotExecuted, EXTENSION_ID, INVOCATION_ID_KEY, CALL_STATEMENT_KEY, REVISION, newInvocationId }
  from "../src/extension.mjs";

function harness() {
  const observerKey = Key.generate("tasks-observer-1", ["observer"]);
  const ext = amepEvidence({ observerKey, observedBy: "server:tasks.example", keysUrl: "https://tasks.example/keys" });
  let middleware;
  ext.setup({
    capability() {},
    use(method, fn) { if (method === "tools/call") middleware = fn; },
    mcp: { registerResource() {}, server: { getClientCapabilities: () => ({ extensions: { [EXTENSION_ID]: { revision: REVISION, wantsReceipts: true } } }) } },
  });
  let created = 0;
  // The server's handler for a task-augmented call: it creates a task and answers at once.
  const createsTask = async () => ({ task: { taskId: `task-${++created}`, status: "working", createdAt: "2026-12-12T00:00:00Z", ttl: 60000 } });
  const call = (invocationId, args, next = createsTask, task = { ttl: 60000 }) =>
    middleware({ method: "tools/call", params: { name: "update_ticket", arguments: args, ...(task ? { task } : {}), _meta: { [INVOCATION_ID_KEY]: invocationId } } }, {}, next);
  const verifies = s => sigOk(s, keyset(observerKey)[observerKey.kid]);
  return { ext, call, verifies, created: () => created };
}

test("the response that creates a task carries no statement", async () => {
  const h = harness();
  const r = await h.call(newInvocationId(), { ticket_id: "4821" });
  assert.equal(r.task.taskId, "task-1");
  assert.equal(r._meta?.[CALL_STATEMENT_KEY], undefined);
});

test("the statement is minted at the terminal status, names the task, and verifies", async () => {
  const h = harness();
  const id = newInvocationId();
  const { task } = await h.call(id, { ticket_id: "4821", status: "closed" });
  const final = await h.ext.runTask(task.taskId, async () => {
    recordEffect("saas.update", "tickets:issue/4821", "write_shared", { reversible: true });
    return { content: [{ type: "text", text: "closed" }] };
  });
  const s = final._meta[CALL_STATEMENT_KEY];
  assert.equal(s.task, task.taskId);
  assert.equal(s.invocation, id);
  assert.equal(s.disposition, "completed");
  assert.equal(s.effect_count, 1);
  assert.ok(h.verifies(s), "signed, with the task id inside the signature");
  assert.ok(!h.verifies({ ...s, task: "task-other" }), "a statement for one task can't be presented for another");
});

test("the statement outlives the task: recoverable by invocation id", async () => {
  const h = harness();
  const id = newInvocationId();
  const { task } = await h.call(id, { ticket_id: "4821" });
  await h.ext.runTask(task.taskId, async () => { recordNoEffect(); return { content: [] }; });
  const stored = await h.ext.store.get(id);
  assert.equal(stored.task, task.taskId);
  assert.deepEqual([stored.disposition, stored.effect_count], ["completed", 0]);
});

test("a repeated invocation id returns the existing task and never creates a second one", async () => {
  const h = harness();
  const id = newInvocationId();
  const first = await h.call(id, { ticket_id: "4821", status: "closed" });
  const again = await h.call(id, { ticket_id: "4821", status: "closed" });
  assert.equal(again.task.taskId, first.task.taskId);
  assert.equal(h.created(), 1);
});

test("concurrent repeats of one invocation id create one task", async () => {
  const h = harness();
  const id = newInvocationId();
  const [a, b] = await Promise.all([h.call(id, { ticket_id: "4821" }), h.call(id, { ticket_id: "4821" })]);
  assert.equal(a.task.taskId, b.task.taskId);
  assert.equal(h.created(), 1);
});

test("a repeat whose arguments differ is rejected", async () => {
  const h = harness();
  const id = newInvocationId();
  await h.call(id, { ticket_id: "4821", status: "closed" });
  await assert.rejects(h.call(id, { ticket_id: "4822", status: "closed" }), /different arguments/);
  assert.equal(h.created(), 1);
});

test("a task that refuses before acting is not_executed; one that fails unknowingly gets no statement", async () => {
  const h = harness();
  const refused = await h.call(newInvocationId(), { ticket_id: "x" });
  const r1 = await h.ext.runTask(refused.task.taskId, async () => { throw new NotExecuted("no such ticket"); });
  assert.equal(r1._meta[CALL_STATEMENT_KEY].disposition, "not_executed");
  const failed = await h.call(newInvocationId(), { ticket_id: "4821" });
  const r2 = await h.ext.runTask(failed.task.taskId, async () => { throw new Error("worker lost"); });
  assert.equal(r2.isError, true);
  assert.equal(r2._meta?.[CALL_STATEMENT_KEY], undefined, "outcome unknown: no statement (requirement 2)");
});

test("a task-augmented call the server answers directly is signed like any call, without task", async () => {
  const h = harness();
  const r = await h.call(newInvocationId(), { ticket_id: "4821" }, async () => {
    recordEffect("saas.read", "tickets:issue/4821", "read");
    return { content: [{ type: "text", text: "open" }] };
  });
  const s = r._meta[CALL_STATEMENT_KEY];
  assert.equal(s.disposition, "completed");
  assert.equal("task" in s, false);
});

test("a direct call (no task) never carries task, and repeats are not deduplicated", async () => {
  const h = harness();
  const id = newInvocationId();
  let runs = 0;
  const direct = async () => { runs++; recordNoEffect(); return { content: [] }; };
  const r = await h.call(id, { ticket_id: "4821" }, direct, null);
  await h.call(id, { ticket_id: "4821" }, direct, null);
  assert.equal("task" in r._meta[CALL_STATEMENT_KEY], false);
  assert.equal(runs, 2, "item 5 applies to task creation only; a lost direct response is recovered with resources/read");
});
