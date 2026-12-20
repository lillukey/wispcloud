import assert from "node:assert/strict";
import test from "node:test";
import { BoundedByteBudget, BoundedConnectionQueue, countUniqueStreamIds } from "../src/connection-queue.mjs";

function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
}

const tick = () => new Promise(resolve => setImmediate(resolve));

test("limits running setups and starts queued work FIFO", async () => {
  const started = [];
  const gates = new Map();
  const queue = new BoundedConnectionQueue({
    maxRunning: 6,
    maxQueued: 20,
    timeoutMs: 1000,
    start(id) {
      started.push(id);
      const gate = deferred();
      gates.set(id, gate);
      return gate.promise;
    },
    onTimeout() {}
  });

  for (let id = 1; id <= 10; id++) assert.equal(queue.enqueue(id), true);
  assert.deepEqual(started, [1, 2, 3, 4, 5, 6]);
  assert.equal(queue.runningCount, 6);
  assert.equal(queue.queuedCount, 4);

  gates.get(3).resolve();
  await tick();
  assert.deepEqual(started, [1, 2, 3, 4, 5, 6, 7]);
  assert.equal(queue.runningCount, 6);
  assert.equal(queue.queuedCount, 3);
  queue.close();
});

test("cancels a queued item without starting it", async () => {
  const started = [];
  const first = deferred();
  const queue = new BoundedConnectionQueue({
    maxRunning: 1,
    maxQueued: 4,
    timeoutMs: 1000,
    start(id) {
      started.push(id);
      return id === "active" ? first.promise : Promise.resolve();
    },
    onTimeout() {}
  });

  queue.enqueue("active");
  queue.enqueue("cancelled");
  queue.enqueue("next");
  assert.equal(queue.cancel("cancelled"), true);
  assert.equal(queue.queuedCount, 1);
  first.resolve();
  await tick();
  await tick();
  assert.deepEqual(started, ["active", "next"]);
  assert.equal(queue.cancel("next"), false);
  queue.close();
});

test("rejects work above the queue cap", () => {
  const first = deferred();
  const queue = new BoundedConnectionQueue({
    maxRunning: 1,
    maxQueued: 2,
    timeoutMs: 1000,
    start: () => first.promise,
    onTimeout() {}
  });

  assert.equal(queue.enqueue(1), true);
  assert.equal(queue.enqueue(2), true);
  assert.equal(queue.enqueue(3), true);
  assert.equal(queue.enqueue(4), false);
  assert.equal(queue.queuedCount, 2);
  queue.close();
  first.resolve();
});

test("expires stalled queued work and continues draining", async () => {
  const first = deferred();
  const started = [];
  const expired = [];
  const queue = new BoundedConnectionQueue({
    maxRunning: 1,
    maxQueued: 4,
    timeoutMs: 15,
    start(id) {
      started.push(id);
      return first.promise;
    },
    onTimeout(id) {
      expired.push(id);
    }
  });

  queue.enqueue("active");
  queue.enqueue("expired");
  await new Promise(resolve => setTimeout(resolve, 35));
  assert.deepEqual(expired, ["expired"]);
  assert.deepEqual(started, ["active"]);
  assert.equal(queue.queuedCount, 0);
  first.resolve();
  await tick();
  queue.close();
});

test("clears queued timers and drops waiters when the session closes", async () => {
  const first = deferred();
  const started = [];
  const queue = new BoundedConnectionQueue({
    maxRunning: 1,
    maxQueued: 4,
    timeoutMs: 15,
    start(id) {
      started.push(id);
      return first.promise;
    },
    onTimeout(id) {
      assert.fail("closed queue must not expire " + id);
    }
  });

  queue.enqueue("active");
  queue.enqueue("waiting");
  queue.close();
  await new Promise(resolve => setTimeout(resolve, 30));
  assert.deepEqual(started, ["active"]);
  assert.equal(queue.queuedCount, 0);
  assert.equal(queue.enqueue("late"), false);
  first.resolve();
});

test("counts queued, connecting, and active IDs once during transitions", () => {
  // IDs 3 and 4 exist in both maps while their early DATA is being flushed.
  assert.equal(countUniqueStreamIds([1, 2, 3, 4], [3, 4, 5, 6]), 6);
  assert.equal(countUniqueStreamIds([], [1, 2, 3]), 3);
  assert.equal(countUniqueStreamIds([1, 2, 3], []), 3);
});

test("releases a slot and continues after a synchronous start error", async () => {
  const started = [];
  const errors = [];
  const gate = deferred();
  const queue = new BoundedConnectionQueue({
    maxRunning: 1,
    maxQueued: 3,
    timeoutMs: 1000,
    start(id) {
      started.push(id);
      if (id === "throws") throw new Error("synthetic synchronous start error");
      return gate.promise;
    },
    onTimeout() {},
    onStartError(id, error) {
      errors.push([id, error.message]);
    }
  });

  queue.enqueue("throws");
  queue.enqueue("next");
  assert.deepEqual(started, ["throws", "next"]);
  assert.deepEqual(errors, [["throws", "synthetic synchronous start error"]]);
  assert.equal(queue.runningCount, 1);
  gate.resolve();
  await tick();
  assert.equal(queue.runningCount, 0);
  queue.close();
});

test("enforces per-session byte budgets and releases reservations", () => {
  const session = new BoundedByteBudget(8 * 1024 * 1024);
  const isolate = new BoundedByteBudget(16 * 1024 * 1024);

  assert.equal(session.tryReserve(6 * 1024 * 1024), true);
  assert.equal(isolate.tryReserve(6 * 1024 * 1024), true);
  assert.equal(session.tryReserve(3 * 1024 * 1024), false);
  assert.equal(isolate.tryReserve(11 * 1024 * 1024), false);

  session.release(6 * 1024 * 1024);
  isolate.release(6 * 1024 * 1024);
  assert.equal(session.used, 0);
  assert.equal(isolate.used, 0);
  assert.equal(session.tryReserve(8 * 1024 * 1024), true);
  assert.throws(() => session.release(8 * 1024 * 1024 + 1), RangeError);
  assert.equal(session.used, 8 * 1024 * 1024);
  session.release(8 * 1024 * 1024);
  assert.equal(session.used, 0);
});

test("drains a 32-stream burst while queued cancellations never start", async () => {
  const started = [];
  const gates = new Map();
  const queue = new BoundedConnectionQueue({
    maxRunning: 6,
    maxQueued: 64,
    timeoutMs: 1000,
    start(id) {
      started.push(id);
      const gate = deferred();
      gates.set(id, gate);
      return gate.promise;
    },
    onTimeout() {}
  });

  for (let id = 0; id < 32; id++) assert.equal(queue.enqueue(id), true);
  assert.deepEqual(started, [0, 1, 2, 3, 4, 5]);
  for (let id = 24; id < 32; id++) assert.equal(queue.cancel(id), true);
  assert.equal(queue.queuedCount, 18);

  const released = new Set();
  while (queue.queuedCount > 0) {
    const next = started.find(id => !released.has(id));
    released.add(next);
    gates.get(next).resolve();
    await tick();
  }
  for (const id of started) {
    if (!released.has(id)) gates.get(id).resolve();
  }
  await tick();
  await tick();

  assert.deepEqual(started, Array.from({ length: 24 }, (_, id) => id));
  assert.equal(queue.runningCount, 0);
  assert.equal(queue.queuedCount, 0);
  queue.close();
});

test("releases the slot and starts the next item after an async setup rejection", async () => {
  const started = [];
  const queue = new BoundedConnectionQueue({
    maxRunning: 1,
    maxQueued: 2,
    timeoutMs: 1000,
    start(id) {
      started.push(id);
      if (id === "fails") return Promise.reject(new Error("socket setup failed"));
      return Promise.resolve();
    },
    onTimeout() {}
  });

  queue.enqueue("fails");
  queue.enqueue("next");
  await tick();
  await tick();
  assert.deepEqual(started, ["fails", "next"]);
  assert.equal(queue.runningCount, 0);
  assert.equal(queue.queuedCount, 0);
  queue.close();
});

test("allows immediate work when the waiting queue cap is zero", async () => {
  const gate = deferred();
  const started = [];
  const queue = new BoundedConnectionQueue({
    maxRunning: 1,
    maxQueued: 0,
    timeoutMs: 1000,
    start(id) {
      started.push(id);
      return gate.promise;
    },
    onTimeout() {}
  });

  assert.equal(queue.enqueue("immediate"), true);
  assert.deepEqual(started, ["immediate"]);
  assert.equal(queue.enqueue("rejected"), false);
  gate.resolve();
  await tick();
  assert.equal(queue.runningCount, 0);
  queue.close();
});
