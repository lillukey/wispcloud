import assert from "node:assert/strict";
import test from "node:test";
import { BoundedByteBudget, BoundedConnectionQueue } from "../src/connection-queue.mjs";
import { createConnectAttemptBudget } from "../src/subrequest-budget.mjs";
import {
  createBudgetedOutboundConnect,
  createSessionRotationDrain,
  expirePendingSetup
} from "../src/session-rotation.mjs";

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const tick = () => new Promise(resolve => setImmediate(resolve));
const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));

function makePending(state, payloadBytes = 0) {
  return {
    controller: new AbortController(),
    hostname: "cdn.example.test",
    port: 443,
    queuedData: payloadBytes ? [new Uint8Array(payloadBytes)] : [],
    queuedDataBytes: payloadBytes,
    inFlightDataBytes: 0,
    state,
    setupTimer: undefined,
    resolveSetupDeadline: undefined
  };
}

function makeDrain({
  connectionQueue,
  pendingConnections,
  streams,
  sessionBudget,
  isolateBudget,
  closePackets,
  websocketCloses
}) {
  return createSessionRotationDrain({
    connectionQueue,
    pendingConnections,
    streams,
    clearPendingSetupDeadline(pending) {
      if (pending.setupTimer !== undefined) {
        clearTimeout(pending.setupTimer);
        pending.setupTimer = undefined;
      }
      const resolve = pending.resolveSetupDeadline;
      pending.resolveSetupDeadline = undefined;
      resolve?.();
    },
    discardPendingData(pending) {
      pending.queuedData.length = 0;
      sessionBudget.release(pending.queuedDataBytes);
      isolateBudget.release(pending.queuedDataBytes);
      pending.queuedDataBytes = 0;
    },
    sendClose(streamId, reason) {
      closePackets.push({ streamId, reason });
    },
    throttledCloseReason: 0x49,
    closeWebSocket(code, reason) {
      websocketCloses.push({ code, reason });
    }
  });
}

test("rotation immediately throttles queued entries but preserves connecting entries and their buffers", async () => {
  const running = deferred();
  const sessionBudget = new BoundedByteBudget(64);
  const isolateBudget = new BoundedByteBudget(128);
  const pendingConnections = new Map();
  const streams = new Map();
  const closePackets = [];
  const websocketCloses = [];
  const timedOut = [];

  const connecting = makePending("queued", 4);
  const queued = makePending("queued", 7);
  sessionBudget.tryReserve(4);
  isolateBudget.tryReserve(4);
  sessionBudget.tryReserve(7);
  isolateBudget.tryReserve(7);
  pendingConnections.set(1, connecting);
  pendingConnections.set(2, queued);

  const queue = new BoundedConnectionQueue({
    maxRunning: 1,
    maxQueued: 4,
    timeoutMs: 20,
    start(streamId) {
      pendingConnections.get(streamId).state = "connecting";
      return running.promise;
    },
    onTimeout(streamId) {
      timedOut.push(streamId);
    }
  });

  assert.equal(queue.enqueue(1), true);
  assert.equal(queue.enqueue(2), true);
  assert.equal(connecting.state, "connecting");
  assert.equal(queue.queuedCount, 1);

  const drain = makeDrain({
    connectionQueue: queue,
    pendingConnections,
    streams,
    sessionBudget,
    isolateBudget,
    closePackets,
    websocketCloses
  });

  drain.requestSessionRotation("test_budget_reached");

  assert.equal(drain.isRotationRequested(), true);
  assert.equal(queue.closed, true);
  assert.equal(queue.queuedCount, 0);
  assert.deepEqual([...pendingConnections.keys()], [1]);
  assert.equal(connecting.controller.signal.aborted, false);
  assert.equal(queued.controller.signal.aborted, true);
  assert.deepEqual(closePackets, [{ streamId: 2, reason: 0x49 }]);
  assert.equal(sessionBudget.used, 4);
  assert.equal(isolateBudget.used, 4);
  assert.deepEqual(websocketCloses, []);

  // Queue timers for rejected work were cleared by queue.close().
  await delay(35);
  assert.deepEqual(timedOut, []);
  assert.deepEqual(websocketCloses, []);

  // Once the in-progress setup completes, the pending map can drain.
  running.resolve();
  await tick();
  pendingConnections.delete(1);
  drain.maybeCloseForRotation();
  assert.deepEqual(websocketCloses, [{ code: 1012, reason: "Wisp session rotation" }]);
  sessionBudget.release(4);
  isolateBudget.release(4);
  assert.equal(sessionBudget.used, 0);
  assert.equal(isolateBudget.used, 0);
});

test("connecting stream may flush initial DATA, promote to active, and defer 1012 until active close", async () => {
  const writeGate = deferred();
  const sessionBudget = new BoundedByteBudget(64);
  const isolateBudget = new BoundedByteBudget(128);
  const pendingConnections = new Map();
  const streams = new Map();
  const closePackets = [];
  const websocketCloses = [];
  let setupTimerFired = false;
  let startConnectionPromise;

  const pending = makePending("queued", 9);
  sessionBudget.tryReserve(9);
  isolateBudget.tryReserve(9);
  pendingConnections.set(7, pending);

  let drain;
  const queue = new BoundedConnectionQueue({
    maxRunning: 1,
    maxQueued: 0,
    timeoutMs: 1000,
    start() {
      pending.state = "connecting";
      pending.setupTimer = setTimeout(() => {
        setupTimerFired = true;
      }, 200);
      startConnectionPromise = (async () => {
        const entry = { closed: false };
        streams.set(7, entry);

        const payload = pending.queuedData.shift();
        pending.queuedDataBytes -= payload.byteLength;
        pending.inFlightDataBytes += payload.byteLength;
        try {
          await writeGate.promise;
        } finally {
          pending.inFlightDataBytes -= payload.byteLength;
          sessionBudget.release(payload.byteLength);
          isolateBudget.release(payload.byteLength);
        }

        pendingConnections.delete(7);
        clearTimeout(pending.setupTimer);
        pending.setupTimer = undefined;
        drain.maybeCloseForRotation();
      })();
      return startConnectionPromise;
    },
    onTimeout() {}
  });

  drain = makeDrain({
    connectionQueue: queue,
    pendingConnections,
    streams,
    sessionBudget,
    isolateBudget,
    closePackets,
    websocketCloses
  });

  assert.equal(queue.enqueue(7), true);
  assert.equal(pending.state, "connecting");
  assert.equal(streams.has(7), true);
  assert.equal(pending.inFlightDataBytes, 9);

  drain.requestSessionRotation("test_budget_reached_during_initial_flush");
  assert.equal(pending.controller.signal.aborted, false);
  assert.equal(pendingConnections.has(7), true);
  assert.equal(streams.has(7), true);
  assert.equal(pending.setupTimer !== undefined, true);
  assert.equal(sessionBudget.used, 9);
  assert.deepEqual(closePackets, []);
  assert.deepEqual(websocketCloses, []);

  // The buffered TLS ClientHello write completes after rotation was requested.
  writeGate.resolve();
  await startConnectionPromise;
  await tick();

  assert.equal(pendingConnections.has(7), false);
  assert.equal(streams.has(7), true);
  assert.equal(pending.setupTimer, undefined);
  assert.equal(sessionBudget.used, 0);
  assert.equal(isolateBudget.used, 0);
  assert.deepEqual(websocketCloses, []);

  // The active HTTP/TLS stream remains open until its peer closes it.
  streams.delete(7);
  drain.maybeCloseForRotation();
  assert.deepEqual(websocketCloses, [{ code: 1012, reason: "Wisp session rotation" }]);

  await delay(220);
  assert.equal(setupTimerFired, false);
  assert.equal(queue.runningCount, 0);
});

test("a connecting setup that reaches its deadline releases queued and in-flight byte reservations", async () => {
  const sessionBudget = new BoundedByteBudget(64);
  const isolateBudget = new BoundedByteBudget(128);
  const pendingConnections = new Map();
  const streams = new Map();
  const closePackets = [];
  const websocketCloses = [];
  const writeStarted = deferred();
  let writeSettled = false;
  let deadlineResolved = false;
  let drain;

  const pending = makePending("connecting", 3);
  pending.queuedDataBytes = 1;
  pending.queuedData = [new Uint8Array(1)];
  pending.inFlightDataBytes = 2;
  sessionBudget.tryReserve(3);
  isolateBudget.tryReserve(3);
  pendingConnections.set(9, pending);
  const entry = { closed: false };
  streams.set(9, entry);

  const queue = new BoundedConnectionQueue({
    maxRunning: 1,
    maxQueued: 0,
    timeoutMs: 1000,
    start() {
      pending.setupTimer = setTimeout(() => {
        pending.setupTimer = undefined;
        expirePendingSetup({
          streamId: 9,
          pending,
          pendingConnections,
          streams,
          discardPendingData(value) {
            value.queuedData.length = 0;
            sessionBudget.release(value.queuedDataBytes);
            isolateBudget.release(value.queuedDataBytes);
            value.queuedDataBytes = 0;
          },
          closeStream(streamId, reason) {
            const current = streams.get(streamId);
            if (current) current.closed = true;
            streams.delete(streamId);
            closePackets.push({ streamId, reason });
            drain.maybeCloseForRotation();
          },
          sendClose(streamId, reason) {
            closePackets.push({ streamId, reason });
          },
          timeoutCloseReason: 0x47,
          maybeCloseForRotation: () => drain.maybeCloseForRotation(),
          onExpired() {}
        });
      }, 15);

      const setupDeadline = new Promise(resolve => {
        pending.resolveSetupDeadline = () => {
          deadlineResolved = true;
          resolve();
        };
      });
      const writePromise = (async () => {
        writeStarted.resolve();
        try {
          await new Promise((resolve, reject) => {
            pending.controller.signal.addEventListener(
              "abort",
              () => reject(new Error("socket closed by setup deadline")),
              { once: true }
            );
          });
        } finally {
          // The in-flight portion remains reserved until writer.write settles.
          sessionBudget.release(2);
          isolateBudget.release(2);
          writeSettled = true;
          pending.inFlightDataBytes = 0;
        }
      })();
      return Promise.race([writePromise, setupDeadline]).finally(() => {
        if (pending.setupTimer !== undefined) {
          clearTimeout(pending.setupTimer);
          pending.setupTimer = undefined;
        }
        pending.resolveSetupDeadline = undefined;
      });
    },
    onTimeout() {}
  });

  drain = makeDrain({
    connectionQueue: queue,
    pendingConnections,
    streams,
    sessionBudget,
    isolateBudget,
    closePackets,
    websocketCloses
  });

  assert.equal(queue.enqueue(9), true);
  await writeStarted.promise;
  drain.requestSessionRotation("test_budget_reached_during_setup");
  assert.equal(pending.controller.signal.aborted, false);
  assert.equal(pending.setupTimer !== undefined, true);

  await delay(35);
  await tick();

  assert.equal(pending.controller.signal.aborted, true);
  assert.equal(deadlineResolved, true);
  assert.equal(writeSettled, true);
  assert.equal(pendingConnections.size, 0);
  assert.equal(streams.size, 0);
  assert.equal(pending.setupTimer, undefined);
  assert.equal(pending.resolveSetupDeadline, undefined);
  assert.equal(queue.runningCount, 0);
  assert.equal(sessionBudget.used, 0);
  assert.equal(isolateBudget.used, 0);
  assert.deepEqual(closePackets, [{ streamId: 9, reason: 0x47 }]);
  assert.deepEqual(websocketCloses, [{ code: 1012, reason: "Wisp session rotation" }]);
});

test("a post-budget direct-to-SOCKS5 fallback is throttled without a 43rd connect()", () => {
  const budget = createConnectAttemptBudget(42);
  let rotationRequested = false;
  const reasons = [];
  let actualConnectCalls = 0;
  const connectOutbound = createBudgetedOutboundConnect({
    budget,
    isRotationRequested: () => rotationRequested,
    requestSessionRotation(reason) {
      rotationRequested = true;
      reasons.push(reason);
    },
    connect() {
      actualConnectCalls++;
      return { opened: Promise.resolve() };
    }
  });

  for (let attempt = 0; attempt < 41; attempt++) {
    connectOutbound("direct.example.test", 443, "direct");
  }

  // This direct attempt is the 42nd permitted connect(). It starts rotation
  // but is not cancelled, because its owning stream is already connecting.
  connectOutbound("cdn.example.test", 443, "direct");
  assert.equal(actualConnectCalls, 42);
  assert.equal(budget.attempts, 42);
  assert.equal(rotationRequested, true);
  assert.deepEqual(reasons, ["outbound_connect_budget_reached"]);

  // Its direct attempt subsequently fails; createOutboundSocket's SOCKS5
  // fallback reaches this gate and is rejected without another connect().
  assert.throws(
    () => connectOutbound("socks5-upstream.example.test", 7693, "socks5"),
    error => error?.name === "SubrequestBudgetExceededError"
  );
  assert.equal(actualConnectCalls, 42);
  assert.equal(budget.attempts, 42);
  assert.equal(reasons.length, 1);
});
