/**
 * A small FIFO gate for outbound connection setup.
 *
 * It bounds simultaneous socket setup attempts separately from the number of
 * streams admitted by the Wisp session. Queued items have individual expiry
 * timers and can be removed without ever invoking the start callback.
 */
export class BoundedConnectionQueue {
  constructor({ maxRunning, maxQueued, timeoutMs, start, onTimeout, onStartError = () => {} }) {
    if (!Number.isInteger(maxRunning) || maxRunning < 1) {
      throw new TypeError("maxRunning must be a positive integer.");
    }
    if (!Number.isInteger(maxQueued) || maxQueued < 0) {
      throw new TypeError("maxQueued must be a non-negative integer.");
    }
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new TypeError("timeoutMs must be positive.");
    }
    if (typeof start !== "function" || typeof onTimeout !== "function") {
      throw new TypeError("start and onTimeout callbacks are required.");
    }

    this.maxRunning = maxRunning;
    this.maxQueued = maxQueued;
    this.timeoutMs = timeoutMs;
    this.start = start;
    this.onTimeout = onTimeout;
    this.onStartError = onStartError;
    this.queue = [];
    this.running = 0;
    this.closed = false;
  }

  get queuedCount() {
    return this.queue.length;
  }

  get runningCount() {
    return this.running;
  }

  enqueue(value) {
    if (this.closed) return false;
    if (this.running >= this.maxRunning && this.queue.length >= this.maxQueued) {
      return false;
    }

    const item = { value, timer: null };
    item.timer = setTimeout(() => this.expire(item), this.timeoutMs);
    this.queue.push(item);
    this.pump();
    return true;
  }

  /** Remove a waiting item. Returns false once its setup has started. */
  cancel(value) {
    const index = this.queue.findIndex(item => item.value === value);
    if (index === -1) return false;

    const [item] = this.queue.splice(index, 1);
    clearTimeout(item.timer);
    return true;
  }

  /** Stop admitting work and discard all waiting items. Running work is aborted by its owner. */
  close() {
    if (this.closed) return;
    this.closed = true;
    for (const item of this.queue) clearTimeout(item.timer);
    this.queue.length = 0;
  }

  expire(item) {
    const index = this.queue.indexOf(item);
    if (index === -1 || this.closed) return;

    this.queue.splice(index, 1);
    try {
      this.onTimeout(item.value);
    } finally {
      this.pump();
    }
  }

  pump() {
    while (!this.closed && this.running < this.maxRunning && this.queue.length > 0) {
      const item = this.queue.shift();
      clearTimeout(item.timer);
      this.running++;

      let operation;
      try {
        // Invoke synchronously so the owner can mark the item as connecting
        // before another WebSocket message (such as CLOSE) is dispatched.
        operation = this.start(item.value);
      } catch (error) {
        // A synchronous start failure still owns exactly one running slot.
        // Release it before notifying the owner, then continue FIFO draining.
        this.running--;
        try {
          this.onStartError(item.value, error);
        } catch {
          // A reporting/cleanup callback must not stall the queue.
        }
        continue;
      }

      Promise.resolve(operation)
        .catch(() => {})
        .finally(() => {
          this.running--;
          this.pump();
        });
    }
  }
}

/** Count active and pending stream IDs as a union, not as two totals. */
export function countUniqueStreamIds(activeIds, pendingIds) {
  const unique = new Set(activeIds);
  for (const id of pendingIds) unique.add(id);
  return unique.size;
}

/** A hard byte ceiling for buffered data, shared by its owner(s). */
export class BoundedByteBudget {
  constructor(limit) {
    if (!Number.isSafeInteger(limit) || limit < 0) {
      throw new TypeError("limit must be a non-negative safe integer.");
    }
    this.limit = limit;
    this.used = 0;
  }

  tryReserve(bytes) {
    if (!Number.isSafeInteger(bytes) || bytes < 0) {
      throw new TypeError("bytes must be a non-negative safe integer.");
    }
    if (bytes > this.limit - this.used) return false;
    this.used += bytes;
    return true;
  }

  release(bytes) {
    if (!Number.isSafeInteger(bytes) || bytes < 0) {
      throw new TypeError("bytes must be a non-negative safe integer.");
    }
    if (bytes > this.used) {
      throw new RangeError("Cannot release more bytes than are reserved.");
    }
    this.used -= bytes;
  }
}
