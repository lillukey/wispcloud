import { isTooManySubrequestsError } from "./subrequest-budget.mjs";

/**
 * Coordinates graceful Wisp-session rotation.
 *
 * The connection queue owns timers for queued entries. Closing it clears those
 * timers and prevents further starts; only entries still marked "queued" are
 * aborted. Entries already marked "connecting" retain their setup deadline and
 * remain in pendingConnections until setup/initial DATA flushing completes.
 *
 * @param {{
 *   connectionQueue: {close: () => void, runningCount: number, queuedCount: number},
 *   pendingConnections: Map<number, any>,
 *   streams: Map<number, any>,
 *   clearPendingSetupDeadline: (pending: any) => void,
 *   discardPendingData: (pending: any) => void,
 *   sendClose: (streamId: number, reason: number) => void,
 *   throttledCloseReason: number,
 *   closeWebSocket: (code: number, reason: string) => void,
 *   onRequested?: (details: {reason: string, activeStreams: number, pendingConnections: number, connectingSockets: number, queuedConnections: number}) => void,
 *   onQueuedRejected?: (details: {streamId: number, bufferedPackets: number, bufferedBytes: number}) => void,
 *   onDrained?: (details: {pendingConnections: number, activeStreams: number}) => void
 * }} options
 */
export function createSessionRotationDrain({
  connectionQueue,
  pendingConnections,
  streams,
  clearPendingSetupDeadline,
  discardPendingData,
  sendClose,
  throttledCloseReason,
  closeWebSocket,
  onRequested = () => {},
  onQueuedRejected = () => {},
  onDrained = () => {}
}) {
  let rotationRequested = false;
  let rotationCloseStarted = false;

  function maybeCloseForRotation() {
    if (
      !rotationRequested ||
      rotationCloseStarted ||
      pendingConnections.size > 0 ||
      streams.size > 0
    ) {
      return false;
    }

    rotationCloseStarted = true;
    onDrained({
      pendingConnections: pendingConnections.size,
      activeStreams: streams.size
    });
    closeWebSocket(1012, "Wisp session rotation");
    return true;
  }

  function requestSessionRotation(reason) {
    if (!rotationRequested) {
      rotationRequested = true;
      const details = {
        reason,
        activeStreams: streams.size,
        pendingConnections: pendingConnections.size,
        connectingSockets: connectionQueue.runningCount,
        queuedConnections: connectionQueue.queuedCount
      };

      // close() synchronously stops admission and clears every queued timer.
      // Running setup promises are not cancelled by BoundedConnectionQueue.
      connectionQueue.close();
      onRequested(details);

      const rotationError = new Error(
        "Wisp session is rotating after its outbound connect budget was reached."
      );
      for (const [streamId, pending] of Array.from(pendingConnections.entries())) {
        if (pending.state !== "queued") continue;

        pendingConnections.delete(streamId);
        clearPendingSetupDeadline(pending);
        const bufferedPackets = pending.queuedData.length;
        const bufferedBytes = pending.queuedDataBytes;
        discardPendingData(pending);
        pending.controller.abort(rotationError);
        sendClose(streamId, throttledCloseReason);
        onQueuedRejected({ streamId, bufferedPackets, bufferedBytes });
      }
    }

    maybeCloseForRotation();
  }

  return {
    requestSessionRotation,
    maybeCloseForRotation,
    isRotationRequested: () => rotationRequested,
    isRotationCloseStarted: () => rotationCloseStarted
  };
}

/**
 * Wrap the Worker connect() primitive with a synchronous per-session budget.
 * The 42nd attempt is allowed, then rotation starts immediately. Since the
 * caller's PendingConnection is already "connecting", it is left to drain.
 *
 * @param {{
 *   budget: {attempts: number, tryConsume: () => boolean, isExhausted: () => boolean},
 *   isRotationRequested: () => boolean,
 *   requestSessionRotation: (reason: string) => void,
 *   connect: (hostname: string, port: number) => any,
 *   onAttempt?: (attempt: {hostname: string, port: number, route: string, attemptNumber: number}) => void
 * }} options
 */
export function createBudgetedOutboundConnect({
  budget,
  isRotationRequested,
  requestSessionRotation,
  connect,
  onAttempt = () => {}
}) {
  return (hostname, port, route) => {
    const createBudgetError = () => {
      const error = new Error("Wisp outbound connect-attempt budget exhausted.");
      error.name = "SubrequestBudgetExceededError";
      return error;
    };

    // Once rotation has started, reject without invoking the rotation callback
    // again. If the counter was exhausted independently, request rotation once.
    if (isRotationRequested()) throw createBudgetError();
    if (!budget.tryConsume()) {
      requestSessionRotation("outbound_connect_budget_exhausted");
      throw createBudgetError();
    }

    const attemptNumber = budget.attempts;
    onAttempt({ hostname, port, route, attemptNumber });

    let socket;
    try {
      socket = connect(hostname, port);
    } catch (error) {
      if (isTooManySubrequestsError(error)) {
        requestSessionRotation("runtime_too_many_subrequests");
      } else if (budget.isExhausted()) {
        requestSessionRotation("outbound_connect_budget_reached");
      }
      throw error;
    }

    if (budget.isExhausted()) {
      requestSessionRotation("outbound_connect_budget_reached");
    }
    return socket;
  };
}

/**
 * Expire one connecting setup at its existing deadline. Any in-flight writer
 * reservation is released by startConnection's writer.write() finally block
 * when aborting/closing the socket rejects that write; queued DATA is released
 * here. Resolving the deadline always releases the queue's running slot.
 *
 * @param {{
 *   streamId: number,
 *   pending: any,
 *   pendingConnections: Map<number, any>,
 *   streams: Map<number, any>,
 *   discardPendingData: (pending: any) => void,
 *   closeStream: (streamId: number, reason: number, notifyClient?: boolean, closeSource?: string) => void,
 *   sendClose: (streamId: number, reason: number) => void,
 *   timeoutCloseReason: number,
 *   maybeCloseForRotation: () => void,
 *   onExpired?: (pending: any) => void
 * }} options
 */
export function expirePendingSetup({
  streamId,
  pending,
  pendingConnections,
  streams,
  discardPendingData,
  closeStream,
  sendClose,
  timeoutCloseReason,
  maybeCloseForRotation,
  onExpired = () => {}
}) {
  if (pendingConnections.get(streamId) === pending) {
    const entry = streams.get(streamId);
    pendingConnections.delete(streamId);
    pending.controller.abort(new Error("Outbound connection setup timed out."));
    discardPendingData(pending);

    if (entry && !entry.closed) {
      closeStream(streamId, timeoutCloseReason, true, "connection_setup_timeout");
    } else {
      sendClose(streamId, timeoutCloseReason);
    }
    onExpired(pending);
  }

  const resolve = pending.resolveSetupDeadline;
  pending.resolveSetupDeadline = undefined;
  resolve?.();
  maybeCloseForRotation();
}
