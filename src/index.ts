import { connect } from "cloudflare:sockets"; 
import { BoundedByteBudget, BoundedConnectionQueue, countUniqueStreamIds } from "./connection-queue.mjs";
import {
  MAX_OUTBOUND_CONNECT_ATTEMPTS_PER_SESSION,
  createConnectAttemptBudget,
  isSubrequestBudgetExceededError,
  isTooManySubrequestsError,
  parseSocks5FirstDomains,
  shouldUseSocks5First
} from "./subrequest-budget.mjs";

interface OutboundConnection {
  socket: Socket;
  readable: ReadableStream<Uint8Array>;
  route: "direct" | "socks5";
}

interface DiagnosticContext {
  sessionId: string;
  streamId?: number;
  rayId?: string;
}

type LogLevel = "info" | "warn" | "error";

function logEvent(
  level: LogLevel,
  context: DiagnosticContext,
  event: string,
  message: string,
  details: Record<string, unknown> = {}
): void {
  console[level]({ ...details, ...context, event, message });
}

const CLOSE_REASON = {
  UNKNOWN: 0x01,
  VOLUNTARY: 0x02,
  NETWORK_ERROR: 0x03,
  INCOMPATIBLE_EXTENSIONS: 0x04,
  INVALID_INFO: 0x41,
  UNREACHABLE_HOST: 0x42,
  NO_RESPONSE: 0x43,
  CONNECTION_REFUSED: 0x44,
  TRANSFER_TIMEOUT: 0x47,
  HOST_BLOCKED: 0x48,
  CONNECTION_THROTTLED: 0x49
} as const;

function describeCloseReason(reason: number): string {
  switch (reason) {
    case CLOSE_REASON.UNKNOWN: return "unknown";
    case CLOSE_REASON.VOLUNTARY: return "voluntary";
    case CLOSE_REASON.NETWORK_ERROR: return "network_error";
    case CLOSE_REASON.INCOMPATIBLE_EXTENSIONS: return "incompatible_extensions";
    case CLOSE_REASON.INVALID_INFO: return "invalid_info";
    case CLOSE_REASON.UNREACHABLE_HOST: return "unreachable_host";
    case CLOSE_REASON.NO_RESPONSE: return "no_response";
    case CLOSE_REASON.CONNECTION_REFUSED: return "connection_refused";
    case CLOSE_REASON.TRANSFER_TIMEOUT: return "transfer_timeout";
    case CLOSE_REASON.HOST_BLOCKED: return "host_blocked";
    case CLOSE_REASON.CONNECTION_THROTTLED: return "connection_throttled";
    default: return "unrecognized";
  }
}

interface PendingConnection {
  controller: AbortController;
  hostname: string;
  port: number;
  queuedData: Uint8Array[];
  queuedDataBytes: number;
  inFlightDataBytes: number;
  firstQueuedDataLogged: boolean;
  startedAt: number;
  state: "queued" | "connecting";
  connectStartedAt?: number;
  setupTimer?: ReturnType<typeof setTimeout>;
  resolveSetupDeadline?: () => void;
}

interface StreamEntry {
  writer: WritableStreamDefaultWriter<Uint8Array>;
  socket: Socket;
  readable: ReadableStream<Uint8Array>;
  hostname: string;
  port: number;
  route: "direct" | "socks5";
  startedAt: number;
  connectStartedAt: number;
  connectedAt: number;
  clientToDestinationBytes: number;
  destinationToClientBytes: number;
  firstClientDataLogged: boolean;
  firstDestinationDataLogged: boolean;
  firstClientDataAt?: number;
  firstDestinationDataAt?: number;
  closed: boolean;
}

const PKT_CONNECT = 0x01;
const PKT_DATA = 0x02;
const PKT_CONTINUE = 0x03;
const PKT_CLOSE = 0x04;
const PKT_INFO = 0x05;

const BUILD_ID = "2026-12-20-wisp-subrequest-rotation-v1";

const STREAM_TCP = 0x01;
// Wisp v1 clients may send up to BUFFER_SIZE DATA packets immediately after
// CONNECT, before the outbound socket is ready. Buffer that initial window.
const BUFFER_SIZE = 128;
const MAX_PENDING_DATA_BYTES = 1024 * 1024;

// Required SOCKS5 upstream bindings. The port defaults to 1080.
const DEFAULT_UPSTREAM_PORT = 1080;


interface Env {
  UPSTREAM_HOST?: string;
  UPSTREAM_PORT?: string | number;
  UPSTREAM_USER?: string;
  UPSTREAM_PASS?: string;
  SOCKS5_FIRST_DOMAINS?: string;
  ALLOWED_ORIGINS?: string;
}

const DEFAULT_ALLOWED_ORIGINS = [
  "https://lillukey.github.io",
  "https://streamjet.lucas0li0825.workers.dev"
];

function isAllowedOrigin(request: Request, env: Env): boolean {
  const origin = request.headers.get("Origin");
  if (!origin) return false;

  const configuredOrigins = String(env.ALLOWED_ORIGINS ?? "")
    .split(",")
    .map(value => value.trim())
    .filter(Boolean);
  const allowedOrigins = configuredOrigins.length > 0
    ? configuredOrigins
    : DEFAULT_ALLOWED_ORIGINS;

  return allowedOrigins.includes(origin);
}

interface SocksReadBuffer {
  remaining: Uint8Array;
}

/**
 * Read exactly length bytes from a stream. If a read returns more bytes than
 * requested, retain the excess for the application stream after negotiation.
 */
async function readExact(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  state: SocksReadBuffer,
  length: number
): Promise<Uint8Array> {
  const result = new Uint8Array(length);
  let offset = 0;

  while (offset < length) {
    if (state.remaining.byteLength > 0) {
      const count = Math.min(length - offset, state.remaining.byteLength);
      result.set(state.remaining.subarray(0, count), offset);
      state.remaining = state.remaining.subarray(count);
      offset += count;
      continue;
    }

    const { done, value } = await reader.read();
    if (done || !value) {
      throw new Error("SOCKS5 upstream closed during negotiation.");
    }

    const count = Math.min(length - offset, value.byteLength);
    result.set(value.subarray(0, count), offset);
    offset += count;

    if (count < value.byteLength) {
      state.remaining = value.subarray(count);
    }
  }

  return result;
}

/**
 * Complete a SOCKS5 CONNECT handshake (RFC 1928), optionally using
 * username/password authentication (RFC 1929).
 */
async function negotiateSocks5(
  socket: Socket,
  hostname: string,
  port: number,
  env: Env,
  diagnostic: DiagnosticContext
): Promise<OutboundConnection> {
  const reader = socket.readable.getReader();
  const writer = socket.writable.getWriter();
  const readState: SocksReadBuffer = { remaining: new Uint8Array(0) };
  let handshakeComplete = false;

  try {
    const username = env.UPSTREAM_USER;
    const hasUsername = username !== undefined;
    const encoder = new TextEncoder();

    let userBytes = new Uint8Array(0);
    let passBytes = new Uint8Array(0);

    if (hasUsername) {
      userBytes = encoder.encode(username);
      passBytes = encoder.encode(env.UPSTREAM_PASS ?? "");
      if (
        userBytes.byteLength < 1 || userBytes.byteLength > 255 ||
        passBytes.byteLength < 1 || passBytes.byteLength > 255
      ) {
        throw new Error("SOCKS5 username and password must each encode to 1–255 bytes.");
      }
    }

    // Offer no-auth and, when credentials are configured, RFC 1929 auth.
    await writer.write(
      hasUsername
        ? new Uint8Array([0x05, 0x02, 0x00, 0x02])
        : new Uint8Array([0x05, 0x01, 0x00])
    );

    const methodReply = await readExact(reader, readState, 2);
    if (methodReply[0] !== 0x05 || methodReply[1] === 0xff) {
      throw new Error("SOCKS5 upstream rejected the offered authentication methods.");
    }

    if (methodReply[1] === 0x02) {
      if (!hasUsername) {
        throw new Error("SOCKS5 upstream requires credentials, but none were configured.");
      }

      const authFrame = new Uint8Array(3 + userBytes.byteLength + passBytes.byteLength);
      let offset = 0;
      authFrame[offset++] = 0x01;
      authFrame[offset++] = userBytes.byteLength;
      authFrame.set(userBytes, offset);
      offset += userBytes.byteLength;
      authFrame[offset++] = passBytes.byteLength;
      authFrame.set(passBytes, offset);
      await writer.write(authFrame);

      const authReply = await readExact(reader, readState, 2);
      if (authReply[0] !== 0x01 || authReply[1] !== 0x00) {
        throw new Error("SOCKS5 username/password authentication failed.");
      }
    } else if (methodReply[1] !== 0x00) {
      throw new Error(`SOCKS5 upstream selected unsupported method 0x${methodReply[1].toString(16)}.`);
    }

    // Use SOCKS5's native address types for IP literals. Sending an IP as a
    // domain (ATYP=0x03) can make the upstream perform an unnecessary DNS lookup.
    const ipv4 = parseIPv4(hostname);
    const ipv6 = ipv4 === null ? parseIPv6(hostname) : null;
    let connectFrame: Uint8Array;

    if (ipv4 !== null) {
      connectFrame = new Uint8Array(10);
      connectFrame.set([0x05, 0x01, 0x00, 0x01], 0);
      connectFrame[4] = (ipv4 >>> 24) & 0xff;
      connectFrame[5] = (ipv4 >>> 16) & 0xff;
      connectFrame[6] = (ipv4 >>> 8) & 0xff;
      connectFrame[7] = ipv4 & 0xff;
      connectFrame[8] = (port >> 8) & 0xff;
      connectFrame[9] = port & 0xff;
    } else if (ipv6 !== null) {
      connectFrame = new Uint8Array(22);
      connectFrame.set([0x05, 0x01, 0x00, 0x04], 0);
      for (let i = 0; i < 16; i++) {
        connectFrame[4 + i] = Number((ipv6 >> BigInt((15 - i) * 8)) & 0xffn);
      }
      connectFrame[20] = (port >> 8) & 0xff;
      connectFrame[21] = port & 0xff;
    } else {
      const hostBytes = encoder.encode(hostname);
      if (hostBytes.byteLength < 1 || hostBytes.byteLength > 255) {
        throw new Error("SOCKS5 destination hostname must encode to 1–255 bytes.");
      }
      connectFrame = new Uint8Array(7 + hostBytes.byteLength);
      connectFrame.set([0x05, 0x01, 0x00, 0x03, hostBytes.byteLength], 0);
      connectFrame.set(hostBytes, 5);
      connectFrame[5 + hostBytes.byteLength] = (port >> 8) & 0xff;
      connectFrame[6 + hostBytes.byteLength] = port & 0xff;
    }
    await writer.write(connectFrame);

    // Read only the fixed reply header, then exactly the address and port
    // bytes indicated by ATYP. readExact preserves any subsequent payload.
    const replyHeader = await readExact(reader, readState, 4);
    if (replyHeader[0] !== 0x05) {
      throw new Error("SOCKS5 upstream returned an invalid reply version.");
    }
    if (replyHeader[1] !== 0x00) {
      throw new Error(`SOCKS5 CONNECT failed with reply code 0x${replyHeader[1].toString(16)}.`);
    }

    switch (replyHeader[3]) {
      case 0x01:
        await readExact(reader, readState, 6); // IPv4 address + bound port
        break;
      case 0x03: {
        const domainLength = await readExact(reader, readState, 1);
        await readExact(reader, readState, domainLength[0] + 2);
        break;
      }
      case 0x04:
        await readExact(reader, readState, 18); // IPv6 address + bound port
        break;
      default:
        throw new Error("SOCKS5 upstream returned an unknown address type.");
    }

    logEvent("info", diagnostic, "socks5_connect_accepted",
      "[WispCloud] SOCKS5 CONNECT accepted.", {
        destinationHost: hostname,
        destinationPort: port,
        replyCode: replyHeader[1]
      });
    handshakeComplete = true;
  } finally {
    // Release both stream locks before the socket is handed to Wisp piping.
    try { reader.releaseLock(); } catch {}
    try { writer.releaseLock(); } catch {}
    if (!handshakeComplete) {
      try { await socket.close(); } catch {}
    }
  }

  // Keep the native Socket untouched. If a read consumed application bytes
  // after the SOCKS5 reply, expose them through a separate readable stream.
  let readable: ReadableStream<Uint8Array> = socket.readable;
  if (readState.remaining.byteLength > 0) {
    const buffered = readState.remaining;
    const originalReadable = socket.readable;
    let sourceReader: ReadableStreamDefaultReader<Uint8Array> | undefined;
    let replayBuffered = true;

    readable = new ReadableStream<Uint8Array>({
      start() {
        sourceReader = originalReadable.getReader();
      },
      async pull(controller) {
        if (replayBuffered) {
          replayBuffered = false;
          controller.enqueue(buffered);
          return;
        }

        try {
          const { done, value } = await sourceReader!.read();
          if (done) {
            controller.close();
            try { sourceReader?.releaseLock(); } catch {}
          } else if (value) {
            controller.enqueue(value);
          }
        } catch (error) {
          controller.error(error);
          try { sourceReader?.releaseLock(); } catch {}
        }
      },
      async cancel(reason) {
        try { await sourceReader?.cancel(reason); } finally {
          try { sourceReader?.releaseLock(); } catch {}
        }
      }
    });
  }

  return { socket, readable, route: "socks5" };
}

// Keep both attempts inside the unchanged 15-second stream setup deadline.
const DIRECT_TCP_CONNECT_TIMEOUT_MS = 2_500;
const SOCKS5_CONNECT_TIMEOUT_MS = 10_000;
function createAttemptSignal(parent: AbortSignal | undefined, timeoutMs: number): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  return parent ? AbortSignal.any([parent, timeoutSignal]) : timeoutSignal;
}

type OutboundConnect = (hostname: string, port: number, route: "direct" | "socks5") => Socket;

function parseIPv4(value: string): number | null {
  const octets = value.split(".");
  if (octets.length !== 4) return null;

  let result = 0;
  for (const octet of octets) {
    if (!/^\d{1,3}$/.test(octet)) return null;
    const parsed = Number(octet);
    if (parsed < 0 || parsed > 255) return null;
    result = (result * 256) + parsed;
  }

  return result >>> 0;
}

function parseIPv6(value: string): bigint | null {
  let address = value.toLowerCase().replace(/^\[|\]$/g, "");
  if (!address || address.includes("%")) return null;

  // Convert an embedded dotted-quad suffix into its two hexadecimal groups.
  if (address.includes(".")) {
    const lastColon = address.lastIndexOf(":");
    if (lastColon < 0) return null;
    const ipv4 = parseIPv4(address.slice(lastColon + 1));
    if (ipv4 === null) return null;
    const high = ((ipv4 >>> 16) & 0xffff).toString(16);
    const low = (ipv4 & 0xffff).toString(16);
    address = address.slice(0, lastColon + 1) + high + ":" + low;
  }

  const compressionIndex = address.indexOf("::");
  if (
    compressionIndex !== -1 &&
    address.indexOf("::", compressionIndex + 2) !== -1
  ) {
    return null;
  }

  let groups: string[];
  if (compressionIndex === -1) {
    groups = address.split(":");
    if (groups.length !== 8) return null;
  } else {
    const left = address.slice(0, compressionIndex).split(":").filter(Boolean);
    const right = address.slice(compressionIndex + 2).split(":").filter(Boolean);
    const zeroGroups = 8 - left.length - right.length;
    if (zeroGroups < 1) return null;
    groups = [
      ...left,
      ...Array.from({ length: zeroGroups }, () => "0"),
      ...right
    ];
  }

  if (
    groups.length !== 8 ||
    groups.some(group => !/^[0-9a-f]{1,4}$/.test(group))
  ) {
    return null;
  }

  return groups.reduce(
    (result, group) => (result << 16n) | BigInt(`0x${group}`),
    0n
  );
}

function redactNetworkTargets(value: string): string {
  return value.replace(
    /\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b/gi,
    "[host]"
  );
}
function describeConnectionError(error: unknown, depth = 0): Record<string, unknown> {
  if (depth > 4) return { message: "Cause chain truncated." };
  if (error instanceof Error) {
    const detail = error as Error & { code?: unknown; cause?: unknown };
    return {
      name: detail.name,
      message: redactNetworkTargets(detail.message),
      ...(detail.code !== undefined ? { code: detail.code } : {}),
      ...(detail.cause !== undefined
        ? { cause: describeConnectionError(detail.cause, depth + 1) }
        : {})
    };
  }
  return { message: redactNetworkTargets(String(error)) };
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw signal.reason ?? new DOMException("The operation was aborted.", "AbortError");
  }
}

async function connectDirect(
  hostname: string,
  port: number,
  signal: AbortSignal | undefined,
  connectOutbound: OutboundConnect
): Promise<OutboundConnection> {
  let socket: Socket | undefined;
  const closeOnAbort = () => {
    if (socket) void socket.close().catch(() => {});
  };

  signal?.addEventListener("abort", closeOnAbort, { once: true });
  try {
    throwIfAborted(signal);
    socket = connectOutbound(hostname, port, "direct");
    throwIfAborted(signal);
    await socket.opened;
    throwIfAborted(signal);
    return { socket, readable: socket.readable, route: "direct" };
  } catch (error) {
    try { await socket?.close(); } catch {}
    throw error;
  } finally {
    signal?.removeEventListener("abort", closeOnAbort);
  }
}

async function connectViaSocks5(
  hostname: string,
  port: number,
  env: Env,
  diagnostic: DiagnosticContext,
  signal: AbortSignal | undefined,
  connectOutbound: OutboundConnect
): Promise<OutboundConnection> {
  const upstreamHost = String(env.UPSTREAM_HOST ?? "").trim();
  if (!upstreamHost) {
    throw new Error("UPSTREAM_HOST is required for SOCKS5 routing.");
  }

  const rawUpstreamPort = env.UPSTREAM_PORT;
  const upstreamPort =
    rawUpstreamPort === undefined || String(rawUpstreamPort).trim() === ""
      ? DEFAULT_UPSTREAM_PORT
      : Number(rawUpstreamPort);

  if (!Number.isInteger(upstreamPort) || upstreamPort < 1 || upstreamPort > 65535) {
    throw new Error("UPSTREAM_PORT must be an integer between 1 and 65535.");
  }

  let upstreamSocket: Socket | undefined;
  const closeOnAbort = () => {
    if (upstreamSocket) void upstreamSocket.close().catch(() => {});
  };

  signal?.addEventListener("abort", closeOnAbort, { once: true });
  try {
    throwIfAborted(signal);
    upstreamSocket = connectOutbound(upstreamHost, upstreamPort, "socks5");
    throwIfAborted(signal);
    await upstreamSocket.opened;
    throwIfAborted(signal);
    const outbound = await negotiateSocks5(upstreamSocket, hostname, port, env, diagnostic);
    throwIfAborted(signal);
    return outbound;
  } catch (error) {
    try { await upstreamSocket?.close(); } catch {}
    throw new Error(
      `SOCKS5 upstream ${upstreamHost}:${upstreamPort} failed while connecting to ${hostname}:${port}.`,
      { cause: error }
    );
  } finally {
    signal?.removeEventListener("abort", closeOnAbort);
  }
}

/**
 * Try a direct Worker TCP connection first. If it fails, use the configured
 * SOCKS5 upstream. No DNS classification or destination-IP lookup is used.
 */
async function createOutboundSocket(
  hostname: string,
  port: number,
  env: Env,
  diagnostic: DiagnosticContext,
  connectOutbound: OutboundConnect,
  socks5FirstDomains: string[],
  signal?: AbortSignal
): Promise<OutboundConnection> {
  if (shouldUseSocks5First(hostname, socks5FirstDomains)) {
    logEvent("info", diagnostic, "socks5_first_route_selected",
      "[WispCloud] Destination matched SOCKS5-first domain routing.", {
        destinationHost: hostname,
        destinationPort: port,
        configuredSuffixMatch: true
      });
    try {
      const outbound = await connectViaSocks5(
        hostname, port, env, diagnostic,
        createAttemptSignal(signal, SOCKS5_CONNECT_TIMEOUT_MS),
        connectOutbound
      );
      logEvent("info", diagnostic, "socks5_first_connected",
        "[WispCloud] SOCKS5-first connection established.", {
          destinationHost: hostname,
          destinationPort: port
        });
      return outbound;
    } catch (error) {
      logEvent("error", diagnostic, "socks5_first_connect_failed",
        "[WispCloud] SOCKS5-first connection failed without attempting direct TCP.", {
          destinationHost: hostname,
          destinationPort: port,
          error: describeConnectionError(error)
        });
      throw error;
    }
  }

  let directError: unknown;

  try {
    const outbound = await connectDirect(
      hostname, port,
      createAttemptSignal(signal, DIRECT_TCP_CONNECT_TIMEOUT_MS),
      connectOutbound
    );
    logEvent("info", diagnostic, "direct_tcp_connected",
      "[WispCloud] Direct TCP connection established.", {
        destinationHost: hostname,
        destinationPort: port
      });
    return outbound;
  } catch (error) {
    directError = error;
  }

  if (isTooManySubrequestsError(directError) || isSubrequestBudgetExceededError(directError)) {
    throw directError;
  }
  if (signal?.aborted) throw directError;

  logEvent("warn", diagnostic, "direct_tcp_failed_socks5_fallback_started",
    "[WispCloud] Direct TCP failed; attempting SOCKS5 fallback.", {
      destinationHost: hostname,
      destinationPort: port,
      error: describeConnectionError(directError)
    });

  try {
    const outbound = await connectViaSocks5(
      hostname, port, env, diagnostic,
      createAttemptSignal(signal, SOCKS5_CONNECT_TIMEOUT_MS),
      connectOutbound
    );
    logEvent("info", diagnostic, "socks5_fallback_connected",
      "[WispCloud] SOCKS5 fallback connected successfully.", {
        destinationHost: hostname,
        destinationPort: port,
        upstreamConfigured: Boolean(String(env.UPSTREAM_HOST ?? "").trim()),
        upstreamPort: String(env.UPSTREAM_PORT ?? DEFAULT_UPSTREAM_PORT)
      });
    return outbound;
  } catch (fallbackError) {
    if (isTooManySubrequestsError(fallbackError) || isSubrequestBudgetExceededError(fallbackError)) {
      throw fallbackError;
    }
    if (signal?.aborted) throw fallbackError;
    logEvent("error", diagnostic, "direct_and_socks5_failed",
      "[WispCloud] Both direct TCP and SOCKS5 failed.", {
        destinationHost: hostname,
        destinationPort: port,
        directError: describeConnectionError(directError),
        socks5Error: describeConnectionError(fallbackError),
        upstreamConfigured: Boolean(String(env.UPSTREAM_HOST ?? "").trim()),
        upstreamPort: String(env.UPSTREAM_PORT ?? DEFAULT_UPSTREAM_PORT)
      });
    throw new Error("Direct TCP and SOCKS5 connections both failed.", {
      cause: fallbackError
    });
  }
}
// Cloudflare permits up to six simultaneous outbound connection attempts per
// invocation. Keep this cap aligned so attempts do not pile up behind the
// platform limit.
const MAX_CONNECTING_SOCKETS = 6;
const MAX_QUEUED_CONNECTIONS = 64;
const CONNECT_QUEUE_TIMEOUT_MS = 30_000;
const CONNECTION_SETUP_TIMEOUT_MS = 15_000;
const MAX_PENDING_DATA_BYTES_PER_SESSION = 8 * 1024 * 1024;
const MAX_PENDING_DATA_BYTES_PER_ISOLATE = 16 * 1024 * 1024;

// This is an isolate-local resource budget only; it is not used for routing
// or correctness. It prevents concurrent WebSocket sessions sharing an
// isolate from each independently consuming their full per-session allowance.
const pendingDataBudgetPerIsolate = new BoundedByteBudget(
  MAX_PENDING_DATA_BYTES_PER_ISOLATE
);
const MAX_ACTIVE_STREAMS_PER_CLIENT = 128;

function makeContinuePacket(streamId: number, remaining: number): Uint8Array {
  const buf = new ArrayBuffer(9);
  const view = new DataView(buf);
  view.setUint8(0, PKT_CONTINUE);
  view.setUint32(1, streamId, true);
  view.setUint32(5, remaining, true);
  return new Uint8Array(buf);
}

function makeClosePacket(streamId: number, reason: number): Uint8Array {
  const buf = new ArrayBuffer(6);
  const view = new DataView(buf);
  view.setUint8(0, PKT_CLOSE);
  view.setUint32(1, streamId, true);
  view.setUint8(5, reason);
  return new Uint8Array(buf);
}

function makeDataPacket(streamId: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(5 + payload.byteLength);
  const view = new DataView(out.buffer);
  view.setUint8(0, PKT_DATA);
  view.setUint32(1, streamId, true);
  out.set(payload, 5);
  return out;
}

export default {
  async fetch(
    request: Request,
    env: Env
  ): Promise<Response> {
    const sessionId = crypto.randomUUID();
    const sessionContext: DiagnosticContext = {
      sessionId,
      rayId: request.headers.get("cf-ray") ?? undefined
    };

    const requestPath = new URL(request.url).pathname;
    if (request.method === "GET" && requestPath === "/healthz") {
      return Response.json({
        ok: true,
        service: "wispcloud",
        buildId: BUILD_ID
      }, {
        headers: { "Cache-Control": "no-store" }
      });
    }

    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      logEvent("warn", sessionContext, "websocket_upgrade_rejected",
        "[WispCloud] Request did not include a WebSocket upgrade.", {
          method: request.method
        });
      return new Response("Wisp Worker Backup Ready", { status: 200 });
    }

    // Browsers always send Origin for WebSocket handshakes. Reject unknown
    // origins to reduce cross-site WebSocket hijacking and drive-by use.
    if (!isAllowedOrigin(request, env)) {
      logEvent("warn", sessionContext, "websocket_origin_rejected",
        "[WispCloud] WebSocket origin was not allowed.", {
          origin: request.headers.get("Origin")
        });
      return new Response("WebSocket origin is not allowed.", { status: 403 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    // Workers on compatibility dates >= 2026-03-17 deliver incoming
    // binary WebSocket frames as Blob by default. Wisp parses ArrayBuffer.
    // Set this before accept() so every Wisp packet reaches the parser.
    server.binaryType = "arraybuffer";
    server.accept();

    logEvent("info", sessionContext, "wisp_session_opened",
      "[WispCloud] Wisp WebSocket session opened.", {
        origin: request.headers.get("Origin"),
        maxConnectingSockets: MAX_CONNECTING_SOCKETS,
        maxActiveStreamsPerClient: MAX_ACTIVE_STREAMS_PER_CLIENT
      });

    const streams = new Map<number, StreamEntry>();
    const pendingConnections = new Map<number, PendingConnection>();
    const outboundConnectBudget = createConnectAttemptBudget(MAX_OUTBOUND_CONNECT_ATTEMPTS_PER_SESSION);
    const socks5FirstDomains = parseSocks5FirstDomains(env.SOCKS5_FIRST_DOMAINS);
    let rotationRequested = false;
    let rotationCloseStarted = false;
    const decoder = new TextDecoder();
    const pendingDataBudgetPerSession = new BoundedByteBudget(
      MAX_PENDING_DATA_BYTES_PER_SESSION
    );

    const reservePendingData = (bytes: number): boolean => {
      if (!pendingDataBudgetPerSession.tryReserve(bytes)) return false;
      if (!pendingDataBudgetPerIsolate.tryReserve(bytes)) {
        pendingDataBudgetPerSession.release(bytes);
        return false;
      }
      return true;
    };

    const releasePendingData = (bytes: number): void => {
      pendingDataBudgetPerSession.release(bytes);
      pendingDataBudgetPerIsolate.release(bytes);
    };

    const discardPendingData = (pending: PendingConnection): void => {
      pending.queuedData.length = 0;
      releasePendingData(pending.queuedDataBytes);
      pending.queuedDataBytes = 0;
    };

    const clearPendingSetupDeadline = (pending: PendingConnection): void => {
      if (pending.setupTimer !== undefined) {
        clearTimeout(pending.setupTimer);
        pending.setupTimer = undefined;
      }
      const resolve = pending.resolveSetupDeadline;
      pending.resolveSetupDeadline = undefined;
      resolve?.();
    };

    server.send(makeContinuePacket(0, BUFFER_SIZE));

    const sendClose = (streamId: number, reason: number) => {
      try {
        if (server.readyState === WebSocket.OPEN) {
          server.send(makeClosePacket(streamId, reason));
        }
      } catch {}
    };

    const closeStream = (
      streamId: number,
      reason = CLOSE_REASON.UNKNOWN,
      notifyClient = true,
      closeSource = "local"
    ) => {
      const entry = streams.get(streamId);
      if (!entry || entry.closed) return;

      entry.closed = true;
      streams.delete(streamId);

      const closedAt = Date.now();
      logEvent("info", { ...sessionContext, streamId }, "wisp_stream_closed",
        "[WispCloud] Stream closed.", {
          destinationHost: entry.hostname,
          destinationPort: entry.port,
          route: entry.route,
          closeReason: reason,
          closeReasonLabel: describeCloseReason(reason),
          closeSource,
          durationMs: closedAt - entry.startedAt,
          queueWaitMs: entry.connectStartedAt - entry.startedAt,
          outboundConnectMs: entry.connectedAt - entry.connectStartedAt,
          clientToDestinationBytes: entry.clientToDestinationBytes,
          destinationToClientBytes: entry.destinationToClientBytes,
          firstClientPayloadMs: entry.firstClientDataAt === undefined
            ? null : entry.firstClientDataAt - entry.startedAt,
          firstDestinationResponseMs: entry.firstDestinationDataAt === undefined
            ? null : entry.firstDestinationDataAt - entry.startedAt,
          notifyClient
        });

      // Force-close both directions without waiting for a graceful flush.
      try { void entry.writer.abort().catch(() => {}); } catch {}
      try { void entry.socket.close().catch(() => {}); } catch {}

      if (notifyClient) sendClose(streamId, reason);
      maybeCloseForRotation();
    };

    async function startConnection(
      streamId: number,
      pendingConnection: PendingConnection
    ): Promise<void> {
      const streamContext: DiagnosticContext = { ...sessionContext, streamId };
      const hostname = pendingConnection.hostname;
      const port = pendingConnection.port;
      const connectionController = pendingConnection.controller;
      let socket: Socket | undefined;
      let entry: StreamEntry | undefined;

      try {
          // Direct TCP is attempted first; SOCKS5 is used if direct TCP fails.
          const outbound = await createOutboundSocket(
            hostname,
            port,
            env,
            streamContext,
            connectOutbound,
            socks5FirstDomains,
            connectionController.signal
          );
          // Keep the setup slot until initial DATA is flushed so handoff only
          // occurs after the stream is usable. Separate per-session and isolate
          // byte budgets bound queued and in-flight payload memory.
          socket = outbound.socket;
          throwIfAborted(connectionController.signal);

          const writer = socket.writable.getWriter();
          entry = {
            writer,
            socket,
            readable: outbound.readable,
            hostname,
            port,
            route: outbound.route,
            startedAt: pendingConnection.startedAt,
            connectStartedAt: pendingConnection.connectStartedAt ?? pendingConnection.startedAt,
            connectedAt: Date.now(),
            clientToDestinationBytes: 0,
            destinationToClientBytes: 0,
            firstClientDataLogged: false,
            firstDestinationDataLogged: false,
            closed: false
          };
          streams.set(streamId, entry);

          // connect() can return before the TCP handshake completes.
          // Await opened so asynchronous destination/runtime errors are caught.
          await socket.opened;

          // Wisp v1 permits the client to send DATA immediately after CONNECT.
          // Those packets arrive while this async message handler is awaiting
          // the outbound connection, so the DATA handler queues them in
          // pendingConnection. Flush that queue before granting more credits.
          if (
            entry.closed ||
            streams.get(streamId) !== entry ||
            connectionController.signal.aborted
          ) return;

          let flushedPackets = 0;
          while (pendingConnection.queuedData.length > 0) {
            const payload = pendingConnection.queuedData.shift()!;
            pendingConnection.queuedDataBytes -= payload.byteLength;
            pendingConnection.inFlightDataBytes += payload.byteLength;
            try {
              // Keep in-flight bytes reserved until the socket write settles.
              // Cancellation may discard the remaining queue, but must not
              // free accounting for a chunk still retained by a pending write.
              await writer.write(payload);
            } finally {
              pendingConnection.inFlightDataBytes -= payload.byteLength;
              releasePendingData(payload.byteLength);
            }
            if (
              pendingConnections.get(streamId) !== pendingConnection ||
              connectionController.signal.aborted
            ) return;
            entry.clientToDestinationBytes += payload.byteLength;
            flushedPackets++;

            if (!entry.firstClientDataLogged && payload.byteLength > 0) {
              entry.firstClientDataLogged = true;
              entry.firstClientDataAt = Date.now();
              logEvent("info", streamContext, "first_client_payload_forwarded",
                "[WispCloud] First client payload forwarded to destination.", {
                  destinationHost: entry.hostname,
                  destinationPort: entry.port,
                  route: entry.route,
                  bytes: payload.byteLength,
                  elapsedMs: entry.firstClientDataAt - entry.startedAt,
                  bufferedDuringConnect: true
                });
            }

            if (
              entry.closed ||
              streams.get(streamId) !== entry ||
              connectionController.signal.aborted
            ) return;
          }

          pendingConnections.delete(streamId);
          logEvent("info", streamContext, "outbound_stream_ready",
            "[WispCloud] Outbound stream ready.", {
              destinationHost: hostname,
              destinationPort: port,
              route: outbound.route,
              queueWaitMs: entry.connectStartedAt - entry.startedAt,
              outboundConnectMs: entry.connectedAt - entry.connectStartedAt,
              initialDataFlushMs: Date.now() - entry.connectedAt,
              bufferedClientPacketsFlushed: flushedPackets
            });
          server.send(makeContinuePacket(streamId, BUFFER_SIZE));

          // Pipe TCP socket reads back to the Wisp client.
          (async () => {
            let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
            try {
              reader = entry!.readable.getReader();
              while (true) {
                const { done, value } = await reader.read();
                if (done) break;
                if (entry!.closed || streams.get(streamId) !== entry) break;
                if (value && value.byteLength > 0) {
                  if (!entry!.firstDestinationDataLogged) {
                    entry!.firstDestinationDataLogged = true;
                    entry!.firstDestinationDataAt = Date.now();
                    logEvent("info", streamContext, "first_destination_response",
                      "[WispCloud] First destination response received.", {
                        destinationHost: entry!.hostname,
                        destinationPort: entry!.port,
                        route: entry!.route,
                        bytes: value.byteLength,
                        elapsedMs: entry!.firstDestinationDataAt - entry!.startedAt
                      });
                  }
                  server.send(makeDataPacket(streamId, value));
                  entry!.destinationToClientBytes += value.byteLength;
                }
              }
              if (!entry!.closed) {
                logEvent("info", streamContext, "destination_tcp_stream_ended",
                  "[WispCloud] Destination TCP stream ended.", {
                    destinationHost: entry!.hostname,
                    destinationPort: entry!.port,
                    route: entry!.route
                  });
                closeStream(streamId, CLOSE_REASON.VOLUNTARY, true, "destination_eof");
              }
            } catch (error) {
              // Closing a Wisp stream also closes its TCP socket. The pending
              // reader.read() may then reject with "This socket has been closed."
              // Treat that expected shutdown race as informational, not a failure.
              if (entry!.closed || streams.get(streamId) !== entry) {
                logEvent("info", streamContext, "destination_read_stopped_after_stream_close",
                  "[WispCloud] Destination read stopped after stream was already closed.", {
                    destinationHost: entry!.hostname,
                    destinationPort: entry!.port,
                    route: entry!.route,
                    error: describeConnectionError(error)
                  });
                return;
              }

              logEvent("error", streamContext, "destination_read_or_wisp_send_error",
                "[WispCloud] Error reading from destination or sending data to Wisp client.", {
                  destinationHost: entry!.hostname,
                  destinationPort: entry!.port,
                  route: entry!.route,
                  error: describeConnectionError(error)
                });
              closeStream(streamId, CLOSE_REASON.NETWORK_ERROR, true, "destination_read_or_wisp_send_error");
            } finally {
              try { reader?.releaseLock(); } catch {}
            }
          })();
        } catch (error) {
          if (isTooManySubrequestsError(error) || isSubrequestBudgetExceededError(error)) {
            requestSessionRotation("runtime_or_local_subrequest_limit");
          }
          if (!connectionController.signal.aborted) {
            logEvent("error", streamContext, "outbound_stream_setup_failed",
              "[WispCloud] Outbound stream setup failed.", {
                destinationHost: hostname,
                destinationPort: port,
                error: describeConnectionError(error)
              });
          }
          // Client cancellation is not a connection failure and must not echo CLOSE.
          if (connectionController.signal.aborted) {
            try { void socket?.close().catch(() => {}); } catch {}
          } else if (entry && !entry.closed) {
            closeStream(streamId, CLOSE_REASON.NETWORK_ERROR, true, "outbound_stream_setup_failed");
          } else if (!entry) {
            try { void socket?.close().catch(() => {}); } catch {}
            sendClose(streamId, CLOSE_REASON.NETWORK_ERROR);
          }
        } finally {
          if (pendingConnections.get(streamId) === pendingConnection) {
            pendingConnections.delete(streamId);
          }
          discardPendingData(pendingConnection);
          maybeCloseForRotation();
        }
    }

    function handleQueuedConnectionTimeout(streamId: number): void {
      const pending = pendingConnections.get(streamId);
      if (!pending || pending.state !== "queued") return;

      pendingConnections.delete(streamId);
      discardPendingData(pending);
      pending.controller.abort(new Error("Outbound connection queue timed out."));

      logEvent("warn", { ...sessionContext, streamId }, "wisp_connect_queue_timeout",
        "[WispCloud] Outbound connection expired while waiting for a setup slot.", {
          destinationHost: pending.hostname,
          destinationPort: pending.port,
          queueTimeoutMs: CONNECT_QUEUE_TIMEOUT_MS
        });
      sendClose(streamId, CLOSE_REASON.CONNECTION_THROTTLED);
      maybeCloseForRotation();
    }

    const connectionQueue = new BoundedConnectionQueue<number>({
      maxRunning: MAX_CONNECTING_SOCKETS,
      maxQueued: MAX_QUEUED_CONNECTIONS,
      timeoutMs: CONNECT_QUEUE_TIMEOUT_MS,
      start: streamId => {
        const pending = pendingConnections.get(streamId);
        if (!pending || pending.state !== "queued") return;
        pending.state = "connecting";
        pending.connectStartedAt = Date.now();

        const setupDeadline = new Promise<void>(resolve => {
          pending.resolveSetupDeadline = resolve;
        });
        const setupTimer = setTimeout(() => {
          pending.setupTimer = undefined;
          if (pendingConnections.get(streamId) === pending) {
            const entry = streams.get(streamId);
            pendingConnections.delete(streamId);
            pending.controller.abort(new Error("Outbound connection setup timed out."));
            discardPendingData(pending);

            if (entry && !entry.closed) {
              closeStream(streamId, CLOSE_REASON.TRANSFER_TIMEOUT, true, "connection_setup_timeout");
            } else {
              sendClose(streamId, CLOSE_REASON.TRANSFER_TIMEOUT);
            }

            logEvent("warn", { ...sessionContext, streamId }, "wisp_connect_setup_timeout",
              "[WispCloud] Outbound setup or initial DATA flush exceeded its deadline.", {
                destinationHost: pending.hostname,
                destinationPort: pending.port,
                setupTimeoutMs: CONNECTION_SETUP_TIMEOUT_MS
              });
          }
          // Release the queue slot even if a runtime write promise never settles.
          const resolve = pending.resolveSetupDeadline;
          pending.resolveSetupDeadline = undefined;
          resolve?.();
        }, CONNECTION_SETUP_TIMEOUT_MS);
        pending.setupTimer = setupTimer;

        return Promise.race([
          startConnection(streamId, pending),
          setupDeadline
        ]).finally(() => {
          if (pending.setupTimer === setupTimer) {
            clearTimeout(setupTimer);
            pending.setupTimer = undefined;
          }
          pending.resolveSetupDeadline = undefined;
        });
      },
      onTimeout: handleQueuedConnectionTimeout,
      onStartError: (streamId, error) => {
        const pending = pendingConnections.get(streamId);
        if (!pending) return;
        pendingConnections.delete(streamId);
        clearPendingSetupDeadline(pending);
        discardPendingData(pending);
        pending.controller.abort(error);
        logEvent("error", { ...sessionContext, streamId }, "wisp_connect_start_failed",
          "[WispCloud] Connection queue could not start an outbound connection.", {
            destinationHost: pending.hostname,
            destinationPort: pending.port,
            error: describeConnectionError(error)
          });
        sendClose(streamId, CLOSE_REASON.NETWORK_ERROR);
        maybeCloseForRotation();
      }
    });

    function maybeCloseForRotation(): void {
      if (
        !rotationRequested ||
        rotationCloseStarted ||
        pendingConnections.size > 0 ||
        streams.size > 0
      ) return;

      rotationCloseStarted = true;
      logEvent("info", sessionContext, "wisp_session_rotation_drained",
        "[WispCloud] Active streams drained; closing the Wisp session for rotation.", {
          connectAttempts: outboundConnectBudget.attempts,
          connectAttemptLimit: MAX_OUTBOUND_CONNECT_ATTEMPTS_PER_SESSION
        });
      if (server.readyState === WebSocket.OPEN) {
        try {
          server.close(1012, "Wisp session rotation");
        } catch (error) {
          logEvent("warn", sessionContext, "wisp_session_rotation_close_failed",
            "[WispCloud] Could not send the graceful session-rotation close.", {
              error: describeConnectionError(error)
            });
        }
      }
    }

    function requestSessionRotation(reason: string): void {
      if (!rotationRequested) {
        rotationRequested = true;
        logEvent("warn", sessionContext, "wisp_session_rotation_requested",
          "[WispCloud] Outbound connect budget reached; draining this Wisp session.", {
            reason,
            connectAttempts: outboundConnectBudget.attempts,
            connectAttemptLimit: MAX_OUTBOUND_CONNECT_ATTEMPTS_PER_SESSION,
            activeStreams: streams.size,
            pendingConnections: pendingConnections.size,
            connectingSockets: connectionQueue.runningCount,
            queuedConnections: connectionQueue.queuedCount
          });

        // Stop queued work first, then explicitly close/abort every setup that
        // had already been admitted. Established streams remain alive to drain.
        connectionQueue.close();
        const rotationError = new Error("Wisp session is rotating after its outbound connect budget was reached.");
        for (const [streamId, pending] of Array.from(pendingConnections.entries())) {
          pendingConnections.delete(streamId);
          clearPendingSetupDeadline(pending);
          const bufferedPackets = pending.queuedData.length;
          const bufferedBytes = pending.queuedDataBytes;
          discardPendingData(pending);
          pending.controller.abort(rotationError);

          const entry = streams.get(streamId);
          if (entry && !entry.closed) {
            closeStream(streamId, CLOSE_REASON.CONNECTION_THROTTLED, true, "session_rotation_pending_setup");
          } else {
            sendClose(streamId, CLOSE_REASON.CONNECTION_THROTTLED);
          }
          logEvent("info", { ...sessionContext, streamId }, "wisp_pending_connect_rejected_for_rotation",
            "[WispCloud] Pending setup was rejected while rotating the Wisp session.", {
              bufferedPacketsDiscarded: bufferedPackets,
              bufferedBytesDiscarded: bufferedBytes
            });
        }
      }
      maybeCloseForRotation();
    }

    const connectOutbound: OutboundConnect = (hostname, port, route) => {
      if (rotationRequested || !outboundConnectBudget.tryConsume()) {
        requestSessionRotation("outbound_connect_budget_exhausted");
        const error = new Error("Wisp outbound connect-attempt budget exhausted.");
        error.name = "SubrequestBudgetExceededError";
        throw error;
      }

      const attemptNumber = outboundConnectBudget.attempts;
      logEvent("info", sessionContext, "wisp_outbound_connect_attempt",
        "[WispCloud] Starting a tracked outbound connect() attempt.", {
          destinationHost: hostname,
          destinationPort: port,
          route,
          attemptNumber,
          connectAttemptLimit: MAX_OUTBOUND_CONNECT_ATTEMPTS_PER_SESSION
        });

      try {
        return connect({ hostname, port });
      } catch (error) {
        if (isTooManySubrequestsError(error)) {
          requestSessionRotation("runtime_too_many_subrequests");
        }
        throw error;
      }
    };

    server.addEventListener("message", async (event: MessageEvent) => {
      if (!(event.data instanceof ArrayBuffer)) return;
      const bytes = new Uint8Array(event.data);
      if (bytes.byteLength < 5) return;

      const view = new DataView(event.data);
      const packetType = view.getUint8(0);
      const streamId = view.getUint32(1, true);

      if (packetType === PKT_INFO) {
        try {
          server.send(makeContinuePacket(0, BUFFER_SIZE));
        } catch {}
        return;
      }

      if (packetType === PKT_CONNECT) {
        const streamContext: DiagnosticContext = { ...sessionContext, streamId };
        if (
          bytes.byteLength < 8 ||
          streams.has(streamId) ||
          pendingConnections.has(streamId)
        ) {
          logEvent("warn", streamContext, "wisp_connect_rejected",
            "[WispCloud] Rejected a malformed or duplicate stream request.", {
              reason: bytes.byteLength < 8 ? "short_connect_packet"
                : streams.has(streamId) ? "stream_id_already_active" : "stream_id_already_pending",
              packetBytes: bytes.byteLength
            });
          sendClose(streamId, CLOSE_REASON.INVALID_INFO);
          return;
        }

        const streamType = view.getUint8(5);
        const port = view.getUint16(6, true);
        const hostname = decoder.decode(bytes.subarray(8));

        logEvent("info", streamContext, "wisp_connect_requested",
          "[WispCloud] Client requested an outbound stream.", {
            destinationHost: hostname,
            destinationPort: port,
            streamType,
            activeStreams: streams.size,
            pendingConnections: pendingConnections.size
          });

        // Reject UDP and all unsupported stream types immediately.
        if (streamType !== STREAM_TCP || !hostname || !port) {
          logEvent("warn", streamContext, "wisp_connect_rejected",
            "[WispCloud] Rejected an invalid or unsupported stream request.", {
              reason: streamType !== STREAM_TCP ? "unsupported_stream_type" : "invalid_destination",
              streamType,
              destinationHost: hostname,
              destinationPort: port
            });
          sendClose(streamId, CLOSE_REASON.INVALID_INFO);
          return;
        }

        if (rotationRequested || outboundConnectBudget.isExhausted()) {
          sendClose(streamId, CLOSE_REASON.CONNECTION_THROTTLED);
          if (!rotationRequested) requestSessionRotation("connect_budget_reached_on_new_stream");
          else maybeCloseForRotation();
          return;
        }

        // Count the union of active and pending IDs: queued/connecting streams
        // not yet in streams plus active streams. Transitional IDs in both maps
        // are counted once, so the per-client limit is never double-counted.
        const activeStreamCount = countUniqueStreamIds(
          streams.keys(),
          pendingConnections.keys()
        );

        if (activeStreamCount >= MAX_ACTIVE_STREAMS_PER_CLIENT) {
          logEvent("warn", streamContext, "wisp_connect_rejected",
            "[WispCloud] Rejected a stream because the per-client stream limit was reached.", {
              reason: "max_active_streams",
              activeStreamCount,
              maxActiveStreamsPerClient: MAX_ACTIVE_STREAMS_PER_CLIENT
            });
          sendClose(streamId, CLOSE_REASON.CONNECTION_THROTTLED);
          return;
        }

        const pendingConnection: PendingConnection = {
          controller: new AbortController(),
          hostname,
          port,
          queuedData: [],
          queuedDataBytes: 0,
          inFlightDataBytes: 0,
          firstQueuedDataLogged: false,
          startedAt: Date.now(),
          state: "queued"
        };
        pendingConnections.set(streamId, pendingConnection);

        if (!connectionQueue.enqueue(streamId)) {
          pendingConnections.delete(streamId);
          discardPendingData(pendingConnection);
          pendingConnection.controller.abort(new Error("Outbound connection queue is full."));
          logEvent("warn", streamContext, "wisp_connect_rejected",
            "[WispCloud] Rejected a stream because the outbound connection queue is full.", {
              reason: "connection_queue_full",
              queuedConnections: connectionQueue.queuedCount,
              maxQueuedConnections: MAX_QUEUED_CONNECTIONS,
              connectingSockets: connectionQueue.runningCount
            });
          sendClose(streamId, CLOSE_REASON.CONNECTION_THROTTLED);
          return;
        }

        if (pendingConnection.state === "queued") {
          logEvent("info", streamContext, "wisp_connect_queued",
            "[WispCloud] Outbound connection queued behind active setup attempts.", {
              queuedConnections: connectionQueue.queuedCount,
              connectingSockets: connectionQueue.runningCount,
              maxConnectingSockets: MAX_CONNECTING_SOCKETS,
              maxQueuedConnections: MAX_QUEUED_CONNECTIONS,
              queueTimeoutMs: CONNECT_QUEUE_TIMEOUT_MS
            });
        }
        return;
      }

      if (packetType === PKT_DATA) {
        const payload = bytes.subarray(5);
        const pending = pendingConnections.get(streamId);

        // A Wisp v1 client may legally send data before CONNECT setup finishes.
        // Never drop its TLS ClientHello (or any other early TCP payload).
        if (pending) {
          if (
            pending.queuedData.length >= BUFFER_SIZE ||
            pending.queuedDataBytes + pending.inFlightDataBytes + payload.byteLength > MAX_PENDING_DATA_BYTES ||
            !reservePendingData(payload.byteLength)
          ) {
            logEvent("error", { ...sessionContext, streamId }, "wisp_pending_data_limit_exceeded",
              "[WispCloud] Pending DATA buffer limit exceeded while connecting.", {
                destinationHost: pending.hostname,
                destinationPort: pending.port,
                queuedPackets: pending.queuedData.length,
                queuedBytes: pending.queuedDataBytes,
                inFlightBytes: pending.inFlightDataBytes,
                incomingBytes: payload.byteLength,
                maxQueuedPackets: BUFFER_SIZE,
                maxQueuedBytesPerStream: MAX_PENDING_DATA_BYTES,
                queuedBytesAcrossSession: pendingDataBudgetPerSession.used,
                maxQueuedBytesPerSession: MAX_PENDING_DATA_BYTES_PER_SESSION,
                queuedBytesAcrossIsolate: pendingDataBudgetPerIsolate.used,
                maxQueuedBytesPerIsolate: MAX_PENDING_DATA_BYTES_PER_ISOLATE
              });
            if (pending.state === "queued") connectionQueue.cancel(streamId);
            pendingConnections.delete(streamId);
            discardPendingData(pending);
            pending.controller.abort(new Error("Pending Wisp DATA buffer limit exceeded."));
            const activeEntry = streams.get(streamId);
            if (activeEntry && !activeEntry.closed) {
              closeStream(streamId, CLOSE_REASON.CONNECTION_THROTTLED, true, "pending_data_buffer_limit");
            } else {
              sendClose(streamId, CLOSE_REASON.CONNECTION_THROTTLED);
            }
            return;
          }

          pending.queuedData.push(payload.slice());
          pending.queuedDataBytes += payload.byteLength;
          if (!pending.firstQueuedDataLogged) {
            pending.firstQueuedDataLogged = true;
            logEvent("info", { ...sessionContext, streamId }, "client_payload_buffered_while_connecting",
              "[WispCloud] Buffered client DATA while outbound connection was being established.", {
                destinationHost: pending.hostname,
                destinationPort: pending.port,
                firstPacketBytes: payload.byteLength,
                queuedPackets: pending.queuedData.length,
                queuedBytes: pending.queuedDataBytes,
                elapsedMs: Date.now() - pending.startedAt
              });
          }
          return;
        }

        const entry = streams.get(streamId);
        if (!entry || entry.closed) return;

        try {
          await entry.writer.write(payload);
          entry.clientToDestinationBytes += payload.byteLength;
          if (!entry.firstClientDataLogged && payload.byteLength > 0) {
            entry.firstClientDataLogged = true;
            entry.firstClientDataAt = Date.now();
            logEvent("info", { ...sessionContext, streamId }, "first_client_payload_forwarded",
              "[WispCloud] First client payload forwarded to destination.", {
                destinationHost: entry.hostname,
                destinationPort: entry.port,
                route: entry.route,
                bytes: payload.byteLength,
                elapsedMs: entry.firstClientDataAt - entry.startedAt
              });
          }
          if (!entry.closed && streams.get(streamId) === entry) {
            server.send(makeContinuePacket(streamId, BUFFER_SIZE));
          }
        } catch (error) {
          logEvent("error", { ...sessionContext, streamId }, "client_payload_write_error",
            "[WispCloud] Error writing client payload to destination.", {
              destinationHost: entry.hostname,
              destinationPort: entry.port,
              route: entry.route,
              payloadBytes: payload.byteLength,
              error: describeConnectionError(error)
            });
          if (!entry.closed) closeStream(streamId, CLOSE_REASON.NETWORK_ERROR, true, "client_payload_write_error");
        }
        return;
      }

      if (packetType === PKT_CLOSE) {
        // Cancel a connection still resolving/connecting/negotiating SOCKS5.
        const pending = pendingConnections.get(streamId);
        if (pending) {
          const wasQueued = pending.state === "queued" && connectionQueue.cancel(streamId);
          logEvent("info", { ...sessionContext, streamId }, "wisp_pending_connect_cancelled",
            "[WispCloud] Client cancelled a connection before setup completed.", {
              wasQueued,
              bufferedPacketsDiscarded: pending.queuedData.length,
              bufferedBytesDiscarded: pending.queuedDataBytes
            });
          pendingConnections.delete(streamId);
          discardPendingData(pending);
          pending.controller.abort();
        }
        // The peer already sent CLOSE; clean up without echoing another CLOSE.
        closeStream(
          streamId,
          bytes.byteLength >= 6 ? view.getUint8(5) : CLOSE_REASON.UNKNOWN,
          false,
          "client_close_packet"
        );
      }
    });

    server.addEventListener("error", (event: Event) => {
      logEvent("error", sessionContext, "wisp_session_error",
        "[WispCloud] WebSocket session reported an error.", {
          eventType: event.type,
          activeStreams: streams.size,
          pendingConnections: pendingConnections.size,
          connectingSockets: connectionQueue.runningCount,
          queuedConnections: connectionQueue.queuedCount
        });
    });

    server.addEventListener("close", (event: CloseEvent) => {
      logEvent("info", sessionContext, "wisp_session_closed",
        "[WispCloud] Wisp WebSocket session closed.", {
          closeCode: event.code,
          closeReason: event.reason || null,
          wasClean: event.wasClean,
          activeStreams: streams.size,
          pendingConnections: pendingConnections.size
        });
      connectionQueue.close();
      for (const [streamId, pending] of Array.from(pendingConnections.entries())) {
        pendingConnections.delete(streamId);
        discardPendingData(pending);
        logEvent("info", { ...sessionContext, streamId }, "wisp_pending_connect_cancelled",
          "[WispCloud] Pending connection cancelled because the WebSocket session closed.", {
            reason: "websocket_closed"
          });
        pending.controller.abort();
      }
      for (const streamId of Array.from(streams.keys())) {
        closeStream(streamId, CLOSE_REASON.UNKNOWN, false, "websocket_closed");
      }
    });

    return new Response(null, { status: 101, webSocket: client });
  },
};
