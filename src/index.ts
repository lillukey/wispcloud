import { connect } from "cloudflare:sockets";
import { verifyWispTicket } from "./auth.js";
import { resolvePublicDestination } from "./security.js";
import { appendPendingData, encodeSocks5Connect, makeContinuePacket, makeClosePacket, makeDataPacket } from "./protocol.js";

interface OutboundConnection {
  socket: Socket;
  readable: ReadableStream<Uint8Array>;
  route: "direct" | "socks5";
}

interface StreamEntry {
  writer: WritableStreamDefaultWriter<Uint8Array>;
  socket: Socket;
  readable: ReadableStream<Uint8Array>;
  writeChain: Promise<void>;
  closed: boolean;
}

const PKT_CONNECT = 0x01;
const PKT_DATA = 0x02;
const PKT_CONTINUE = 0x03;
const PKT_CLOSE = 0x04;
const PKT_INFO = 0x05;

const STREAM_TCP = 0x01;
const BUFFER_SIZE = 128;

// Optional SOCKS5 upstream bindings. The fallback port defaults to 1080.
const DEFAULT_UPSTREAM_PORT = 1080;


interface Env {
  UPSTREAM_HOST?: string;
  UPSTREAM_PORT?: string | number;
  UPSTREAM_USER?: string;
  UPSTREAM_PASS?: string;
  ALLOWED_ORIGINS?: string;
  AUTH_PUBLIC_KEY?: string;
  AUTH_ISSUER?: string;
  AUTH_AUDIENCE?: string;
}

const DEFAULT_ALLOWED_ORIGINS: string[] = [];

function isAllowedOrigin(request: Request, env: Env): boolean {
  const origin = request.headers.get("Origin");
  if (!origin) return false;
  let parsed: URL;
  try { parsed = new URL(origin); } catch { return false; }
  if (parsed.origin !== origin || parsed.username || parsed.password) return false;
  if (parsed.protocol !== "https:" &&
      !(parsed.protocol === "http:" && ["localhost", "127.0.0.1"].includes(parsed.hostname))) {
    return false;
  }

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
  env: Env
): Promise<Omit<OutboundConnection, "route">> {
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

    const hostBytes = encoder.encode(hostname);
    if (hostBytes.byteLength < 1 || hostBytes.byteLength > 255) {
      throw new Error("SOCKS5 destination hostname must encode to 1–255 bytes.");
    }

    // The destination has already passed public-IP validation. Send its
    // numeric IP to SOCKS5 (ATYP 1/4), never the hostname, to avoid a second
    // DNS resolution that could be rebound to a private address.
    await writer.write(encodeSocks5Connect(hostname, port));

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

  return { socket, readable };
}

// Cloudflare's published anycast ranges for proxied hostnames.
// Source: https://www.cloudflare.com/ips/
const CLOUDFLARE_IPV4_CIDRS = [
  "103.21.244.0/22",
  "103.22.200.0/22",
  "103.31.4.0/22",
  "104.16.0.0/13",
  "104.24.0.0/14",
  "108.162.192.0/18",
  "131.0.72.0/22",
  "141.101.64.0/18",
  "162.158.0.0/15",
  "172.64.0.0/13",
  "173.245.48.0/20",
  "188.114.96.0/20",
  "190.93.240.0/20",
  "197.234.240.0/22",
  "198.41.128.0/17"
];

const CLOUDFLARE_IPV6_CIDRS = [
  "2400:cb00::/32",
  "2606:4700::/32",
  "2803:f800::/32",
  "2405:b500::/32",
  "2405:8100::/32",
  "2a06:98c0::/29",
  "2c0f:f248::/32"
];

const CLOUDFLARE_DNS_RESOLVER_IPS = new Set(["1.1.1.1", "1.0.0.1"]);
const SOCKS5_FIRST_HOSTS = new Set(["1.1.1.1", "1.0.0.1", "one.one.one.one"]);
const DNS_LOOKUP_TIMEOUT_MS = 1500;
const DNS_CLASSIFICATION_POSITIVE_CACHE_TTL_MS = 10 * 60_000;
const DNS_CLASSIFICATION_NEGATIVE_CACHE_TTL_MS = 2 * 60_000;
const DNS_CLASSIFICATION_CACHE_MAX_ENTRIES = 256;

interface DnsJsonAnswer {
  type?: number;
  data?: string;
}

interface DnsJsonResponse {
  Status?: number;
  Answer?: DnsJsonAnswer[];
}

const cloudflareClassificationCache = new Map<
  string,
  { isCloudflare: boolean; expiresAt: number }
>();
// Coalesce simultaneous DNS classifications for the same hostname.
const cloudflareClassificationInflight = new Map<string, Promise<boolean>>();

// Prevent stalled destinations or SOCKS5 servers from occupying a connection
// slot indefinitely. Direct failures still proceed to the SOCKS5 fallback.
const OUTBOUND_CONNECT_TIMEOUT_MS = 3_500;

function createAttemptSignal(parent?: AbortSignal): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(OUTBOUND_CONNECT_TIMEOUT_MS);
  return parent ? AbortSignal.any([parent, timeoutSignal]) : timeoutSignal;
}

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

function ipv4MatchesCidr(address: string, cidr: string): boolean {
  const [network, prefixText] = cidr.split("/");
  const ipValue = parseIPv4(address);
  const networkValue = parseIPv4(network);
  const prefix = Number(prefixText);

  if (
    ipValue === null ||
    networkValue === null ||
    !Number.isInteger(prefix) ||
    prefix < 0 ||
    prefix > 32
  ) {
    return false;
  }

  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipValue & mask) === (networkValue & mask);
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

function ipv6MatchesCidr(address: string, cidr: string): boolean {
  const [network, prefixText] = cidr.split("/");
  const ipValue = parseIPv6(address);
  const networkValue = parseIPv6(network);
  const prefix = Number(prefixText);

  if (
    ipValue === null ||
    networkValue === null ||
    !Number.isInteger(prefix) ||
    prefix < 0 ||
    prefix > 128
  ) {
    return false;
  }

  const mask = prefix === 0
    ? 0n
    : ((1n << BigInt(prefix)) - 1n) << BigInt(128 - prefix);

  return (ipValue & mask) === (networkValue & mask);
}

function isCloudflareAddress(value: string): boolean {
  const address = value.trim().replace(/^\[|\]$/g, "").toLowerCase();
  if (CLOUDFLARE_DNS_RESOLVER_IPS.has(address)) return true;

  if (parseIPv4(address) !== null) {
    return CLOUDFLARE_IPV4_CIDRS.some(cidr => ipv4MatchesCidr(address, cidr));
  }

  if (parseIPv6(address) !== null) {
    return CLOUDFLARE_IPV6_CIDRS.some(cidr => ipv6MatchesCidr(address, cidr));
  }

  return false;
}

async function resolveDnsAddresses(
  hostname: string,
  recordType: 1 | 28
): Promise<string[] | null> {
  try {
    const url = new URL("https://dns.google/resolve");
    url.searchParams.set("name", hostname);
    url.searchParams.set("type", String(recordType));
    // Do not disclose a client subnet to the recursive resolver.
    url.searchParams.set("edns_client_subnet", "0.0.0.0/0");

    const response = await fetch(url.toString(), {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(DNS_LOOKUP_TIMEOUT_MS)
    });
    if (!response.ok) return null;

    const result = await response.json() as DnsJsonResponse;
    if (result.Status !== 0) return null;
    if (!Array.isArray(result.Answer)) return [];

    return result.Answer
      .filter(answer => answer.type === recordType && typeof answer.data === "string")
      .map(answer => answer.data!);
  } catch {
    // A failed lookup is unknown, not proof that the hostname is non-Cloudflare.
    // Unknown results are not cached, allowing a later request to retry.
    return null;
  }
}

function getKnownSocks5FirstDecision(hostname: string): boolean | null {
  const normalizedHost = hostname.trim().replace(/\.$/, "").toLowerCase();
  if (SOCKS5_FIRST_HOSTS.has(normalizedHost) || isCloudflareAddress(normalizedHost)) {
    return true;
  }

  // A syntactically valid non-Cloudflare IP literal needs no DNS lookup.
  if (parseIPv4(normalizedHost) !== null || parseIPv6(normalizedHost) !== null) {
    return false;
  }

  const cached = cloudflareClassificationCache.get(normalizedHost);
  if (cached) {
    if (cached.expiresAt > Date.now()) return cached.isCloudflare;
    cloudflareClassificationCache.delete(normalizedHost);
  }

  return null;
}

async function shouldUseSocks5First(
  hostname: string,
  signal?: AbortSignal
): Promise<boolean> {
  const knownDecision = getKnownSocks5FirstDecision(hostname);
  if (knownDecision !== null) return knownDecision;

  const normalizedHost = hostname.trim().replace(/\.$/, "").toLowerCase();

  // Reuse an in-progress A/AAAA lookup rather than issuing duplicate DNS
  // requests when several streams connect to the same hostname at once.
  let lookup = cloudflareClassificationInflight.get(normalizedHost);
  if (!lookup) {
    lookup = (async () => {
      const [ipv4Addresses, ipv6Addresses] = await Promise.all([
        resolveDnsAddresses(normalizedHost, 1),
        resolveDnsAddresses(normalizedHost, 28)
      ]);
      const addresses = [...(ipv4Addresses ?? []), ...(ipv6Addresses ?? [])];
      const isCloudflare = addresses.some(address => isCloudflareAddress(address));

      // A positive result is definitive even if the other record type failed.
      // Cache a negative result only when both DNS queries completed successfully.
      const classificationIsDefinitive =
        isCloudflare || (ipv4Addresses !== null && ipv6Addresses !== null);

      if (classificationIsDefinitive) {
        if (cloudflareClassificationCache.size >= DNS_CLASSIFICATION_CACHE_MAX_ENTRIES) {
          const oldestKey = cloudflareClassificationCache.keys().next().value;
          if (oldestKey !== undefined) cloudflareClassificationCache.delete(oldestKey);
        }

        cloudflareClassificationCache.set(normalizedHost, {
          isCloudflare,
          expiresAt: Date.now() + (
            isCloudflare
              ? DNS_CLASSIFICATION_POSITIVE_CACHE_TTL_MS
              : DNS_CLASSIFICATION_NEGATIVE_CACHE_TTL_MS
          )
        });
      }

      return isCloudflare;
    })();

    cloudflareClassificationInflight.set(normalizedHost, lookup);
  }

  try {
    const result = await lookup;
    throwIfAborted(signal);
    return result;
  } finally {
    if (cloudflareClassificationInflight.get(normalizedHost) === lookup) {
      cloudflareClassificationInflight.delete(normalizedHost);
    }
  }
}

function redactNetworkTargets(value: string): string {
  return value
    .slice(0, 500)
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/gi, "[ip]")
    .replace(/\b(?:[a-f0-9]{1,4}:){2,}[a-f0-9:.%]*/gi, "[ip]")
    .replace(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b/gi, "[host]");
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
  signal?: AbortSignal
): Promise<OutboundConnection> {
  let socket: Socket | undefined;
  const closeOnAbort = () => {
    if (socket) void socket.close().catch(() => {});
  };

  signal?.addEventListener("abort", closeOnAbort, { once: true });
  try {
    throwIfAborted(signal);
    socket = connect({ hostname, port });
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
  signal?: AbortSignal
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
    upstreamSocket = connect(
      { hostname: upstreamHost, port: upstreamPort }
    );
    throwIfAborted(signal);
    await upstreamSocket.opened;
    throwIfAborted(signal);
    const outbound = await negotiateSocks5(upstreamSocket, hostname, port, env);
    throwIfAborted(signal);
    return { ...outbound, route: "socks5" };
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
 * Route Cloudflare destinations through SOCKS5 immediately. For other
 * destinations, retain direct TCP first and use SOCKS5 only on direct failure.
 */
async function createOutboundSocket(
  hostname: string,
  port: number,
  env: Env,
  signal?: AbortSignal
): Promise<OutboundConnection> {
  const connectSocks5First = async (): Promise<OutboundConnection> => {
    try {
      const outbound = await connectViaSocks5(hostname, port, env, createAttemptSignal(signal));
      console.info("[WispCloud] Outbound TCP connected.", {
        route: outbound.route,
        destinationPort: port
      });
      return outbound;
    } catch (error) {
      if (!signal?.aborted) {
        console.error("[WispCloud] SOCKS5-first outbound connection failed.", {
          destinationPort: port,
          upstreamConfigured: Boolean(String(env.UPSTREAM_HOST ?? "").trim()),
          upstreamPort: String(env.UPSTREAM_PORT ?? DEFAULT_UPSTREAM_PORT),
          error: describeConnectionError(error)
        });
      }
      throw error;
    }
  };

  const knownDecision = getKnownSocks5FirstDecision(hostname);
  if (knownDecision === true) {
    return connectSocks5First();
  }

  let directError: unknown;

  if (knownDecision === null) {
    // Start classification and direct TCP together. Either can win; a slow
    // DNS resolver never adds its timeout to the direct connection path.
    const classificationAttempt = shouldUseSocks5First(hostname, signal).then(
      isCloudflare => ({ type: "classification" as const, isCloudflare }),
      error => ({ type: "classification-error" as const, error })
    );

    const directAbortController = new AbortController();
    const directSignal = AbortSignal.any([
      createAttemptSignal(signal),
      directAbortController.signal
    ]);
    const directAttempt = connectDirect(hostname, port, directSignal).then(
      outbound => ({ type: "connected" as const, outbound }),
      error => ({ type: "failed" as const, error })
    );

    const firstResult = await Promise.race([classificationAttempt, directAttempt]);

    if (firstResult.type === "classification" && firstResult.isCloudflare) {
      // DNS identified a Cloudflare destination before direct TCP completed.
      // Stop the losing attempt so it cannot leak a socket or occupy a slot.
      directAbortController.abort();
      const directResult = await directAttempt;
      if (directResult.type === "connected") {
        try { await directResult.outbound.socket.close(); } catch {}
      }
      return connectSocks5First();
    }

    if (firstResult.type === "connected") {
      console.info("[WispCloud] Outbound TCP connected.", {
        route: firstResult.outbound.route,
        destinationPort: port
      });
      return firstResult.outbound;
    }

    if (firstResult.type === "failed") {
      directError = firstResult.error;
    } else {
      // A non-Cloudflare or inconclusive DNS result leaves direct TCP preferred.
      if (signal?.aborted) throwIfAborted(signal);
      const directResult = await directAttempt;
      if (directResult.type === "connected") {
        console.info("[WispCloud] Outbound TCP connected.", {
          route: directResult.outbound.route,
          destinationPort: port
        });
        return directResult.outbound;
      }
      directError = directResult.error;
    }
  } else {
    // A cached non-Cloudflare classification or non-Cloudflare IP literal
    // keeps the normal direct-first behavior.
    try {
      const outbound = await connectDirect(hostname, port, createAttemptSignal(signal));
      console.info("[WispCloud] Outbound TCP connected.", {
        route: outbound.route,
        destinationPort: port
      });
      return outbound;
    } catch (error) {
      directError = error;
    }
  }

  // Client cancellation must not trigger a second outbound attempt.
  if (signal?.aborted) throw directError;

  console.warn("[WispCloud] Direct TCP failed; attempting SOCKS5 fallback.", {
    destinationPort: port,
    error: describeConnectionError(directError)
  });

  try {
    const outbound = await connectViaSocks5(
      hostname,
      port,
      env,
      createAttemptSignal(signal)
    );
    console.info("[WispCloud] SOCKS5 fallback connected successfully.", {
      destinationPort: port
    });
    return outbound;
  } catch (fallbackError) {
    if (signal?.aborted) throw fallbackError;
    console.error("[WispCloud] Both direct TCP and SOCKS5 failed.", {
      destinationPort: port,
      directError: describeConnectionError(directError),
      socks5Error: describeConnectionError(fallbackError),
      upstreamConfigured: Boolean(String(env.UPSTREAM_HOST ?? "").trim()),
      upstreamPort: String(env.UPSTREAM_PORT ?? DEFAULT_UPSTREAM_PORT)
    });
    throw new Error(
      "Direct TCP and SOCKS5 connections both failed.",
      { cause: fallbackError }
    );
  }
}

// Cloudflare limits simultaneous outbound connections that are still
// establishing. Established sockets no longer count toward that limit.
// Per-WebSocket limits: cap handshakes separately from established streams.
const MAX_CONNECTING_SOCKETS = 15;
const MAX_ACTIVE_STREAMS_PER_CLIENT = 128;

// Best-effort per-isolate WebSocket abuse controls. These counters are not a
// globally shared quota; use Cloudflare Rate Limiting/DO for account-wide caps.
const MAX_ACTIVE_WS_PER_IP = 4;
const MAX_WS_UPGRADES_PER_MINUTE = 30;
const MAX_TRACKED_CLIENT_IPS = 2048;
const clientAdmission = new Map<string, { windowStart: number; upgrades: number; active: number }>();

function admitClient(ip: string): boolean {
  const now = Date.now();
  let state = clientAdmission.get(ip);
  if (!state) {
    if (clientAdmission.size >= MAX_TRACKED_CLIENT_IPS) {
      for (const [key, entry] of clientAdmission) {
        if (entry.active === 0 && now - entry.windowStart > 60_000) clientAdmission.delete(key);
      }
      if (clientAdmission.size >= MAX_TRACKED_CLIENT_IPS) return false;
    }
    state = { windowStart: now, upgrades: 0, active: 0 };
    clientAdmission.set(ip, state);
  }
  if (now - state.windowStart >= 60_000) {
    state.windowStart = now;
    state.upgrades = 0;
  }
  if (state.upgrades >= MAX_WS_UPGRADES_PER_MINUTE || state.active >= MAX_ACTIVE_WS_PER_IP) return false;
  state.upgrades++;
  state.active++;
  return true;
}

function releaseClient(ip: string): void {
  const state = clientAdmission.get(ip);
  if (state) state.active = Math.max(0, state.active - 1);
}



export default {
  async fetch(
    request: Request,
    env: Env
  ): Promise<Response> {
    const url = new URL(request.url);
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      if (url.pathname === "/healthz") {
        return new Response("ok\n", {
          status: 200,
          headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" }
        });
      }
      return new Response("WebSocket upgrade required.", { status: 426 });
    }

    // Require the ticket in a path segment because the Wisp transport requires
    // its endpoint to end with a slash. The short-lived JWT is checked at every
    // WebSocket upgrade; query-string or anonymous upgrades are never accepted.
    const ticketPath = url.pathname.match(/^\/wisp\/([^/]+)\/$/);
    if (!ticketPath || ticketPath[1].length > 4096) {
      return new Response("A Wisp ticket is required.", { status: 401 });
    }

    if (!isAllowedOrigin(request, env)) {
      return new Response("WebSocket Origin is not allowed.", { status: 403 });
    }
    const origin = request.headers.get("Origin")!;
    const ticket = await verifyWispTicket(ticketPath[1], {
      publicKey: env.AUTH_PUBLIC_KEY,
      issuer: env.AUTH_ISSUER || "halcyon",
      audience: env.AUTH_AUDIENCE || "wispcloud",
      origin
    });
    if (!ticket) {
      return new Response("Wisp ticket is invalid or expired.", { status: 401 });
    }

    // CF-Connecting-IP is injected by Cloudflare. This map is per isolate and
    // intentionally only a coarse local guard, not a substitute for edge rules.
    const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";
    if (!admitClient(clientIp)) {
      return new Response("Too many Wisp connections.", {
        status: 429,
        headers: { "Retry-After": "60", "Cache-Control": "no-store" }
      });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    // Workers on compatibility dates >= 2026-03-17 deliver incoming
    // binary WebSocket frames as Blob by default. Wisp parses ArrayBuffer.
    // Set this before accept() so every Wisp packet reaches the parser.
    server.binaryType = "arraybuffer";
    server.accept();

    const streams = new Map<number, StreamEntry>();
    const pendingConnections = new Map<number, AbortController>();
    const pendingData = new Map<number, { chunks: Uint8Array[]; byteLength: number }>();
    const MAX_PENDING_DATA_BYTES = 1_048_576;
    const decoder = new TextDecoder();
    let connectingSockets = 0;
    let clientReleased = false;
    const releaseThisClient = () => {
      if (clientReleased) return;
      clientReleased = true;
      releaseClient(clientIp);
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
      reason = 0x01,
      notifyClient = true
    ) => {
      const entry = streams.get(streamId);
      if (!entry || entry.closed) return;

      entry.closed = true;
      streams.delete(streamId);

      // Force-close both directions without waiting for a graceful flush.
      try { void entry.writer.abort().catch(() => {}); } catch {}
      try { void entry.socket.close().catch(() => {}); } catch {}

      if (notifyClient) sendClose(streamId, reason);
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
        if (
          bytes.byteLength < 8 ||
          streamId === 0 ||
          streams.has(streamId) ||
          pendingConnections.has(streamId)
        ) {
          sendClose(streamId, 0x03);
          return;
        }

        const streamType = view.getUint8(5);
        const port = view.getUint16(6, true);
        const hostname = decoder.decode(bytes.subarray(8));

        // Reject UDP and all unsupported stream types immediately.
        if (streamType !== STREAM_TCP || !hostname || !port) {
          sendClose(streamId, 0x03);
          return;
        }

        // Bound both pending handshakes and established streams per client.
        if (
          connectingSockets >= MAX_CONNECTING_SOCKETS ||
          streams.size + pendingConnections.size >= MAX_ACTIVE_STREAMS_PER_CLIENT
        ) {
          sendClose(streamId, 0x03);
          return;
        }

        const connectionController = new AbortController();
        pendingConnections.set(streamId, connectionController);
        connectingSockets++;
        let socket: Socket | undefined;
        let entry: StreamEntry | undefined;
        let connectionStage = "destination-validation";

        try {
          // Reject non-web ports before DNS. Resolve and validate both A and
          // AAAA answers, then connect to the validated numeric address so the
          // socket layer cannot perform a second, rebinding DNS lookup.
          const destination = await resolvePublicDestination(hostname, port);
          connectionStage = "outbound-connect";
          // Preserve Cloudflare-first SOCKS5 routing and direct-first fallback
          // for other public destinations, using the exact validated IP.
          const outbound = await createOutboundSocket(
            destination.address,
            port,
            env,
            connectionController.signal
          );
          socket = outbound.socket;
          console.info("[WispCloud] Wisp stream has an outbound TCP connection.", {
            route: outbound.route,
            destinationPort: port
          });
          throwIfAborted(connectionController.signal);
          connectionStage = "stream-setup";

          const writer = socket.writable.getWriter();
          entry = { writer, socket, readable: outbound.readable, writeChain: Promise.resolve(), closed: false };
          streams.set(streamId, entry);
          pendingConnections.delete(streamId);

          // Wisp permits DATA immediately after CONNECT. Preserve those frames
          // in arrival order while DNS/TCP setup is still pending.
          const earlyData = pendingData.get(streamId);
          if (earlyData) {
            connectionStage = "early-data-write";
            pendingData.delete(streamId);
            for (const chunk of earlyData.chunks) {
              entry.writeChain = entry.writeChain.then(() => writer.write(chunk));
            }
            await entry.writeChain;
          }

          // connect() can return before the TCP handshake completes.
          // Await opened so asynchronous destination/runtime errors are caught.
          connectionStage = "socket-open";
          await socket.opened;
          connectionStage = "stream-established";

          // The client may close the stream while its handshake is pending.
          if (entry.closed || streams.get(streamId) !== entry) return;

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
                  server.send(makeDataPacket(streamId, value));
                }
              }
              if (!entry!.closed) closeStream(streamId, 0x02);
            } catch {
              if (!entry!.closed) closeStream(streamId, 0x04);
            } finally {
              try { reader?.releaseLock(); } catch {}
            }
          })();
        } catch (error) {
          // Client cancellation is not a connection failure and must not echo CLOSE.
          if (connectionController.signal.aborted) {
            console.info("[WispCloud] Wisp CONNECT canceled.", {
              stage: connectionStage,
              destinationPort: port
            });
            try { void socket?.close().catch(() => {}); } catch {}
          } else {
            console.error("[WispCloud] Wisp CONNECT failed.", {
              stage: connectionStage,
              destinationPort: port,
              error: describeConnectionError(error)
            });
            if (entry && !entry.closed) {
              closeStream(streamId, 0x04);
            } else if (!entry) {
              try { void socket?.close().catch(() => {}); } catch {}
              sendClose(streamId, 0x04);
            }
          }
        } finally {
          pendingData.delete(streamId);
          if (pendingConnections.get(streamId) === connectionController) {
            pendingConnections.delete(streamId);
          }
          connectingSockets--;
        }
        return;
      }

      if (packetType === PKT_DATA) {
        const entry = streams.get(streamId);
        if (!entry || entry.closed) {
          const pending = pendingConnections.get(streamId);
          if (pending) {
            const queue = pendingData.get(streamId) ?? { chunks: [], byteLength: 0 };
            if (!appendPendingData(queue, bytes.subarray(5), MAX_PENDING_DATA_BYTES)) {
              pendingData.delete(streamId);
              pending.abort();
              sendClose(streamId, 0x49);
              return;
            }
            pendingData.set(streamId, queue);
          }
          return;
        }

        // Serialize writes so concurrent WebSocket message callbacks cannot
        // reorder DATA frames for a single TCP stream.
        const write = entry.writeChain.then(() => entry.writer.write(bytes.subarray(5)));
        entry.writeChain = write;
        try {
          await write;
          if (!entry.closed && streams.get(streamId) === entry) {
            server.send(makeContinuePacket(streamId, BUFFER_SIZE));
          }
        } catch {
          if (!entry.closed) closeStream(streamId, 0x04);
        }
        return;
      }

      if (packetType === PKT_CLOSE) {
        // Cancel a connection still resolving/connecting/negotiating SOCKS5.
        pendingConnections.get(streamId)?.abort();
        pendingConnections.delete(streamId);
        pendingData.delete(streamId);
        // The peer already sent CLOSE; clean up without echoing another CLOSE.
        closeStream(streamId, bytes.byteLength >= 6 ? view.getUint8(5) : 0x01, false);
      }
    });

    server.addEventListener("close", () => {
      releaseThisClient();
      for (const controller of pendingConnections.values()) {
        controller.abort();
      }
      pendingData.clear();
      for (const streamId of Array.from(streams.keys())) {
        closeStream(streamId, 0x01, false);
      }
    });

    server.addEventListener("error", releaseThisClient);
    return new Response(null, { status: 101, webSocket: client });
  },
};
