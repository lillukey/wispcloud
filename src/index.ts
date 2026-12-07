import { connect } from "cloudflare:sockets";

interface OutboundConnection {
  socket: Socket;
  readable: ReadableStream<Uint8Array>;
}

interface StreamEntry {
  writer: WritableStreamDefaultWriter<Uint8Array>;
  socket: Socket;
  readable: ReadableStream<Uint8Array>;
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
  REQUIRE_ACCESS?: string;
  ALLOWED_ORIGINS?: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  ALLOWED_GITHUB_LOGIN?: string;
  WISP_TICKET_SECRET?: string;
  REQUIRE_GITHUB_AUTH?: string;
}

const FRONTEND_URL = "https://lillukey.github.io/staticsj-test/";
const OAUTH_CALLBACK_URL = "https://wispcloud.lucas0li0825.workers.dev/auth/github/callback";
const OAUTH_STATE_COOKIE = "wisp_oauth_state";
const WISP_TICKET_LIFETIME_SECONDS = 15 * 60;

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlDecode(value: string): Uint8Array {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, character => character.charCodeAt(0));
}

function getCookie(request: Request, name: string): string | null {
  const cookieHeader = request.headers.get("Cookie") ?? "";
  for (const part of cookieHeader.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() === name) {
      return part.slice(separator + 1).trim();
    }
  }
  return null;
}

function cookieHeader(name: string, value: string, maxAge: number): string {
  return name + "=" + value + "; Max-Age=" + maxAge +
    "; Path=/; Secure; HttpOnly; SameSite=Lax";
}

async function importTicketKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function verifyTicket(
  ticket: string,
  secret: string,
  allowedLogin: string
): Promise<boolean> {
  if (!secret || ticket.length > 2048) return false;
  const parts = ticket.split(".");
  if (parts.length !== 2) return false;

  try {
    const valid = await crypto.subtle.verify(
      "HMAC",
      await importTicketKey(secret),
      base64UrlDecode(parts[1]),
      new TextEncoder().encode(parts[0])
    );
    if (!valid) return false;

    const payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[0]))) as {
      sub?: unknown; iat?: unknown; exp?: unknown;
    };
    const now = Math.floor(Date.now() / 1000);
    return typeof payload.sub === "string" &&
      payload.sub.toLowerCase() === allowedLogin.toLowerCase() &&
      Number.isInteger(payload.iat) && Number.isInteger(payload.exp) &&
      Number(payload.iat) <= now + 30 &&
      Number(payload.exp) > now &&
      Number(payload.exp) - Number(payload.iat) <= WISP_TICKET_LIFETIME_SECONDS;
  } catch {
    return false;
  }
}

async function handleGitHubOAuth(request: Request, env: Env): Promise<Response | null> {
  const url = new URL(request.url);

  if (url.pathname === "/auth/github" && request.method === "GET") {
    if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET ||
        !env.WISP_TICKET_SECRET || !env.ALLOWED_GITHUB_LOGIN) {
      return new Response("GitHub authentication is not fully configured.", { status: 503 });
    }

    const state = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
    const authorize = new URL("https://github.com/login/oauth/authorize");
    authorize.searchParams.set("client_id", env.GITHUB_CLIENT_ID);
    authorize.searchParams.set("redirect_uri", OAUTH_CALLBACK_URL);
    authorize.searchParams.set("scope", "read:user");
    authorize.searchParams.set("state", state);

    return new Response(null, {
      status: 302,
      headers: {
        Location: authorize.toString(),
        "Set-Cookie": cookieHeader(OAUTH_STATE_COOKIE, state, 600),
        "Cache-Control": "no-store"
      }
    });
  }

  if (url.pathname === "/auth/github/callback" && request.method === "GET") {
    const clearStateCookie = cookieHeader(OAUTH_STATE_COOKIE, "", 0);
    const fail = (message: string, status = 400) => new Response(message, {
      status,
      headers: { "Set-Cookie": clearStateCookie, "Cache-Control": "no-store" }
    });

    const state = url.searchParams.get("state");
    const savedState = getCookie(request, OAUTH_STATE_COOKIE);
    const code = url.searchParams.get("code");
    if (url.searchParams.has("error")) {
      return fail("GitHub sign-in was cancelled or denied.");
    }
    if (!state || !savedState || state !== savedState || !code) {
      return fail("GitHub sign-in could not be verified. Please start again.");
    }

    try {
      const tokenResponse = await fetch("https://github.com/login/oauth/access_token", {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          client_id: env.GITHUB_CLIENT_ID,
          client_secret: env.GITHUB_CLIENT_SECRET,
          code,
          redirect_uri: OAUTH_CALLBACK_URL
        })
      });
      if (!tokenResponse.ok) return fail("GitHub token exchange failed.", 502);
      const tokenData = await tokenResponse.json() as {
        access_token?: string; error?: string;
      };
      if (!tokenData.access_token || tokenData.error) {
        return fail("GitHub did not issue an access token.", 401);
      }

      const userResponse = await fetch("https://api.github.com/user", {
        headers: {
          Authorization: "Bearer " + tokenData.access_token,
          Accept: "application/vnd.github+json",
          "X-GitHub-Api-Version": "2022-11-28",
          "User-Agent": "WispCloud"
        }
      });
      if (!userResponse.ok) return fail("Could not verify the GitHub account.", 502);
      const user = await userResponse.json() as { login?: string };
      const expectedLogin = String(env.ALLOWED_GITHUB_LOGIN ?? "").toLowerCase();
      if (!user.login || user.login.toLowerCase() !== expectedLogin) {
        return fail("This GitHub account is not authorized for WispCloud.", 403);
      }

      const now = Math.floor(Date.now() / 1000);
      const payload = {
        sub: user.login,
        iat: now,
        exp: now + WISP_TICKET_LIFETIME_SECONDS
      };
      const encodedPayload = base64UrlEncode(new TextEncoder().encode(JSON.stringify(payload)));
      const signature = await crypto.subtle.sign(
        "HMAC",
        await importTicketKey(String(env.WISP_TICKET_SECRET ?? "")),
        new TextEncoder().encode(encodedPayload)
      );
      const ticket = encodedPayload + "." + base64UrlEncode(new Uint8Array(signature));
      const destination = new URL(FRONTEND_URL);
      destination.hash = new URLSearchParams({ wisp_ticket: ticket }).toString();

      return new Response(null, {
        status: 302,
        headers: {
          Location: destination.toString(),
          "Set-Cookie": clearStateCookie,
          "Cache-Control": "no-store",
          "Referrer-Policy": "no-referrer"
        }
      });
    } catch {
      return fail("GitHub sign-in failed unexpectedly. Please try again.", 502);
    }
  }

  return null;
}

interface AccessIdentity {
  email?: string;
}

interface AccessRequestContext extends ExecutionContext {
  access?: {
    getIdentity(): Promise<AccessIdentity | undefined>;
  };
}

const DEFAULT_ALLOWED_ORIGINS = ["https://lillukey.github.io"];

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

async function hasAuthenticatedAccess(
  context: AccessRequestContext
): Promise<boolean> {
  // Cloudflare populates ctx.access only after a hostname-based Access
  // application has authenticated the incoming request.
  if (!context.access) return false;

  try {
    const identity = await context.access.getIdentity();
    return typeof identity?.email === "string" && identity.email.length > 0;
  } catch {
    return false;
  }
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

    const hostBytes = encoder.encode(hostname);
    if (hostBytes.byteLength < 1 || hostBytes.byteLength > 255) {
      throw new Error("SOCKS5 destination hostname must encode to 1–255 bytes.");
    }

    const connectFrame = new Uint8Array(7 + hostBytes.byteLength);
    connectFrame.set([0x05, 0x01, 0x00, 0x03, hostBytes.byteLength], 0);
    connectFrame.set(hostBytes, 5);
    connectFrame[5 + hostBytes.byteLength] = (port >> 8) & 0xff;
    connectFrame[6 + hostBytes.byteLength] = port & 0xff;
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
const DNS_LOOKUP_TIMEOUT_MS = 1500;
const DNS_CLASSIFICATION_CACHE_TTL_MS = 30_000;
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
const OUTBOUND_CONNECT_TIMEOUT_MS = 10_000;

function createAttemptSignal(parent?: AbortSignal): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(OUTBOUND_CONNECT_TIMEOUT_MS);
  return parent ? AbortSignal.any([parent, timeoutSignal]) : timeoutSignal;
}

function parseIPv4(value: string): number | null {
  const octets = value.split(".");
  if (octets.length !== 4) return null;

  let result = 0;
  for (const octet of octets) {
    if (!/^\\d{1,3}$/.test(octet)) return null;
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
  let address = value.toLowerCase().replace(/^\\[|\\]$/g, "");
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
  const address = value.trim().replace(/^\\[|\\]$/g, "").toLowerCase();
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
): Promise<string[]> {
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
    if (!response.ok) return [];

    const result = await response.json() as DnsJsonResponse;
    if (result.Status !== 0 || !Array.isArray(result.Answer)) return [];

    return result.Answer
      .filter(answer => answer.type === recordType && typeof answer.data === "string")
      .map(answer => answer.data!);
  } catch {
    // DNS classification is advisory. A failed lookup leaves normal routing
    // unchanged rather than preventing unrelated destinations from connecting.
    return [];
  }
}

async function shouldUseSocks5First(
  hostname: string,
  signal?: AbortSignal
): Promise<boolean> {
  if (isCloudflareAddress(hostname)) return true;

  // A syntactically valid non-Cloudflare IP literal needs no DNS lookup.
  const normalizedHost = hostname.trim().replace(/\\.$/, "").toLowerCase();
  if (parseIPv4(normalizedHost) !== null || parseIPv6(normalizedHost) !== null) {
    return false;
  }

  const cached = cloudflareClassificationCache.get(normalizedHost);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.isCloudflare;
  }

  // Reuse an in-progress A/AAAA lookup rather than issuing duplicate DNS
  // requests when several streams connect to the same hostname at once.
  let lookup = cloudflareClassificationInflight.get(normalizedHost);
  if (!lookup) {
    lookup = (async () => {
      const [ipv4Addresses, ipv6Addresses] = await Promise.all([
        resolveDnsAddresses(normalizedHost, 1),
        resolveDnsAddresses(normalizedHost, 28)
      ]);
      const isCloudflare = [...ipv4Addresses, ...ipv6Addresses]
        .some(address => isCloudflareAddress(address));

      if (cloudflareClassificationCache.size >= DNS_CLASSIFICATION_CACHE_MAX_ENTRIES) {
        const oldestKey = cloudflareClassificationCache.keys().next().value;
        if (oldestKey !== undefined) cloudflareClassificationCache.delete(oldestKey);
      }
      cloudflareClassificationCache.set(normalizedHost, {
        isCloudflare,
        expiresAt: Date.now() + DNS_CLASSIFICATION_CACHE_TTL_MS
      });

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
    socket = connect({ hostname, port }, { allowHalfOpen: true });
    throwIfAborted(signal);
    await socket.opened;
    throwIfAborted(signal);
    return { socket, readable: socket.readable };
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
      { hostname: upstreamHost, port: upstreamPort },
      { allowHalfOpen: true }
    );
    throwIfAborted(signal);
    await upstreamSocket.opened;
    throwIfAborted(signal);
    const outbound = await negotiateSocks5(upstreamSocket, hostname, port, env);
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
 * Route Cloudflare destinations through SOCKS5 immediately. For other
 * destinations, retain direct TCP first and use SOCKS5 only on direct failure.
 */
async function createOutboundSocket(
  hostname: string,
  port: number,
  env: Env,
  signal?: AbortSignal
): Promise<OutboundConnection> {
  if (await shouldUseSocks5First(hostname, signal)) {
    // Bound both TCP establishment and the SOCKS5 negotiation itself.
    return connectViaSocks5(hostname, port, env, createAttemptSignal(signal));
  }

  throwIfAborted(signal);
  try {
    return await connectDirect(hostname, port, createAttemptSignal(signal));
  } catch (directError) {
    // A client cancellation must not trigger a second outbound attempt.
    if (signal?.aborted) throw directError;

    try {
      return await connectViaSocks5(hostname, port, env, createAttemptSignal(signal));
    } catch (fallbackError) {
      throw new Error(
        `Direct TCP connection to ${hostname}:${port} failed, and SOCKS5 fallback also failed.`,
        { cause: fallbackError }
      );
    }
  }
}

// Cloudflare limits simultaneous outbound connections that are still
// establishing. Established sockets no longer count toward that limit.
// Per-WebSocket limits: cap handshakes separately from established streams.
const MAX_CONNECTING_SOCKETS = 5;
const MAX_ACTIVE_STREAMS_PER_CLIENT = 64;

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
    env: Env,
    ctx: AccessRequestContext
  ): Promise<Response> {
    const oauthResponse = await handleGitHubOAuth(request, env);
    if (oauthResponse) return oauthResponse;

    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Wisp Worker Backup Ready", { status: 200 });
    }

    // Browsers always send Origin for WebSocket handshakes. Reject unknown
    // origins to reduce cross-site WebSocket hijacking and drive-by use.
    if (!isAllowedOrigin(request, env)) {
      return new Response("WebSocket origin is not allowed.", { status: 403 });
    }

    if (String(env.REQUIRE_GITHUB_AUTH ?? "").toLowerCase() === "true") {
      const ticket = new URL(request.url).searchParams.get("ticket") ?? "";
      if (!(await verifyTicket(
        ticket,
        String(env.WISP_TICKET_SECRET ?? ""),
        String(env.ALLOWED_GITHUB_LOGIN ?? "")
      ))) {
        return new Response("A valid GitHub sign-in ticket is required.", { status: 401 });
      }
    }

    // Roll out in two steps: configure a hostname-based Access application,
    // then set REQUIRE_ACCESS=true in the Production Worker variables.
    if (String(env.REQUIRE_ACCESS ?? "").toLowerCase() === "true") {
      if (!(await hasAuthenticatedAccess(ctx))) {
        return new Response("Cloudflare Access authentication is required.", {
          status: 403
        });
      }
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
    const decoder = new TextDecoder();
    let connectingSockets = 0;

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

        try {
          // Cloudflare destinations are routed through SOCKS5 first;
          // all other destinations retain direct-first with SOCKS5 fallback.
          const outbound = await createOutboundSocket(
            hostname,
            port,
            env,
            connectionController.signal
          );
          socket = outbound.socket;
          throwIfAborted(connectionController.signal);

          const writer = socket.writable.getWriter();
          entry = { writer, socket, readable: outbound.readable, closed: false };
          streams.set(streamId, entry);
          pendingConnections.delete(streamId);

          // connect() can return before the TCP handshake completes.
          // Await opened so asynchronous destination/runtime errors are caught.
          await socket.opened;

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
        } catch {
          // Client cancellation is not a connection failure and must not echo CLOSE.
          if (connectionController.signal.aborted) {
            try { void socket?.close().catch(() => {}); } catch {}
          } else if (entry && !entry.closed) {
            closeStream(streamId, 0x04);
          } else if (!entry) {
            try { void socket?.close().catch(() => {}); } catch {}
            sendClose(streamId, 0x04);
          }
        } finally {
          if (pendingConnections.get(streamId) === connectionController) {
            pendingConnections.delete(streamId);
          }
          connectingSockets--;
        }
        return;
      }

      if (packetType === PKT_DATA) {
        const entry = streams.get(streamId);
        if (!entry || entry.closed) return;

        try {
          await entry.writer.write(bytes.subarray(5));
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
        // The peer already sent CLOSE; clean up without echoing another CLOSE.
        closeStream(streamId, bytes.byteLength >= 6 ? view.getUint8(5) : 0x01, false);
      }
    });

    server.addEventListener("close", () => {
      for (const controller of pendingConnections.values()) {
        controller.abort();
      }
      for (const streamId of Array.from(streams.keys())) {
        closeStream(streamId, 0x01, false);
      }
    });

    return new Response(null, { status: 101, webSocket: client });
  },
};
