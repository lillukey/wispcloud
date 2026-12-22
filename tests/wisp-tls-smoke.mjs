import WebSocket from "ws";
import tls from "node:tls";
import assert from "node:assert/strict";
import {
  MAX_OUTBOUND_CONNECT_ATTEMPTS_PER_SESSION,
  createConnectAttemptBudget,
  parseSocks5FirstDomains,
  shouldUseSocks5First
} from "../src/subrequest-budget.mjs";
import http2 from "node:http2";
import { Duplex } from "node:stream";
import { setTimeout as delay } from "node:timers/promises";

const WISP_URL = process.env.WISP_URL ?? "wss://wispcloud.lucas0li0825.workers.dev/";
const EXPECTED_BUILD_ID = process.env.EXPECTED_BUILD_ID ?? "2026-12-20-wisp-subrequest-rotation-v1";
const ORIGIN = "https://lillukey.github.io";
const MAX_DATA_FRAME_PAYLOAD = 256;

function verifySubrequestBudgetAndSocks5FirstRouting() {
  const domains = parseSocks5FirstDomains("");
  assert.equal(MAX_OUTBOUND_CONNECT_ATTEMPTS_PER_SESSION, 42);
  assert.equal(shouldUseSocks5First("cdn.discordapp.com", domains), true);
  assert.equal(shouldUseSocks5First("mystery-game-tile.poki.io", domains), true);
  assert.equal(shouldUseSocks5First("www.poki.com", domains), true);
  assert.equal(shouldUseSocks5First("www.github.com", domains), false);

  const budget = createConnectAttemptBudget();
  for (let attempt = 0; attempt < 42; attempt++) assert.equal(budget.tryConsume(), true);
  assert.equal(budget.attempts, 42);
  assert.equal(budget.tryConsume(), false);
  console.log("PASS per-session 42-connect ceiling and SOCKS5-first suffix routing");
}

function withTimeout(promise, milliseconds, label) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(label + " timed out after " + milliseconds + "ms")), milliseconds);
    })
  ]).finally(() => clearTimeout(timer));
}

async function waitForDeployment() {
  const healthUrl = WISP_URL.replace(/^wss:/, "https:").replace(/^ws:/, "http:");
  let lastError;
  for (let attempt = 1; attempt <= 150; attempt++) {
    try {
      const response = await fetch(new URL("/healthz", healthUrl), {
        cache: "no-store",
        signal: AbortSignal.timeout(5000)
      });
      const health = await response.json();
      if (response.ok && health.ok && health.buildId === EXPECTED_BUILD_ID) {
        console.log("Worker deployment confirmed: " + health.buildId);
        return;
      }
      lastError = new Error("Worker is running build " + (health.buildId ?? "unknown"));
    } catch (error) {
      lastError = error;
    }
    await delay(2000);
  }
  throw new Error("Worker deployment was not confirmed: " + (lastError?.message ?? "unknown error"));
}

function waitForClose(stream) {
  if (stream.closed) return Promise.resolve();
  return new Promise(resolve => {
    stream.once("close", resolve);
    stream.destroy();
  });
}

class WispSession {
  constructor() {
    this.streams = new Map();
    this.initialCredits = 0;
    this.ready = false;
    this.closed = false;
    this.readyResolve = null;
    this.readyReject = null;
    this.readyPromise = new Promise((resolve, reject) => {
      this.readyResolve = resolve;
      this.readyReject = reject;
    });

    this.ws = new WebSocket(WISP_URL, {
      headers: { Origin: ORIGIN },
      handshakeTimeout: 15000,
      perMessageDeflate: false
    });
    this.ws.on("message", data => this.onPacket(Buffer.from(data)));
    this.ws.on("error", error => this.fail(error));
    this.ws.on("close", (code, reason) => {
      this.fail(new Error("Wisp WebSocket closed (" + code + "): " + reason.toString()));
    });
  }

  async open() {
    await withTimeout(this.readyPromise, 15000, "Wisp session handshake");
  }

  fail(error) {
    if (this.closed) return;
    this.closed = true;
    if (!this.ready) this.readyReject(error);
    for (const stream of this.streams.values()) {
      stream.peerClosed = true;
      stream.destroy(error);
    }
    this.streams.clear();
  }

  onPacket(packet) {
    if (packet.length < 5) return;
    const type = packet[0];
    const streamId = packet.readUInt32LE(1);

    if (type === 0x03) {
      if (packet.length < 9) return;
      const credits = packet.readUInt32LE(5);
      if (streamId === 0) {
        this.initialCredits = credits;
        if (!this.ready) {
          this.ready = true;
          this.readyResolve();
        }
      } else {
        this.streams.get(streamId)?.onContinue(credits);
      }
      return;
    }

    const stream = this.streams.get(streamId);
    if (!stream) return;

    if (type === 0x02) {
      stream.push(packet.subarray(5));
    } else if (type === 0x04) {
      const reason = packet.length >= 6 ? packet[5] : 0x01;
      stream.onRemoteClose(reason);
    }
  }

  createStream(streamId, hostname, port = 443) {
    if (!this.ready || this.closed) {
      throw new Error("Cannot create a Wisp stream before the session is ready.");
    }
    if (this.streams.has(streamId)) {
      throw new Error("Duplicate Wisp stream ID: " + streamId);
    }

    const stream = new WispTunnelStream(this, streamId, this.initialCredits);
    this.streams.set(streamId, stream);

    const host = Buffer.from(hostname, "utf8");
    const packet = Buffer.alloc(8 + host.length);
    packet[0] = 0x01;
    packet.writeUInt32LE(streamId, 1);
    packet[5] = 0x01;
    packet.writeUInt16LE(port, 6);
    host.copy(packet, 8);

    this.ws.send(packet, { binary: true }, error => {
      if (error && !stream.destroyed) stream.destroy(error);
    });
    return stream;
  }

  closeStream(streamId) {
    const stream = this.streams.get(streamId);
    if (!stream) return Promise.resolve();
    this.streams.delete(streamId);

    if (this.closed || this.ws.readyState !== WebSocket.OPEN) {
      return Promise.resolve();
    }

    const packet = Buffer.alloc(6);
    packet[0] = 0x04;
    packet.writeUInt32LE(streamId, 1);
    packet[5] = 0x01;

    return new Promise(resolve => {
      this.ws.send(packet, { binary: true }, () => resolve());
    });
  }

  async close() {
    const activeStreams = Array.from(this.streams.values());
    await Promise.all(activeStreams.map(waitForClose));
    this.closed = true;

    if (this.ws.readyState === WebSocket.OPEN) {
      this.ws.close();
    } else if (this.ws.readyState !== WebSocket.CLOSED) {
      this.ws.terminate();
    }
  }
}

class WispTunnelStream extends Duplex {
  constructor(session, streamId, initialCredits) {
    super();
    this.session = session;
    this.streamId = streamId;
    this.credits = initialCredits;
    this.streamReady = false;
    this.sentBeforeStreamReady = 0;
    this.writeQueue = [];
    this.peerClosed = false;
    this.closeSent = false;
  }

  onContinue(credits) {
    this.streamReady = true;
    this.credits = credits;
    this.flushWrites();
  }

  onRemoteClose(reason) {
    this.peerClosed = true;
    this.session.streams.delete(this.streamId);
    if (reason === 0x02) {
      // End the readable side without discarding response bytes already buffered.
      this.push(null);
      this.end();
    } else {
      this.destroy(new Error("Wisp stream closed by server (reason 0x" + reason.toString(16) + ")."));
    }
  }

  _read() {}

  _write(chunk, encoding, callback) {
    if (this.peerClosed || this.session.closed) {
      callback(new Error("Wisp stream is closed."));
      return;
    }
    const payload = Buffer.isBuffer(chunk) ? Buffer.from(chunk) : Buffer.from(chunk, encoding);
    const chunks = [];
    for (let offset = 0; offset < payload.length; offset += MAX_DATA_FRAME_PAYLOAD) {
      chunks.push(payload.subarray(offset, offset + MAX_DATA_FRAME_PAYLOAD));
    }
    if (chunks.length === 0) {
      callback();
      return;
    }

    // Split large TLS writes across multiple Wisp DATA packets. This exercises
    // ordered pre-connect buffering rather than relying on a single DATA frame.
    let remaining = chunks.length;
    let finished = false;
    const completeChunk = error => {
      if (finished) return;
      if (error) {
        finished = true;
        callback(error);
        return;
      }
      remaining--;
      if (remaining === 0) {
        finished = true;
        callback();
      }
    };
    for (const part of chunks) {
      this.writeQueue.push({ payload: part, callback: completeChunk });
    }
    this.flushWrites();
  }

  flushWrites() {
    while (
      !this.destroyed &&
      this.credits > 0 &&
      this.writeQueue.length > 0 &&
      this.session.ws.readyState === WebSocket.OPEN
    ) {
      const item = this.writeQueue.shift();
      const packet = Buffer.alloc(5 + item.payload.length);
      packet[0] = 0x02;
      packet.writeUInt32LE(this.streamId, 1);
      item.payload.copy(packet, 5);
      this.credits--;

      if (!this.streamReady) this.sentBeforeStreamReady++;
      this.session.ws.send(packet, { binary: true }, error => item.callback(error));
    }
  }

  closeLocally() {
    if (this.closeSent || this.peerClosed || this.session.closed) return Promise.resolve();
    this.closeSent = true;
    return this.session.closeStream(this.streamId);
  }

  _final(callback) {
    this.closeLocally().then(() => callback(), () => callback());
  }

  _destroy(error, callback) {
    this.closeLocally().then(() => callback(error), () => callback(error));
  }
}

async function testHttpsThroughWisp(session, streamId, hostname, path) {
  const tunnel = session.createStream(streamId, hostname);
  let tlsSocket;

  try {
    tlsSocket = tls.connect({
      socket: tunnel,
      servername: hostname,
      rejectUnauthorized: true,
      ALPNProtocols: ["http/1.1"]
    });

    await withTimeout(new Promise((resolve, reject) => {
      tlsSocket.once("secureConnect", resolve);
      tlsSocket.once("error", reject);
    }), 20000, hostname + " TLS handshake");

    if (tunnel.sentBeforeStreamReady < 1) {
      throw new Error(hostname + " test did not send TLS data before Wisp stream readiness.");
    }

    const responseHeadersPromise = new Promise((resolve, reject) => {
      let received = Buffer.alloc(0);
      const cleanup = () => {
        tlsSocket.off("error", onError);
        tlsSocket.off("data", onData);
      };
      const onError = error => {
        cleanup();
        reject(error);
      };
      const onData = chunk => {
        received = Buffer.concat([received, chunk]);
        const headerEnd = received.indexOf("\r\n\r\n");
        if (headerEnd !== -1) {
          cleanup();
          resolve(received.subarray(0, headerEnd).toString("latin1"));
        } else if (received.length > 128 * 1024) {
          cleanup();
          reject(new Error(hostname + " returned oversized HTTP headers"));
        }
      };
      tlsSocket.on("error", onError);
      tlsSocket.on("data", onData);
    });

    tlsSocket.write(
      "GET " + path + " HTTP/1.1\r\nHost: " + hostname + "\r\n" +
      "User-Agent: WispCloud-TLS-Integration-Test/1.0\r\n" +
      "Accept: */*\r\nConnection: close\r\n\r\n"
    );

    const responseHeaders = await withTimeout(responseHeadersPromise, 15000, hostname + " HTTP response");
    const statusLine = responseHeaders.split("\r\n", 1)[0];
    const match = statusLine.match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})\b/);
    const status = match ? Number(match[1]) : 0;
    if (status < 200 || status >= 400) {
      throw new Error(hostname + " returned unexpected status: " + statusLine);
    }

    console.log("PASS " + hostname + ": " + statusLine +
      "; TLS " + tlsSocket.getProtocol() +
      "; ALPN " + (tlsSocket.alpnProtocol || "none") +
      "; early DATA packets " + tunnel.sentBeforeStreamReady);
  } finally {
    if (tlsSocket && !tlsSocket.destroyed) tlsSocket.destroy();
    await waitForClose(tunnel);
  }
}

async function testTlsHandshakeOnlyThroughWisp(session, streamId, hostname) {
  const tunnel = session.createStream(streamId, hostname);
  let tlsSocket;

  try {
    tlsSocket = tls.connect({
      socket: tunnel,
      servername: hostname,
      rejectUnauthorized: true,
      ALPNProtocols: ["http/1.1"]
    });
    await withTimeout(new Promise((resolve, reject) => {
      tlsSocket.once("secureConnect", resolve);
      tlsSocket.once("error", reject);
    }), 20000, hostname + " SOCKS5-first TLS handshake");

    if (tunnel.sentBeforeStreamReady < 1) {
      throw new Error(hostname + " did not exercise early DATA buffering.");
    }
    console.log("PASS SOCKS5-first TLS handshake: " + hostname +
      "; TLS " + tlsSocket.getProtocol() +
      "; early DATA packets " + tunnel.sentBeforeStreamReady);
  } finally {
    if (tlsSocket && !tlsSocket.destroyed) tlsSocket.destroy();
    await waitForClose(tunnel);
  }
}

async function testHttp2ThroughWisp(session, streamId, hostname, path) {
  const tunnel = session.createStream(streamId, hostname);
  const tlsSocket = tls.connect({
    socket: tunnel,
    servername: hostname,
    rejectUnauthorized: true,
    ALPNProtocols: ["h2"]
  });
  let client;

  try {
    await withTimeout(new Promise((resolve, reject) => {
      tlsSocket.once("secureConnect", resolve);
      tlsSocket.once("error", reject);
    }), 20000, hostname + " HTTP/2 TLS handshake");

    if (tlsSocket.alpnProtocol !== "h2") {
      throw new Error(hostname + " did not negotiate HTTP/2; ALPN was " + tlsSocket.alpnProtocol);
    }
    if (tunnel.sentBeforeStreamReady < 2) {
      throw new Error(hostname + " HTTP/2 ClientHello was not split across early Wisp DATA packets.");
    }

    client = http2.connect("https://" + hostname, {
      createConnection: () => tlsSocket
    });

    const statusCode = await withTimeout(new Promise((resolve, reject) => {
      const request = client.request({ ":method": "GET", ":path": path });
      let status = 0;
      request.on("response", headers => {
        status = Number(headers[":status"] ?? 0);
      });
      request.on("data", () => {});
      request.on("error", reject);
      request.on("end", () => resolve(status));
      client.once("error", reject);
      request.end();
    }), 20000, hostname + " HTTP/2 response");

    if (statusCode < 200 || statusCode >= 400) {
      throw new Error(hostname + " HTTP/2 returned unexpected status " + statusCode);
    }

    console.log("PASS " + hostname + ": HTTP/2 " + statusCode +
      "; TLS " + tlsSocket.getProtocol() +
      "; early DATA packets " + tunnel.sentBeforeStreamReady);
  } finally {
    if (client && !client.destroyed) client.destroy();
    if (!tlsSocket.destroyed) tlsSocket.destroy();
    await waitForClose(tunnel);
  }
}

async function testHighConcurrencyBurst(session) {
  const targets = [
    { hostname: "cloudflare.com", path: "/" },
    { hostname: "github.com", path: "/" },
    { hostname: "example.com", path: "/" },
    { hostname: "en.wikipedia.org", path: "/wiki/Main_Page" }
  ];
  // Keep this networked burst below the 42-connect per-session rotation
  // ceiling even when each non-SOCKS5-first destination needs two attempts.
  const totalStreams = 16;
  const cancelCount = 4;

  function createRequest(streamId, hostname, path) {
    const tunnel = session.createStream(streamId, hostname);
    const tlsSocket = tls.connect({
      socket: tunnel,
      servername: hostname,
      rejectUnauthorized: true,
      ALPNProtocols: ["http/1.1"]
    });

    const handshake = withTimeout(new Promise((resolve, reject) => {
      tlsSocket.once("secureConnect", resolve);
      tlsSocket.once("error", reject);
    }), 45000, hostname + " burst TLS handshake");
    // A request intentionally cancelled while queued will reject its handshake.
    handshake.catch(() => {});

    return {
      tunnel,
      tlsSocket,
      async run() {
        try {
          await handshake;
          if (tunnel.sentBeforeStreamReady < 2) {
            throw new Error(hostname + " burst request did not exercise multi-packet early Wisp DATA.");
          }

          const headersPromise = new Promise((resolve, reject) => {
            let received = Buffer.alloc(0);
            const cleanup = () => {
              tlsSocket.off("error", onError);
              tlsSocket.off("data", onData);
            };
            const onError = error => {
              cleanup();
              reject(error);
            };
            const onData = chunk => {
              received = Buffer.concat([received, chunk]);
              const headerEnd = received.indexOf("\r\n\r\n");
              if (headerEnd !== -1) {
                cleanup();
                resolve(received.subarray(0, headerEnd).toString("latin1"));
              } else if (received.length > 128 * 1024) {
                cleanup();
                reject(new Error(hostname + " returned oversized burst response headers"));
              }
            };
            tlsSocket.on("error", onError);
            tlsSocket.on("data", onData);
          });

          tlsSocket.write(
            "GET " + path + " HTTP/1.1\r\nHost: " + hostname + "\r\n" +
            "User-Agent: WispCloud-Burst-Regression/1.0\r\n" +
            "Accept: */*\r\nConnection: close\r\n\r\n"
          );

          const headers = await withTimeout(headersPromise, 30000, hostname + " burst HTTP response");
          const statusLine = headers.split("\r\n", 1)[0];
          const match = statusLine.match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})\b/);
          const status = match ? Number(match[1]) : 0;
          if (status < 200 || status >= 400) {
            throw new Error(hostname + " burst request returned unexpected status: " + statusLine);
          }

          return { hostname, statusLine, protocol: tlsSocket.getProtocol() };
        } finally {
          if (!tlsSocket.destroyed) tlsSocket.destroy();
          await waitForClose(tunnel);
        }
      },
      async cancel() {
        if (!tlsSocket.destroyed) tlsSocket.destroy();
        if (!tunnel.destroyed) tunnel.destroy();
        await waitForClose(tunnel);
      }
    };
  }

  const requests = Array.from({ length: totalStreams }, (_, index) => {
    const target = targets[index % targets.length];
    return createRequest(100 + index, target.hostname, target.path);
  });

  // All CONNECT and initial TLS DATA packets are sent before cancellation.
  // The six setup slots are occupied, so the tail of this burst is queued.
  await delay(10);
  const cancelled = requests.slice(-cancelCount);
  const stillWaiting = cancelled.filter(request =>
    !request.tunnel.streamReady && !request.tunnel.peerClosed
  ).length;
  if (stillWaiting !== cancelCount) {
    throw new Error("Expected all " + cancelCount + " tail streams to still be queued/connecting; observed " + stillWaiting);
  }
  await Promise.all(cancelled.map(request => request.cancel()));

  const survivors = requests.slice(0, -cancelCount);
  const results = await Promise.all(survivors.map(request => request.run()));
  const byDomain = new Map();
  for (const result of results) {
    byDomain.set(result.hostname, (byDomain.get(result.hostname) ?? 0) + 1);
  }

  for (const target of targets) {
    if ((byDomain.get(target.hostname) ?? 0) === 0) {
      throw new Error("Burst regression did not complete a TLS request for " + target.hostname);
    }
  }

  console.log(
    "PASS burst: " + totalStreams + " simultaneous CONNECTs; " +
    cancelled.length + " queued cancellations; " + results.length +
    " TLS + HTTP responses across " + targets.length + " domains"
  );
  for (const [hostname, count] of byDomain) {
    console.log("  " + hostname + ": " + count + " completed");
  }
}

verifySubrequestBudgetAndSocks5FirstRouting();

await waitForDeployment();

const session = new WispSession();
try {
  await session.open();

  // Exercise a client cancellation while its outbound stream is starting.
  const cancelled = session.createStream(1, "example.com");
  await waitForClose(cancelled);

  // Both TLS handshakes run concurrently on separate streams of one WebSocket.
  await Promise.all([
    testHttpsThroughWisp(session, 2, "www.cloudflare.com", "/cdn-cgi/trace"),
    testHttpsThroughWisp(session, 3, "github.com", "/")
  ]);

  // Verify SNI and ALPN negotiation through a real HTTP/2 request.
  await testHttp2ThroughWisp(session, 4, "cloudflare.com", "/");

  // These destinations match the default SOCKS5-first suffixes and should use
  // one outbound connect() call rather than a rejected direct attempt + SOCKS5.
  await Promise.all([
    testTlsHandshakeOnlyThroughWisp(session, 5, "cdn.discordapp.com"),
    testTlsHandshakeOnlyThroughWisp(session, 6, "www.poki.com")
  ]);

  // Exercise far more concurrent TLS connections than the six-slot setup cap.
  await testHighConcurrencyBurst(session);
} finally {
  await session.close();
}
