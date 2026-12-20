import WebSocket from "ws";
import tls from "node:tls";
import { Duplex } from "node:stream";
import { setTimeout as delay } from "node:timers/promises";

const WISP_URL = process.env.WISP_URL ?? "wss://wispcloud.lucas0li0825.workers.dev/";
const EXPECTED_BUILD_ID = process.env.EXPECTED_BUILD_ID ?? "2026-12-20-wisp-early-data-fix";
const ORIGIN = "https://lillukey.github.io";
const STREAM_ID = 1;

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
  for (let attempt = 1; attempt <= 30; attempt++) {
    try {
      const response = await fetch(new URL("healthz", healthUrl), { cache: "no-store" });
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

class WispTcpTunnel extends Duplex {
  constructor() {
    super();
    this.streamId = STREAM_ID;
    this.credits = 0;
    this.writeQueue = [];
    this.sessionReady = false;
    this.sessionReadyResolve = null;
    this.sessionReadyReject = null;
    this.sessionReadyPromise = new Promise((resolve, reject) => {
      this.sessionReadyResolve = resolve;
      this.sessionReadyReject = reject;
    });

    this.ws = new WebSocket(WISP_URL, {
      headers: { Origin: ORIGIN },
      handshakeTimeout: 15000,
      perMessageDeflate: false
    });
    this.ws.on("message", data => this.onPacket(Buffer.from(data)));
    this.ws.on("error", error => {
      if (!this.sessionReady) this.sessionReadyReject(error);
      this.destroy(error);
    });
    this.ws.on("close", (code, reason) => {
      if (!this.destroyed) {
        this.destroy(new Error("Wisp WebSocket closed (" + code + "): " + reason.toString()));
      }
    });
  }

  async openSession() {
    await withTimeout(this.sessionReadyPromise, 15000, "Wisp session handshake");
  }

  openTarget(hostname, port = 443) {
    const host = Buffer.from(hostname, "utf8");
    const packet = Buffer.alloc(8 + host.length);
    packet[0] = 0x01;
    packet.writeUInt32LE(this.streamId, 1);
    packet[5] = 0x01;
    packet.writeUInt16LE(port, 6);
    host.copy(packet, 8);

    // Deliberately do not wait for the stream-specific CONTINUE here.
    // Wisp clients are allowed to send DATA immediately after CONNECT.
    this.ws.send(packet, { binary: true });
  }

  onPacket(packet) {
    if (packet.length < 5) return;
    const type = packet[0];
    const streamId = packet.readUInt32LE(1);

    if (type === 0x03) {
      if (packet.length < 9) return;
      this.credits = packet.readUInt32LE(5);
      if (streamId === 0 && !this.sessionReady) {
        this.sessionReady = true;
        this.sessionReadyResolve();
      }
      this.flushWrites();
      return;
    }

    if (streamId !== this.streamId) return;

    if (type === 0x02) {
      this.push(packet.subarray(5));
    } else if (type === 0x04) {
      const reason = packet.length >= 6 ? packet[5] : -1;
      this.destroy(new Error("Wisp stream closed by server (reason 0x" + reason.toString(16) + ")."));
    }
  }

  _read() {}

  _write(chunk, encoding, callback) {
    const payload = Buffer.isBuffer(chunk) ? Buffer.from(chunk) : Buffer.from(chunk, encoding);
    this.writeQueue.push({ payload, callback });
    this.flushWrites();
  }

  flushWrites() {
    while (this.credits > 0 && this.writeQueue.length > 0 && this.ws.readyState === WebSocket.OPEN) {
      const item = this.writeQueue.shift();
      const packet = Buffer.alloc(5 + item.payload.length);
      packet[0] = 0x02;
      packet.writeUInt32LE(this.streamId, 1);
      item.payload.copy(packet, 5);
      this.credits--;

      this.ws.send(packet, { binary: true }, error => item.callback(error));
    }
  }

  _final(callback) {
    this.closeWispStream();
    callback();
  }

  closeWispStream() {
    if (this.ws.readyState === WebSocket.OPEN) {
      const packet = Buffer.alloc(6);
      packet[0] = 0x04;
      packet.writeUInt32LE(this.streamId, 1);
      packet[5] = 0x01;
      this.ws.send(packet, { binary: true }, () => this.ws.close());
    } else if (this.ws.readyState !== WebSocket.CLOSED) {
      this.ws.terminate();
    }
  }

  _destroy(error, callback) {
    this.closeWispStream();
    callback(error);
  }
}

async function testHttpsThroughWisp(hostname, path) {
  const tunnel = new WispTcpTunnel();
  let tlsSocket;

  try {
    await tunnel.openSession();
    tunnel.openTarget(hostname);

    // Starting TLS immediately after CONNECT exercises the early-DATA race:
    // ClientHello can arrive before the Worker finishes SOCKS5 setup.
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

    const responseHeadersPromise = new Promise((resolve, reject) => {
      let received = Buffer.alloc(0);
      const onError = error => reject(error);
      tlsSocket.once("error", onError);
      tlsSocket.on("data", chunk => {
        received = Buffer.concat([received, chunk]);
        const headerEnd = received.indexOf("\r\n\r\n");
        if (headerEnd !== -1) {
          tlsSocket.off("error", onError);
          resolve(received.subarray(0, headerEnd).toString("latin1"));
        }
        if (received.length > 128 * 1024) {
          reject(new Error(hostname + " returned oversized HTTP headers"));
        }
      });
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

    console.log("PASS " + hostname + ": " + statusLine + "; TLS " +
      tlsSocket.getProtocol() + "; ALPN " + (tlsSocket.alpnProtocol || "none"));
  } finally {
    tlsSocket?.destroy();
    if (!tlsSocket) tunnel.destroy();
  }
}

await waitForDeployment();
for (const [hostname, path] of [
  ["www.cloudflare.com", "/cdn-cgi/trace"],
  ["github.com", "/"]
]) {
  await testHttpsThroughWisp(hostname, path);
}
