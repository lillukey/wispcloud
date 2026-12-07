import { connect } from "cloudflare:sockets";

interface StreamEntry {
  writer: WritableStreamDefaultWriter<Uint8Array>;
  socket: Socket;
  closed: boolean;
}

const PKT_CONNECT = 0x01;
const PKT_DATA = 0x02;
const PKT_CONTINUE = 0x03;
const PKT_CLOSE = 0x04;
const PKT_INFO = 0x05;

const STREAM_TCP = 0x01;
const BUFFER_SIZE = 128;

// Optional Cloudflare Worker environment bindings:
// UPSTREAM_HOST: hostname of an external TCP/SNI relay
// UPSTREAM_PORT: relay port (defaults to 443 when omitted or invalid)
const DEFAULT_UPSTREAM_PORT = 443;

interface Env {
  UPSTREAM_HOST?: string;
  UPSTREAM_PORT?: string | number;
}

/**
 * Open the requested destination directly first. If Cloudflare rejects the
 * direct outbound socket, retry through the configured external SNI relay.
 *
 * The fallback is a raw TCP stream: the client's original TLS ClientHello,
 * including its original SNI value, is forwarded unchanged by the Wisp
 * DATA/readable piping below. The upstream must therefore be an SNI-aware
 * TCP relay, not an ordinary HTTPS website.
 */
async function createOutboundSocket(
  hostname: string,
  port: number,
  env: Env
): Promise<Socket> {
  let directSocket: Socket | undefined;

  try {
    directSocket = connect({ hostname, port }, { allowHalfOpen: true });
    await directSocket.opened;
    return directSocket;
  } catch (directError) {
    try { await directSocket?.close(); } catch {}

    const upstreamHost = String(env.UPSTREAM_HOST ?? "").trim();
    if (!upstreamHost) {
      throw directError;
    }

    const configuredPort = Number(env.UPSTREAM_PORT);
    const upstreamPort =
      Number.isInteger(configuredPort) && configuredPort > 0 && configuredPort <= 65535
        ? configuredPort
        : DEFAULT_UPSTREAM_PORT;

    let fallbackSocket: Socket | undefined;
    try {
      fallbackSocket = connect(
        { hostname: upstreamHost, port: upstreamPort },
        { allowHalfOpen: true }
      );
      await fallbackSocket.opened;
      return fallbackSocket;
    } catch (fallbackError) {
      try { await fallbackSocket?.close(); } catch {}
      throw new Error(
        `Direct TCP connection to ${hostname}:${port} failed, and upstream relay ${upstreamHost}:${upstreamPort} also failed.`,
        { cause: fallbackError }
      );
    }
  }
}

// Cloudflare limits simultaneous outbound connections that are still
// establishing. Established sockets no longer count toward that limit.
// Keep one slot free; this is NOT a cap on established TCP streams.
const MAX_CONNECTING_SOCKETS = 5;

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
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Wisp Worker Backup Ready", { status: 200 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    // Workers on compatibility dates >= 2026-03-17 deliver incoming
    // binary WebSocket frames as Blob by default. Wisp parses ArrayBuffer.
    // Set this before accept() so every Wisp packet reaches the parser.
    server.binaryType = "arraybuffer";
    server.accept();

    const streams = new Map<number, StreamEntry>();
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
        if (bytes.byteLength < 8 || streams.has(streamId)) {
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

        // Reject excess handshakes promptly instead of queueing them in-runtime.
        if (connectingSockets >= MAX_CONNECTING_SOCKETS) {
          sendClose(streamId, 0x03);
          return;
        }

        connectingSockets++;
        let socket: Socket | undefined;
        let entry: StreamEntry | undefined;

        try {
          // Try the requested destination first, then the configured external
          // SNI relay if Cloudflare rejects the direct outbound connection.
          socket = await createOutboundSocket(hostname, port, env);
          const writer = socket.writable.getWriter();
          entry = { writer, socket, closed: false };
          streams.set(streamId, entry);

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
              reader = socket!.readable.getReader();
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
          // A blocked destination or failed TCP handshake closes only this stream.
          if (entry && !entry.closed) {
            closeStream(streamId, 0x04);
          } else if (!entry) {
            try { void socket?.close().catch(() => {}); } catch {}
            sendClose(streamId, 0x04);
          }
        } finally {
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
        // The peer already sent CLOSE; clean up without echoing another CLOSE.
        closeStream(streamId, bytes.byteLength >= 6 ? view.getUint8(5) : 0x01, false);
      }
    });

    server.addEventListener("close", () => {
      for (const streamId of Array.from(streams.keys())) {
        closeStream(streamId, 0x01, false);
      }
    });

    return new Response(null, { status: 101, webSocket: client });
  },
};
