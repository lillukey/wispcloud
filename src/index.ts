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

// Optional SOCKS5 upstream bindings. The fallback port defaults to 1080.
const DEFAULT_UPSTREAM_PORT = 1080;

interface Env {
  UPSTREAM_HOST?: string;
  UPSTREAM_PORT?: string | number;
  UPSTREAM_USER?: string;
  UPSTREAM_PASS?: string;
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
): Promise<Socket> {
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

  // A stream read is allowed to return bytes beyond the requested reply.
  // Replay those bytes before the socket's remaining readable stream.
  if (readState.remaining.byteLength > 0) {
    const buffered = readState.remaining;
    const originalReadable = socket.readable;
    let sourceReader: ReadableStreamDefaultReader<Uint8Array> | undefined;
    let replayBuffered = true;

    const replayReadable = new ReadableStream<Uint8Array>({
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

    const socketWithBufferedReadable = Object.create(socket) as Socket;
    Object.defineProperty(socketWithBufferedReadable, "readable", {
      configurable: true,
      value: replayReadable
    });
    return socketWithBufferedReadable;
  }

  return socket;
}

/**
 * Try the requested destination directly first. If that connection fails,
 * connect to the configured SOCKS5 proxy and tunnel the destination through it.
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

    const rawUpstreamPort = env.UPSTREAM_PORT;
    const upstreamPort =
      rawUpstreamPort === undefined || String(rawUpstreamPort).trim() === ""
        ? DEFAULT_UPSTREAM_PORT
        : Number(rawUpstreamPort);

    if (!Number.isInteger(upstreamPort) || upstreamPort < 1 || upstreamPort > 65535) {
      throw new Error("UPSTREAM_PORT must be an integer between 1 and 65535.");
    }

    let fallbackSocket: Socket | undefined;
    try {
      fallbackSocket = connect(
        { hostname: upstreamHost, port: upstreamPort },
        { allowHalfOpen: true }
      );
      await fallbackSocket.opened;
      return await negotiateSocks5(fallbackSocket, hostname, port, env);
    } catch (fallbackError) {
      try { await fallbackSocket?.close(); } catch {}
      throw new Error(
        `Direct TCP connection to ${hostname}:${port} failed, and SOCKS5 upstream ${upstreamHost}:${upstreamPort} failed.`,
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
