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
  async fetch(request: Request): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Wisp Worker Backup Ready", { status: 200 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();

    const streams = new Map<number, StreamEntry>();
    const decoder = new TextDecoder();

    // Send initial Wisp v1 CONTINUE packet on stream 0
    server.send(makeContinuePacket(0, BUFFER_SIZE));

    const closeStream = (streamId: number, reason = 0x01) => {
      const entry = streams.get(streamId);
      if (!entry || entry.closed) return;
      entry.closed = true;
      streams.delete(streamId);
      try { entry.writer.close(); } catch {}
      try { entry.socket.close(); } catch {}
      try { server.send(makeClosePacket(streamId, reason)); } catch {}
    };

    server.addEventListener("message", async (event: MessageEvent) => {
      if (!(event.data instanceof ArrayBuffer)) return;
      const bytes = new Uint8Array(event.data);
      if (bytes.byteLength < 5) return;

      const view = new DataView(event.data);
      const packetType = view.getUint8(0);
      const streamId = view.getUint32(1, true);

      // Handle Wisp v2 client INFO probe gracefully
      if (packetType === PKT_INFO) {
        server.send(makeContinuePacket(0, BUFFER_SIZE));
        return;
      }

      if (packetType === PKT_CONNECT) {
        if (bytes.byteLength < 8) return;
        const streamType = view.getUint8(5);
        const port = view.getUint16(6, true);
        const hostname = decoder.decode(bytes.subarray(8));

        if (streamType !== STREAM_TCP || !hostname || !port) {
          server.send(makeClosePacket(streamId, 0x03));
          return;
        }

        try {
          const socket = connect({ hostname, port });
          const writer = socket.writable.getWriter();
          streams.set(streamId, { writer, socket, closed: false });

          // Acknowledge stream creation with buffer credits
          server.send(makeContinuePacket(streamId, BUFFER_SIZE));

          // Pipe TCP socket reads back to the Wisp client
          (async () => {
            const reader = socket.readable.getReader();
            try {
              while (true) {
                const { done, value } = await reader.read();
                if (done) break;
                if (value && value.byteLength > 0) {
                  server.send(makeDataPacket(streamId, value));
                }
              }
              closeStream(streamId, 0x02);
            } catch {
              closeStream(streamId, 0x04);
            } finally {
              try { reader.releaseLock(); } catch {}
            }
          })();
        } catch {
          server.send(makeClosePacket(streamId, 0x04));
        }
        return;
      }

      if (packetType === PKT_DATA) {
        const entry = streams.get(streamId);
        if (!entry || entry.closed) return;
        try {
          await entry.writer.write(bytes.subarray(5));
          server.send(makeContinuePacket(streamId, BUFFER_SIZE));
        } catch {
          closeStream(streamId, 0x04);
        }
        return;
      }

      if (packetType === PKT_CLOSE) {
        closeStream(streamId, bytes.byteLength >= 6 ? view.getUint8(5) : 0x01);
      }
    });

    server.addEventListener("close", () => {
      for (const streamId of Array.from(streams.keys())) {
        closeStream(streamId, 0x01);
      }
    });

    return new Response(null, { status: 101, webSocket: client });
  },
};
