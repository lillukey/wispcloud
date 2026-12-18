import test from "node:test";
import assert from "node:assert/strict";
import { appendPendingData, encodeSocks5Connect, makeContinuePacket, makeDataPacket, parseWispPacket } from "../src/protocol.js";

test("Wisp packet framing uses little-endian stream IDs", () => {
  const packet = parseWispPacket(makeContinuePacket(0x12345678, 128));
  assert.equal(packet.type, 0x03);
  assert.equal(packet.streamId, 0x12345678);
  assert.equal(new DataView(packet.payload.buffer, packet.payload.byteOffset).getUint32(0, true), 128);
});

test("DATA framing preserves payload bytes", () => {
  const packet = parseWispPacket(makeDataPacket(7, new Uint8Array([1, 2, 255])));
  assert.equal(packet.streamId, 7);
  assert.deepEqual([...packet.payload], [1, 2, 255]);
});

test("SOCKS5 CONNECT encodes validated IPv4 and IPv6 literals", () => {
  assert.deepEqual([...encodeSocks5Connect("93.184.216.34", 443)], [5, 1, 0, 1, 93, 184, 216, 34, 1, 187]);
  const v6 = encodeSocks5Connect("2606:4700:4700::1111", 80);
  assert.equal(v6[3], 4);
  assert.equal(v6.length, 22);
  assert.equal(v6[20], 0);
  assert.equal(v6[21], 80);
  assert.throws(() => encodeSocks5Connect("example.com", 443));
});

test("Wisp v2 INFO handshake packets are recognized for the v1 fallback", () => {
  const info = new Uint8Array([0x05, 0, 0, 0, 0, 0x02, 0x00]);
  const packet = parseWispPacket(info);
  assert.equal(packet.type, 0x05);
  assert.equal(packet.streamId, 0);
  assert.deepEqual([...packet.payload], [0x02, 0x00]);
});

test("malformed Wisp packets are rejected", () => {
  assert.throws(() => parseWispPacket(new Uint8Array([1, 2])));
  assert.throws(() => parseWispPacket(new Uint8Array([99, 0, 0, 0, 0])));
});

test("early DATA buffering is bounded and copies payload bytes", () => {
  const pending = { chunks: [], byteLength: 0 };
  const frame = new Uint8Array([1, 2, 3]);
  assert.equal(appendPendingData(pending, frame, 8, 2), true);
  frame[0] = 99;
  assert.deepEqual([...pending.chunks[0]], [1, 2, 3]);
  assert.equal(appendPendingData(pending, new Uint8Array([4, 5, 6]), 8, 2), true);
  assert.equal(pending.byteLength, 6);
  assert.equal(appendPendingData(pending, new Uint8Array([7, 8, 9]), 8, 2), false);
  assert.equal(pending.chunks.length, 2);
});
