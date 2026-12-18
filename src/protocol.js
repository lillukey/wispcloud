import { ipAddressBytes } from "./security.js";
export function makeContinuePacket(streamId, remaining) {
  const out = new Uint8Array(9), view = new DataView(out.buffer);
  view.setUint8(0, 0x03); view.setUint32(1, streamId, true); view.setUint32(5, remaining, true);
  return out;
}
export function makeClosePacket(streamId, reason) {
  const out = new Uint8Array(6), view = new DataView(out.buffer);
  view.setUint8(0, 0x04); view.setUint32(1, streamId, true); view.setUint8(5, reason);
  return out;
}
export function makeDataPacket(streamId, payload) {
  const bytes = payload instanceof Uint8Array ? payload : new Uint8Array(payload);
  const out = new Uint8Array(5 + bytes.byteLength), view = new DataView(out.buffer);
  view.setUint8(0, 0x02); view.setUint32(1, streamId, true); out.set(bytes, 5);
  return out;
}
export function parseWispPacket(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  if (bytes.byteLength < 5) throw new Error("Wisp packet is too short.");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const type = view.getUint8(0), streamId = view.getUint32(1, true);
  if (![1, 2, 3, 4, 5].includes(type)) throw new Error("Unknown Wisp packet type.");
  if (type === 1 && bytes.byteLength < 8) throw new Error("CONNECT packet is too short.");
  if (type === 3 && bytes.byteLength < 9) throw new Error("CONTINUE packet is too short.");
  if (type === 4 && bytes.byteLength < 6) throw new Error("CLOSE packet is too short.");
  if (type === 5 && bytes.byteLength < 7) throw new Error("INFO packet is too short.");
  return { type, streamId, payload: bytes.subarray(5) };
}
export function encodeSocks5Connect(host, port) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("SOCKS5 destination port is invalid.");
  const { atyp, bytes } = ipAddressBytes(host);
  const out = new Uint8Array(4 + bytes.byteLength + 2);
  out.set([0x05, 0x01, 0x00, atyp], 0); out.set(bytes, 4);
  out[out.length - 2] = (port >> 8) & 0xff; out[out.length - 1] = port & 0xff;
  return out;
}

/** Queue early DATA frames while a CONNECT is still resolving/opening.
 * Copies payload bytes so the caller can safely reuse its WebSocket frame.
 */
export function appendPendingData(pending, payload, maxBytes, maxPackets = 128) {
  const bytes = payload instanceof Uint8Array ? payload : new Uint8Array(payload);
  if (pending.chunks.length >= maxPackets || pending.byteLength + bytes.byteLength > maxBytes) {
    return false;
  }
  pending.chunks.push(bytes.slice());
  pending.byteLength += bytes.byteLength;
  return true;
}
