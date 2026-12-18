import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { verifyWispTicket } from "../src/auth.js";

const b64url = value => Buffer.from(value).toString("base64url");
async function makeTicket(pair, claims) {
  const header = b64url(JSON.stringify({ alg: "EdDSA", typ: "JWT" }));
  const payload = b64url(JSON.stringify(claims));
  const input = header + "." + payload;
  const signature = await webcrypto.subtle.sign("Ed25519", pair.privateKey, new TextEncoder().encode(input));
  return input + "." + b64url(signature);
}
async function fixture() {
  const pair = await webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const publicKey = Buffer.from(await webcrypto.subtle.exportKey("raw", pair.publicKey)).toString("base64");
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    iss: "halcyon", aud: "wispcloud", sub: "authenticated",
    sid: "a".repeat(64), origin: "https://front.example",
    iat: now, exp: now + 300, jti: "1234567890abcdef"
  };
  return { pair, publicKey, claims };
}

test("ticket verifies with the configured Ed25519 public key and exact Origin", async () => {
  const { pair, publicKey, claims } = await fixture();
  const ticket = await makeTicket(pair, claims);
  const valid = await verifyWispTicket(ticket, { publicKey, origin: claims.origin, cryptoImpl: webcrypto });
  assert.equal(valid.sid, claims.sid);
  assert.equal(await verifyWispTicket(ticket, { publicKey, origin: "https://other.example", cryptoImpl: webcrypto }), null);
});

test("ticket rejects tampering, expiration, and excessive lifetime", async () => {
  const { pair, publicKey, claims } = await fixture();
  const good = await makeTicket(pair, claims);
  const [header, , signature] = good.split(".");
  const altered = header + "." + b64url(JSON.stringify({ ...claims, origin: "https://evil.example" })) + "." + signature;
  assert.equal(await verifyWispTicket(altered, { publicKey, origin: claims.origin, cryptoImpl: webcrypto }), null);
  assert.equal(await verifyWispTicket(await makeTicket(pair, { ...claims, exp: claims.iat - 1 }), {
    publicKey, origin: claims.origin, cryptoImpl: webcrypto
  }), null);
  assert.equal(await verifyWispTicket(await makeTicket(pair, { ...claims, exp: claims.iat + 3600 }), {
    publicKey, origin: claims.origin, cryptoImpl: webcrypto
  }), null);
});
