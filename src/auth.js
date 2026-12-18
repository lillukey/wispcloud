function decodeBase64Url(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("Invalid base64url value.");
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}
function decodeJsonPart(value) {
  return JSON.parse(new TextDecoder().decode(decodeBase64Url(value)));
}
export async function verifyWispTicket(token, options = {}) {
  try {
    if (typeof token !== "string" || token.length > 4096) return null;
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const [encodedHeader, encodedPayload, encodedSignature] = parts;
    const header = decodeJsonPart(encodedHeader);
    const claims = decodeJsonPart(encodedPayload);
    if (!header || header.alg !== "EdDSA" || header.typ !== "JWT") return null;
    if (!claims || typeof claims !== "object" || Array.isArray(claims)) return null;
    const issuer = options.issuer || "halcyon";
    const audience = options.audience || "wispcloud";
    const origin = options.origin;
    const now = Math.floor((options.nowMs ?? Date.now()) / 1000);
    const maxTtl = Math.min(600, Math.max(30, Number(options.maxTtlSeconds) || 300));
    if (
      claims.iss !== issuer || claims.aud !== audience ||
      typeof claims.origin !== "string" || claims.origin !== origin ||
      typeof claims.sub !== "string" || !claims.sub ||
      typeof claims.sid !== "string" || !/^[a-f0-9]{64}$/.test(claims.sid) ||
      typeof claims.jti !== "string" || claims.jti.length < 16 ||
      !Number.isInteger(claims.iat) || !Number.isInteger(claims.exp) ||
      claims.iat > now + 30 || claims.exp <= now ||
      claims.exp <= claims.iat || claims.exp - claims.iat > maxTtl
    ) return null;
    if (typeof options.publicKey !== "string" || !options.publicKey) return null;
    const rawKey = Uint8Array.from(atob(options.publicKey), char => char.charCodeAt(0));
    if (rawKey.byteLength !== 32) return null;
    const cryptoImpl = options.cryptoImpl || globalThis.crypto;
    const key = await cryptoImpl.subtle.importKey("raw", rawKey, { name: "Ed25519" }, false, ["verify"]);
    const signature = decodeBase64Url(encodedSignature);
    const signingInput = new TextEncoder().encode(encodedHeader + "." + encodedPayload);
    const valid = await cryptoImpl.subtle.verify({ name: "Ed25519" }, key, signature, signingInput);
    return valid ? claims : null;
  } catch {
    return null;
  }
}
