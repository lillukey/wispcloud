import { generateKeyPairSync } from "node:crypto";
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const publicDer = publicKey.export({ format: "der", type: "spki" });
const privateDer = privateKey.export({ format: "der", type: "pkcs8" });
console.log("Cloudflare Worker AUTH_PUBLIC_KEY (raw Ed25519 public key, base64):");
console.log(publicDer.subarray(-32).toString("base64"));
console.log("\nHalcyon Render HALCYON_WISP_SIGNING_PRIVATE_KEY_B64 (PKCS8 DER, base64):");
console.log(privateDer.toString("base64"));
console.log("\nKeep the private key only in Halcyon's environment. Do not commit it.");
