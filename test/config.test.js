import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const configUrl = new URL("../wrangler.jsonc", import.meta.url);
const readmeUrl = new URL("../README.md", import.meta.url);

const [configText, readme] = await Promise.all([
  readFile(configUrl, "utf8"),
  readFile(readmeUrl, "utf8"),
]);

const config = JSON.parse(configText);

test("Halcyon deploys to its dedicated halcyonwisp Worker", () => {
  assert.equal(config.name, "halcyonwisp");
  assert.equal(config.main, "src/index.ts");
  assert.equal(config.workers_dev, true);

  // Keep the secure-by-default authentication and Origin configuration intact.
  assert.equal(config.vars.ALLOWED_ORIGINS, "");
  assert.equal(config.vars.AUTH_ISSUER, "halcyon");
  assert.equal(config.vars.AUTH_AUDIENCE, "wispcloud");

  assert.match(
    readme,
    /wss:\/\/halcyonwisp\.YOUR-SUBDOMAIN\.workers\.dev\/wisp\//,
  );
  assert.match(readme, /StreamJet's existing `wispcloud` Worker/);
  assert.doesNotMatch(readme, /wss:\/\/halcyon-wispcloud\./);
});
