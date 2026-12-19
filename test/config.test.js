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
  assert.equal(config.keep_vars, true);

  // Keep the secure-by-default authentication and Origin configuration intact.
  assert.equal(config.vars.ALLOWED_ORIGINS, "");
  assert.equal(config.vars.AUTH_PUBLIC_KEY, "");
  assert.equal(config.vars.AUTH_ISSUER, "halcyon");
  assert.equal(config.vars.AUTH_AUDIENCE, "wispcloud");

  // SOCKS5 credentials must remain secrets, never plain-text vars.
  assert.deepEqual(config.secrets?.required, [
    "UPSTREAM_USER",
    "UPSTREAM_PASS",
  ]);
  assert.equal("UPSTREAM_USER" in config.vars, false);
  assert.equal("UPSTREAM_PASS" in config.vars, false);

  assert.match(
    readme,
    /wss:\/\/halcyonwisp\.YOUR-SUBDOMAIN\.workers\.dev\/wisp\//,
  );
  assert.match(readme, /StreamJet's existing `wispcloud` Worker/);
  assert.doesNotMatch(readme, /wss:\/\/halcyon-wispcloud\./);
});
