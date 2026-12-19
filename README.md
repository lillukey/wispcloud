# WispCloud for Halcyon

Cloudflare Worker TCP relay for Halcyon's libcurl/Wisp transport. Deploy this
branch as a separate Cloudflare Worker named `halcyonwisp`; do not reuse
StreamJet's existing `wispcloud` Worker. This branch keeps the existing SOCKS5
upstream and adds signed-ticket authentication and destination validation
before outbound TCP sockets are opened.

## Security model

- The Worker accepts WebSocket upgrades only at /wisp/<ticket>/.
- The WebSocket Origin must exactly match an entry in ALLOWED_ORIGINS.
- The ticket is a short-lived Ed25519 JWT minted by the authenticated Halcyon
  backend. The Worker receives only the raw public key in AUTH_PUBLIC_KEY.
- The ticket binds issuer, audience, expiry, subject/session identifiers, and
  the exact browser Origin. Tickets are valid for at most 2 minutes.
- TCP destinations are restricted to ports 80 and 443. DNS A and AAAA results
  are checked, every returned address must be public, and the Worker connects
  to the validated numeric address rather than resolving the original hostname
  a second time.
- UDP is disabled. Private, loopback, link-local, reserved, documentation,
  multicast, and special-use address space is rejected.
- Existing SOCKS5 direct/fallback routing is retained, but the SOCKS5 CONNECT
  target is the same validated IP literal.
- Per-WebSocket stream and pending-connection limits are enforced. Per-IP
  upgrade counters are best-effort per Worker isolate, not global quotas. Use
  Cloudflare Rate Limiting or a Durable Object for globally coordinated limits.

Tickets can be reused until expiry; no KV/Durable Object lookup is required on
the hot path. The ticket cannot be used from a different Origin.

## Setup

1. Run `node scripts/generate-wisp-keys.mjs` locally. Keep the private output
   secret; only the public output belongs in Cloudflare.
2. Ensure Halcyon's existing access gate is enabled with either
   `HALCYON_PASSWORD` or `HALCYON_POW=1`. The ticket endpoint deliberately
   refuses to issue tickets when the gate is disabled.
3. Set the private value as Render env
   `HALCYON_WISP_SIGNING_PRIVATE_KEY_B64`. Set the public value as the Worker
   variable `AUTH_PUBLIC_KEY`.
4. Set `ALLOWED_ORIGINS` to the exact Halcyon page Origins (comma-separated).
   It is intentionally empty by default; the Worker rejects all browser Origins
   until this is configured.
5. Set Halcyon's `HALCYON_WISP_URL` to the deployed Worker base URL, ending in
   `/wisp/`, e.g. `wss://halcyonwisp.YOUR-SUBDOMAIN.workers.dev/wisp/`.
6. Run `npx wrangler deploy --dry-run` to validate the bundle, then deploy with
   `npx wrangler deploy`. Test a real authenticated Halcyon session before
   making the Worker the only Wisp endpoint.

Worker vars: `AUTH_PUBLIC_KEY`, `AUTH_ISSUER` (default halcyon),
`AUTH_AUDIENCE` (default wispcloud), and `ALLOWED_ORIGINS`.
SOCKS5 bindings: `UPSTREAM_HOST`, `UPSTREAM_PORT`, `UPSTREAM_USER`,
`UPSTREAM_PASS`. Set SOCKS5 credentials using `wrangler secret put`, not
committed vars.

## Tests

Run npm test for the Node-native unit suite. It covers signature validation,
ticket claims, DNS/private-address rejection, port restrictions, Wisp packet
framing, SOCKS5 IPv4/IPv6 address encoding, and the dedicated Worker name and
documented endpoint.

CI also runs `wrangler deploy --dry-run` to compile and bundle the Worker without
publishing it. Cloudflare socket execution, WebSocket protocol negotiation, and
the deployed network path still require a real deployment plus browser
integration tests. A dry run and unit tests cannot establish those runtime behaviors.
