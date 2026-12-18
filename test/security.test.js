import test from "node:test";
import assert from "node:assert/strict";
import { isPublicIp, normalizeHostname, resolvePublicDestination, parseIPv6 } from "../src/security.js";

test("public IPv4 and IPv6 are classified; special-purpose addresses are blocked", () => {
  for (const ip of ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"]) assert.equal(isPublicIp(ip), true, ip);
  for (const ip of [
    "127.0.0.1", "10.1.2.3", "172.20.0.1", "192.168.1.1", "169.254.169.254",
    "100.64.0.1", "198.18.0.1", "192.31.196.1", "192.52.193.1",
    "192.175.48.1", "224.0.0.1", "::1", "fc00::1", "fe80::1",
    "2001:db8::1", "2002::1", "::ffff:127.0.0.1"
  ]) assert.equal(isPublicIp(ip), false, ip);
  assert.equal(parseIPv6("2001:4860:4860::8888") !== null, true);
});

test("hostname normalization rejects local names and legacy private IPv4 forms", () => {
  assert.equal(normalizeHostname("ExAmPlE.com."), "example.com");
  assert.throws(() => normalizeHostname("localhost"));
  assert.throws(() => normalizeHostname("metadata.google.internal"));
  assert.throws(() => normalizeHostname("127.1"));
  assert.throws(() => normalizeHostname("2130706433"));
  assert.throws(() => normalizeHostname("192.168.1.1"));
});

test("destination ports are restricted to HTTP and HTTPS", async () => {
  await assert.rejects(resolvePublicDestination("example.com", 22, {
    fetchImpl: async () => { throw new Error("must not resolve"); }
  }));
});

test("DNS resolution fails closed if any returned address is private", async () => {
  const fakeFetch = async url => {
    const type = Number(new URL(url).searchParams.get("type"));
    return { ok: true, json: async () => ({
      Status: 0,
      Answer: type === 1 ? [{ type: 1, data: "93.184.216.34" }] : [{ type: 28, data: "fd00::1" }]
    }) };
  };
  await assert.rejects(resolvePublicDestination("example.com", 443, { fetchImpl: fakeFetch }));
});

test("DNS resolution returns a validated literal IP for the socket layer", async () => {
  const fakeFetch = async url => {
    const type = Number(new URL(url).searchParams.get("type"));
    return { ok: true, json: async () => ({
      Status: 0, Answer: type === 1 ? [{ type: 1, data: "93.184.216.34" }] : []
    }) };
  };
  assert.deepEqual(await resolvePublicDestination("example.com", 443, { fetchImpl: fakeFetch }), {
    hostname: "example.com", address: "93.184.216.34"
  });
});
