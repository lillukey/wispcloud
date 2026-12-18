const IPV4_BLOCKED = [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10],
  ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24],
  ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["192.31.196.0", 24], ["192.52.193.0", 24],
  ["192.175.48.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4]
];
const IPV6_BLOCKED = [
  ["2001:db8::", 32], ["2001::", 23], ["2002::", 16], ["3fff::", 20]
];
function ipv4Number(address) {
  const parts = address.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const value = Number(part);
    if (value > 255) return null;
    n = n * 256 + value;
  }
  return n >>> 0;
}
function ipv4CidrContains(address, network, prefix) {
  const ip = ipv4Number(address), net = ipv4Number(network);
  if (ip === null || net === null) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ip & mask) === (net & mask);
}
export function parseIPv4(address) {
  return typeof address === "string" && ipv4Number(address) !== null;
}
export function parseIPv6(address) {
  if (typeof address !== "string") return null;
  let value = address.toLowerCase().replace(/^\[|\]$/g, "");
  if (!value || value.includes("%")) return null;
  if (value.includes(".")) {
    const split = value.lastIndexOf(":");
    if (split < 0) return null;
    const v4 = ipv4Number(value.slice(split + 1));
    if (v4 === null) return null;
    value = value.slice(0, split + 1) +
      ((v4 >>> 16) & 0xffff).toString(16) + ":" + (v4 & 0xffff).toString(16);
  }
  const marker = value.indexOf("::");
  if (marker !== -1 && value.indexOf("::", marker + 2) !== -1) return null;
  let groups;
  if (marker === -1) {
    groups = value.split(":");
    if (groups.length !== 8) return null;
  } else {
    const left = value.slice(0, marker).split(":").filter(Boolean);
    const right = value.slice(marker + 2).split(":").filter(Boolean);
    const zeros = 8 - left.length - right.length;
    if (zeros < 1) return null;
    groups = [...left, ...Array(zeros).fill("0"), ...right];
  }
  if (groups.length !== 8 || groups.some(g => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.reduce((n, group) => (n << 16n) | BigInt("0x" + group), 0n);
}
function ipv6CidrContains(address, network, prefix) {
  const ip = parseIPv6(address), net = parseIPv6(network);
  if (ip === null || net === null) return false;
  const mask = prefix === 0 ? 0n : ((1n << BigInt(prefix)) - 1n) << BigInt(128 - prefix);
  return (ip & mask) === (net & mask);
}
export function isPublicIp(address) {
  const v4 = ipv4Number(address);
  if (v4 !== null) {
    return !IPV4_BLOCKED.some(([network, prefix]) => ipv4CidrContains(address, network, prefix));
  }
  const v6 = parseIPv6(address);
  if (v6 === null || !ipv6CidrContains(address, "2000::", 3)) return false;
  return !IPV6_BLOCKED.some(([network, prefix]) => ipv6CidrContains(address, network, prefix));
}
export function normalizeHostname(input) {
  if (typeof input !== "string") throw new Error("Destination host is invalid.");
  const raw = input.trim();
  if (!raw || raw.length > 253 || /[\u0000-\u0020/#?@\\]/.test(raw)) {
    throw new Error("Destination host is invalid.");
  }
  const unbracketed = raw.replace(/^\[|\]$/g, "");
  if (parseIPv6(unbracketed) !== null) {
    if (!isPublicIp(unbracketed)) throw new Error("Destination IP is not public.");
    return unbracketed.toLowerCase();
  }
  if (raw.includes(":") || raw.startsWith("[") || raw.endsWith("]")) {
    throw new Error("Destination host is invalid.");
  }
  let host;
  try {
    const parsed = new URL("http://" + raw + "/");
    if (parsed.username || parsed.password || parsed.port || parsed.pathname !== "/") {
      throw new Error("Destination host is invalid.");
    }
    host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    throw new Error("Destination host is invalid.");
  }
  if (!host || host.length > 253) throw new Error("Destination host is invalid.");
  if (parseIPv4(host)) {
    if (!isPublicIp(host)) throw new Error("Destination IP is not public.");
    return host;
  }
  if (!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/i.test(host)) {
    throw new Error("Destination hostname is invalid.");
  }
  const lower = host.toLowerCase();
  const blockedNames = new Set([
    "localhost", "metadata", "metadata.google.internal", "instance-data",
    "host.docker.internal", "gateway.docker.internal"
  ]);
  const blockedSuffixes = [
    ".localhost", ".local", ".internal", ".lan", ".home",
    ".home.arpa", ".test", ".invalid", ".example"
  ];
  if (blockedNames.has(lower) || blockedSuffixes.some(suffix => lower.endsWith(suffix))) {
    throw new Error("Destination hostname is reserved.");
  }
  return lower;
}
export function ipAddressBytes(address) {
  const v4 = ipv4Number(address);
  if (v4 !== null) {
    return { atyp: 0x01, bytes: new Uint8Array([
      (v4 >>> 24) & 255, (v4 >>> 16) & 255, (v4 >>> 8) & 255, v4 & 255
    ]) };
  }
  const v6 = parseIPv6(address);
  if (v6 !== null) {
    const bytes = new Uint8Array(16);
    let value = v6;
    for (let i = 15; i >= 0; i--) {
      bytes[i] = Number(value & 255n);
      value >>= 8n;
    }
    return { atyp: 0x04, bytes };
  }
  throw new Error("SOCKS5 destination must be a validated IP address.");
}
const destinationDnsCache = new Map();
const destinationDnsInflight = new Map();
const DNS_CACHE_TTL_MS = 30_000;
const DNS_CACHE_MAX_ENTRIES = 512;

export async function resolvePublicDestination(input, port, options = {}) {
  if (!Number.isInteger(port) || (port !== 80 && port !== 443)) {
    throw new Error("Only destination ports 80 and 443 are permitted.");
  }
  const hostname = normalizeHostname(input);
  if (parseIPv4(hostname) || parseIPv6(hostname) !== null) {
    return { hostname, address: hostname };
  }
  const cached = destinationDnsCache.get(hostname);
  if (options.cache !== false && cached && cached.expiresAt > Date.now()) {
    return { hostname, address: cached.address };
  }
  const fetchImpl = options.fetchImpl || fetch;
  const timeoutMs = options.timeoutMs || 2500;
  let lookup = options.cache === false ? null : destinationDnsInflight.get(hostname);
  if (!lookup) {
    lookup = (async () => {
      const lookups = await Promise.all([1, 28].map(async type => {
        const url = new URL("https://cloudflare-dns.com/dns-query");
        url.searchParams.set("name", hostname);
        url.searchParams.set("type", String(type));
        const response = await fetchImpl(url.toString(), {
          method: "GET",
          headers: { Accept: "application/dns-json" },
          redirect: "error",
          signal: AbortSignal.timeout(timeoutMs)
        });
        if (!response.ok) throw new Error("Destination DNS lookup failed.");
        const result = await response.json();
        if (!result || result.Status !== 0) throw new Error("Destination DNS lookup failed.");
        return (Array.isArray(result.Answer) ? result.Answer : [])
          .filter(answer => answer.type === type && typeof answer.data === "string")
          .map(answer => answer.data.trim());
      }));
      const addresses = [...new Set(lookups.flat())];
      if (addresses.length === 0) throw new Error("Destination hostname did not resolve.");
      for (const address of addresses) {
        if (!isPublicIp(address)) throw new Error("Destination resolved to a non-public IP.");
      }
      return addresses.find(parseIPv4) || addresses[0];
    })();
    if (options.cache !== false) destinationDnsInflight.set(hostname, lookup);
  }
  try {
    const address = await lookup;
    if (options.cache !== false) {
      if (destinationDnsCache.size >= DNS_CACHE_MAX_ENTRIES) {
        const oldest = destinationDnsCache.keys().next().value;
        if (oldest !== undefined) destinationDnsCache.delete(oldest);
      }
      destinationDnsCache.set(hostname, { address, expiresAt: Date.now() + DNS_CACHE_TTL_MS });
    }
    return { hostname, address };
  } finally {
    if (options.cache !== false && destinationDnsInflight.get(hostname) === lookup) {
      destinationDnsInflight.delete(hostname);
    }
  }
}
