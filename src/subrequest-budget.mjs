export const MAX_OUTBOUND_CONNECT_ATTEMPTS_PER_SESSION = 42;

export const DEFAULT_SOCKS5_FIRST_DOMAINS = Object.freeze([
  "poki.io",
  "poki.com",
  "discordapp.com",
  "discordapp.net",
  "website-files.com",
  "pinimg.com"
]);

export function parseSocks5FirstDomains(value) {
  const configured = String(value ?? "")
    .split(",")
    .map(domain => domain.trim().toLowerCase().replace(/^\.+|\.+$/g, ""))
    .filter(Boolean);
  return configured.length > 0
    ? [...new Set(configured)]
    : [...DEFAULT_SOCKS5_FIRST_DOMAINS];
}

export function shouldUseSocks5First(hostname, suffixes = DEFAULT_SOCKS5_FIRST_DOMAINS) {
  const host = String(hostname ?? "").trim().toLowerCase().replace(/\.$/, "");
  if (!host) return false;
  return suffixes.some(rawSuffix => {
    const suffix = String(rawSuffix ?? "").trim().toLowerCase().replace(/^\.+|\.+$/g, "");
    return suffix !== "" && (host === suffix || host.endsWith("." + suffix));
  });
}

export function createConnectAttemptBudget(limit = MAX_OUTBOUND_CONNECT_ATTEMPTS_PER_SESSION) {
  if (!Number.isSafeInteger(limit) || limit < 1) {
    throw new TypeError("limit must be a positive safe integer.");
  }

  let attempts = 0;
  return {
    get attempts() {
      return attempts;
    },
    get remaining() {
      return Math.max(0, limit - attempts);
    },
    isExhausted() {
      return attempts >= limit;
    },
    tryConsume() {
      if (attempts >= limit) return false;
      attempts++;
      return true;
    }
  };
}

export function isTooManySubrequestsError(error, seen = new Set(), depth = 0) {
  if (depth > 5 || error == null) return false;
  if (typeof error === "string") {
    return /too many subrequests/i.test(error);
  }
  if (typeof error !== "object" || seen.has(error)) return false;
  seen.add(error);

  const message = String(error.message ?? error);
  if (/too many subrequests/i.test(message)) return true;
  return isTooManySubrequestsError(error.cause, seen, depth + 1);
}

export function isSubrequestBudgetExceededError(error, seen = new Set(), depth = 0) {
  if (depth > 5 || error == null) return false;
  if (typeof error !== "object" || seen.has(error)) return false;
  seen.add(error);

  if (error.name === "SubrequestBudgetExceededError") return true;
  return isSubrequestBudgetExceededError(error.cause, seen, depth + 1);
}
