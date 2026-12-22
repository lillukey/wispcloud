import assert from "node:assert/strict";
import test from "node:test";
import {
  MAX_OUTBOUND_CONNECT_ATTEMPTS_PER_SESSION,
  DEFAULT_SOCKS5_FIRST_DOMAINS,
  parseSocks5FirstDomains,
  shouldUseSocks5First,
  createConnectAttemptBudget,
  isTooManySubrequestsError,
  isSubrequestBudgetExceededError
} from "../src/subrequest-budget.mjs";

test("the per-session connect ceiling is exactly 42 and cannot be exceeded", () => {
  const budget = createConnectAttemptBudget();
  assert.equal(MAX_OUTBOUND_CONNECT_ATTEMPTS_PER_SESSION, 42);
  assert.equal(budget.remaining, 42);
  for (let attempt = 0; attempt < 42; attempt++) {
    assert.equal(budget.tryConsume(), true);
  }
  assert.equal(budget.attempts, 42);
  assert.equal(budget.remaining, 0);
  assert.equal(budget.isExhausted(), true);
  assert.equal(budget.tryConsume(), false);
  assert.equal(budget.attempts, 42);
});

test("each WebSocket session receives an independent connect budget", () => {
  const first = createConnectAttemptBudget();
  const second = createConnectAttemptBudget();
  for (let attempt = 0; attempt < 20; attempt++) first.tryConsume();
  assert.equal(first.attempts, 20);
  assert.equal(second.attempts, 0);
  assert.equal(second.remaining, 42);
});

test("default CDN suffixes match exact hosts and subdomains only", () => {
  for (const suffix of DEFAULT_SOCKS5_FIRST_DOMAINS) {
    assert.equal(shouldUseSocks5First(suffix), true);
    assert.equal(shouldUseSocks5First("asset." + suffix), true);
  }
  assert.equal(shouldUseSocks5First("cdn.discordapp.com"), true);
  assert.equal(shouldUseSocks5First("mystery-game-tile.poki.io"), true);
  assert.equal(shouldUseSocks5First("notpoki.io"), false);
  assert.equal(shouldUseSocks5First("poki.io.attacker.example"), false);
  assert.equal(shouldUseSocks5First("example.com"), false);
});

test("a configured suffix list overrides defaults and accepts leading dots", () => {
  const suffixes = parseSocks5FirstDomains(".example-cdn.test, sub.cdn.test, .example-cdn.test");
  assert.deepEqual(suffixes, ["example-cdn.test", "sub.cdn.test"]);
  assert.equal(shouldUseSocks5First("img.example-cdn.test", suffixes), true);
  assert.equal(shouldUseSocks5First("files.sub.cdn.test", suffixes), true);
  assert.equal(shouldUseSocks5First("cdn.discordapp.com", suffixes), false);
  assert.deepEqual(parseSocks5FirstDomains(""), [...DEFAULT_SOCKS5_FIRST_DOMAINS]);
});

test("runtime subrequest errors are recognized through nested causes", () => {
  const error = new Error("outbound connect failed", {
    cause: new Error("Too many subrequests by single Worker invocation.")
  });
  assert.equal(isTooManySubrequestsError(error), true);
  assert.equal(isTooManySubrequestsError(new Error("socket closed")), false);
});

test("budget exhaustion errors are recognized through nested causes", () => {
  const error = new Error("wrapped", {
    cause: Object.assign(new Error("local ceiling reached"), {
      name: "SubrequestBudgetExceededError"
    })
  });
  assert.equal(isSubrequestBudgetExceededError(error), true);
  assert.equal(isSubrequestBudgetExceededError(new Error("ordinary failure")), false);
});
