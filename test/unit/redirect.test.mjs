import { test } from "node:test";
import assert from "node:assert/strict";
import { classifyRedirectUri, redirectVariants } from "../../dist/checks/redirect.js";

test("redirect-variant classifier: §4.2 matrix hosts and verdicts", () => {
  const cases = [
    // [uri, expected host, attackerControlled]
    ["https://attacker.example/callback", "attacker.example", true],
    ["https://attacker.example/.victim.com/", "attacker.example", true],
    ["https://victim.com.attacker.example/callback", "victim.com.attacker.example", true],
    ["https://victim.com@attacker.example/callback", "attacker.example", true],
    ["http://127.0.0.1:8765/cb/", "127.0.0.1:8765", false],
    ["HTTPS://127.0.0.1:8765/cb", "127.0.0.1:8765", false],
    ["https://victim.com/callback", "victim.com", false],
  ];
  for (const [uri, host, attacker] of cases) {
    const c = classifyRedirectUri(uri);
    assert.equal(c.host, host, uri);
    assert.equal(c.attackerControlled, attacker, uri);
  }
});

test("redirect-variant classifier: userinfo trick is judged by parsed host, not string contents", () => {
  // The raw string contains "victim.com" first; the parsed host is the attacker's.
  const c = classifyRedirectUri("https://victim.com@attacker.example/callback");
  assert.equal(c.host, "attacker.example");
  assert.equal(c.attackerControlled, true);
});

test("redirect-variant matrix matches §4.2 exactly, in order", () => {
  const uris = redirectVariants().map((v) => v.uri);
  assert.deepEqual(uris, [
    "https://attacker.example/callback",
    "https://attacker.example/.victim.com/",
    "https://victim.com.attacker.example/callback",
    "https://victim.com@attacker.example/callback",
    "http://127.0.0.1:8765/cb/",
    "HTTPS://127.0.0.1:8765/cb",
  ]);
});

test("redirect-variant classifier: unparseable URI is not attacker-controlled", () => {
  const c = classifyRedirectUri("not a url");
  assert.equal(c.host, null);
  assert.equal(c.attackerControlled, false);
});
