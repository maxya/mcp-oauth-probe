import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  UsageError,
  isPrivateOrLoopbackHost,
  parseScanArgs,
  validateSessionCookieContent,
} from "../../dist/config.js";

function tempSessionFile(content, mode) {
  const dir = mkdtempSync(join(tmpdir(), "mcp-oauth-probe-test-"));
  const path = join(dir, "session.txt");
  writeFileSync(path, content);
  chmodSync(path, mode);
  return path;
}

test("config validation: missing --i-own-this refuses (public target)", () => {
  assert.throws(() => parseScanArgs(["https://example.com/mcp"]), UsageError);
  assert.throws(() => parseScanArgs(["https://example.com/mcp"]), /--i-own-this/);
});

test("config validation: private target without --allow-private refuses", () => {
  assert.throws(
    () => parseScanArgs(["http://127.0.0.1:8787/mcp", "--i-own-this"]),
    /--allow-private/,
  );
  assert.throws(
    () => parseScanArgs(["http://192.168.1.10:8787/mcp", "--i-own-this"]),
    /--allow-private/,
  );
});

test("config validation: lab exception — loopback + --allow-private without --i-own-this is accepted", () => {
  const cfg = parseScanArgs(["http://127.0.0.1:8787/mcp", "--allow-private"]);
  assert.equal(cfg.allowPrivate, true);
  assert.equal(cfg.timeoutMs, 10_000);
});

test("config validation: --session-file with mode 0644 refuses, telling the operator to chmod 600", () => {
  const path = tempSessionFile("session=abc\n", 0o644);
  assert.throws(
    () => parseScanArgs(["https://example.com/mcp", "--i-own-this", "--session-file", path]),
    /chmod 600/,
  );
});

test("config validation: nonexistent session file refuses", () => {
  assert.throws(
    () => parseScanArgs(["https://example.com/mcp", "--i-own-this", "--session-file", "/nonexistent/session.txt"]),
    UsageError,
  );
});

test("config validation: mode-0600 session file with a raw Cookie line is accepted (value never echoed in errors)", () => {
  const path = tempSessionFile("session=abc123; other=xyz\n", 0o600);
  const cfg = parseScanArgs(["https://example.com/mcp", "--i-own-this", "--session-file", path]);
  assert.equal(cfg.sessionCookie, "session=abc123; other=xyz");
});

test("config validation: session content must be one raw Cookie header line", () => {
  assert.equal(validateSessionCookieContent("session=a; b=c\n"), "session=a; b=c");
  assert.throws(() => validateSessionCookieContent(""), UsageError);
  assert.throws(() => validateSessionCookieContent("session=a\nsession=b"), UsageError);
  assert.throws(() => validateSessionCookieContent("just-a-string"), UsageError);
  assert.throws(() => validateSessionCookieContent("session = a"), UsageError);
});

test("config validation: invalid URL, unknown flag, and credentials in URL refuse", () => {
  assert.throws(() => parseScanArgs(["not-a-url", "--i-own-this"]), UsageError);
  assert.throws(() => parseScanArgs(["https://example.com/mcp", "--i-own-this", "--bogus"]), /unknown flag/);
  assert.throws(() => parseScanArgs(["https://user:pass@example.com/mcp", "--i-own-this"]), UsageError);
  assert.throws(() => parseScanArgs(["https://example.com/mcp", "--i-own-this", "--timeout", "0"]), UsageError);
});

test("isPrivateOrLoopbackHost: literal ranges", () => {
  for (const h of ["127.0.0.1", "127.5.0.9", "10.0.0.1", "172.16.0.1", "172.31.255.1", "192.168.1.1", "localhost", "::1", "fe80::1", "fd00::1", "169.254.1.1"]) {
    assert.equal(isPrivateOrLoopbackHost(h), true, h);
  }
  for (const h of ["example.com", "8.8.8.8", "172.32.0.1", "192.169.0.1", "mcp.example.com"]) {
    assert.equal(isPrivateOrLoopbackHost(h), false, h);
  }
});
