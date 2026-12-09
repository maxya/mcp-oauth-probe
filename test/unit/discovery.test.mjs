import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  parseAuthorizationServer,
  parseProtectedResource,
  protectedResourceMetadataUrls,
  authorizationServerMetadataUrl,
} from "../../dist/discovery.js";

const good = JSON.parse(
  readFileSync(new URL("../fixtures/metadata-good.json", import.meta.url), "utf8"),
);
const missing = JSON.parse(
  readFileSync(new URL("../fixtures/metadata-missing.json", import.meta.url), "utf8"),
);

test("discovery parsing: valid RFC 9728 + RFC 8414 documents parse to the right endpoints", () => {
  const prm = parseProtectedResource(good.protectedResource);
  assert.equal(prm.resource, "https://mcp.example.com/mcp");
  assert.deepEqual(prm.authorizationServers, ["https://auth.example.com"]);

  const asm = parseAuthorizationServer(good.authorizationServer);
  assert.equal(asm.issuer, "https://auth.example.com");
  assert.equal(asm.authorizationEndpoint, "https://auth.example.com/oauth/authorize");
  assert.equal(asm.tokenEndpoint, "https://auth.example.com/oauth/token");
  assert.equal(asm.registrationEndpoint, "https://auth.example.com/oauth/register");
});

test("discovery parsing: missing documents produce no OAuth surface", () => {
  const prm = parseProtectedResource(missing.protectedResource);
  assert.equal(prm.resource, undefined);
  assert.deepEqual(prm.authorizationServers, []);
  const asm = parseAuthorizationServer(missing.authorizationServer);
  assert.equal(asm.authorizationEndpoint, undefined);
  assert.equal(asm.registrationEndpoint, undefined);
});

test("discovery parsing: malformed input parses to null, never crashes", () => {
  for (const bad of [null, undefined, "nope", 42, [1, 2], { authorization_servers: "x" }]) {
    const prm = parseProtectedResource(bad);
    assert.ok(prm === null || Array.isArray(prm.authorizationServers));
  }
  assert.equal(parseAuthorizationServer(null), null);
  assert.equal(parseAuthorizationServer("not json object"), null);
  // Non-URL endpoint values are dropped, not passed through.
  const asm = parseAuthorizationServer({ registration_endpoint: "not a url" });
  assert.equal(asm.registrationEndpoint, undefined);
});

test("discovery URLs: RFC 9728 insertion and RFC 8414 base", () => {
  assert.deepEqual(
    protectedResourceMetadataUrls(new URL("https://mcp.example.com/mcp")),
    [
      "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
      "https://mcp.example.com/.well-known/oauth-protected-resource",
    ],
  );
  assert.equal(
    authorizationServerMetadataUrl("https://auth.example.com/"),
    "https://auth.example.com/.well-known/oauth-authorization-server",
  );
  assert.equal(
    authorizationServerMetadataUrl("https://auth.example.com/tenant"),
    "https://auth.example.com/tenant/.well-known/oauth-authorization-server",
  );
});
