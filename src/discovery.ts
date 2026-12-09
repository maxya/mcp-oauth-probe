import { fetchText, tryParseJson } from "./http.js";

/**
 * OAuth surface discovery: RFC 9728 protected-resource metadata, then
 * RFC 8414 authorization-server metadata.
 *
 * Pure parsing helpers are exported for unit tests; `discover()` does
 * the fetching. Metadata that points at a different host than the
 * target is flagged in `warnings` (evidence), never silently followed
 * without a trace.
 */

export class DiscoveryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DiscoveryError";
  }
}

export interface ProtectedResourceMetadata {
  resource?: string;
  authorizationServers: string[];
}

export interface AuthorizationServerMetadata {
  issuer?: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  registrationEndpoint?: string;
}

export interface Discovery {
  target: string;
  protectedResource?: ProtectedResourceMetadata;
  protectedResourceUrl?: string;
  authorizationServer?: AuthorizationServerMetadata;
  authorizationServerUrl?: string;
  warnings: string[];
  evidence: string[];
}

function asRecord(input: unknown): Record<string, unknown> | null {
  if (input === null || typeof input !== "object" || Array.isArray(input)) return null;
  return input as Record<string, unknown>;
}

function asUrlString(value: unknown): string | undefined {
  if (typeof value !== "string" || value.length === 0) return undefined;
  try {
    new URL(value);
    return value;
  } catch {
    return undefined;
  }
}

export function parseProtectedResource(input: unknown): ProtectedResourceMetadata | null {
  const rec = asRecord(input);
  if (rec === null) return null;
  const serversRaw = rec["authorization_servers"];
  const authorizationServers: string[] = [];
  if (Array.isArray(serversRaw)) {
    for (const s of serversRaw) {
      const u = asUrlString(s);
      if (u !== undefined) authorizationServers.push(u);
    }
  }
  return {
    resource: asUrlString(rec["resource"]),
    authorizationServers,
  };
}

export function parseAuthorizationServer(input: unknown): AuthorizationServerMetadata | null {
  const rec = asRecord(input);
  if (rec === null) return null;
  return {
    issuer: asUrlString(rec["issuer"]),
    authorizationEndpoint: asUrlString(rec["authorization_endpoint"]),
    tokenEndpoint: asUrlString(rec["token_endpoint"]),
    registrationEndpoint: asUrlString(rec["registration_endpoint"]),
  };
}

/**
 * RFC 9728 well-known locations for a target URL: the well-known
 * segment inserted before the target path first, then host-root.
 */
export function protectedResourceMetadataUrls(targetUrl: URL): string[] {
  const urls: string[] = [];
  const path = targetUrl.pathname.replace(/\/+$/, "");
  if (path.length > 0 && path !== "/") {
    urls.push(`${targetUrl.origin}/.well-known/oauth-protected-resource${path}`);
  }
  urls.push(`${targetUrl.origin}/.well-known/oauth-protected-resource`);
  return [...new Set(urls)];
}

/** RFC 8414 metadata URL for an authorization-server (issuer) URL. */
export function authorizationServerMetadataUrl(issuerOrOrigin: string): string {
  const base = issuerOrOrigin.replace(/\/+$/, "");
  return `${base}/.well-known/oauth-authorization-server`;
}

async function fetchJsonDocument(
  url: string,
  timeoutMs: number,
  evidence: string[],
): Promise<unknown> {
  const res = await fetchText(url, { timeoutMs, headers: { accept: "application/json" } });
  evidence.push(`GET ${url} -> ${res.status}`);
  if (!res.ok) return null;
  const parsed = tryParseJson(res.text);
  if (parsed === null) {
    evidence.push(`response from ${url} was not valid JSON (ignored)`);
    return null;
  }
  return parsed;
}

export async function discover(target: string, timeoutMs: number): Promise<Discovery> {
  let targetUrl: URL;
  try {
    targetUrl = new URL(target);
  } catch {
    throw new DiscoveryError(`invalid target URL: ${target}`);
  }
  const evidence: string[] = [`target: ${target}`];
  const warnings: string[] = [];

  // 1) Protected-resource metadata (RFC 9728).
  let prm: ProtectedResourceMetadata | undefined;
  let prmUrl: string | undefined;
  for (const url of protectedResourceMetadataUrls(targetUrl)) {
    const doc = await fetchJsonDocument(url, timeoutMs, evidence);
    if (doc !== null) {
      const parsed = parseProtectedResource(doc);
      if (parsed !== null) {
        prm = parsed;
        prmUrl = url;
        break;
      }
      evidence.push(`parsed protected-resource metadata from ${url} was unusable (ignored)`);
    }
  }
  if (prm?.resource !== undefined) {
    const resourceHost = new URL(prm.resource).host;
    if (resourceHost !== targetUrl.host) {
      warnings.push(
        `protected-resource metadata names resource host ${resourceHost}, different from target host ${targetUrl.host} (flagged, not silently followed)`,
      );
    }
  }

  // 2) Authorization-server metadata (RFC 8414).
  const asCandidates: string[] = [];
  for (const server of prm?.authorizationServers ?? []) {
    asCandidates.push(authorizationServerMetadataUrl(server));
  }
  if (asCandidates.length === 0) {
    asCandidates.push(authorizationServerMetadataUrl(targetUrl.origin));
  }

  let asm: AuthorizationServerMetadata | undefined;
  let asmUrl: string | undefined;
  let asmIssuer: string | undefined;
  for (const url of asCandidates) {
    const doc = await fetchJsonDocument(url, timeoutMs, evidence);
    if (doc !== null) {
      const parsed = parseAuthorizationServer(doc);
      if (parsed !== null) {
        asm = parsed;
        asmUrl = url;
        asmIssuer = url.slice(0, url.indexOf("/.well-known/"));
        break;
      }
      evidence.push(`parsed authorization-server metadata from ${url} was unusable (ignored)`);
    }
  }

  if (prm === undefined && asm === undefined) {
    throw new DiscoveryError(
      `no OAuth surface found for ${target} (no RFC 9728 protected-resource metadata and no RFC 8414 authorization-server metadata)`,
    );
  }

  if (asm !== undefined) {
    const issuerHost = (asm.issuer ?? asmIssuer) !== undefined ? new URL(asm.issuer ?? asmIssuer!).host : undefined;
    if (issuerHost !== undefined && issuerHost !== targetUrl.host) {
      warnings.push(
        `authorization server is on a different host (${issuerHost}) than the target (${targetUrl.host}); flagged in evidence, endpoints below are the server's advertised ones`,
      );
    }
    if (asm.authorizationEndpoint !== undefined) {
      evidence.push(`authorization_endpoint: ${asm.authorizationEndpoint}`);
    }
    if (asm.registrationEndpoint !== undefined) {
      evidence.push(`registration_endpoint: ${asm.registrationEndpoint}`);
    } else {
      evidence.push("no registration_endpoint advertised");
    }
    if (asm.tokenEndpoint !== undefined) {
      evidence.push(`token_endpoint: ${asm.tokenEndpoint}`);
    }
  }

  return {
    target,
    protectedResource: prm,
    protectedResourceUrl: prmUrl,
    authorizationServer: asm,
    authorizationServerUrl: asmUrl,
    warnings,
    evidence,
  };
}
