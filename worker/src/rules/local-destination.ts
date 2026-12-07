import { parameterTemplate } from "../workflow/parameter-template.js";
import type { AbstractValue, ValueFlow } from "../workflow/value-flow.js";

/** Cloud instance metadata services reached by hostname instead of IP. */
const metadataHosts = new Set([
  "metadata",
  "metadata.google.internal",
  "instance-data",
  "instance-data.ec2.internal",
]);

function nonpublicIpv4([a, b]: number[]): boolean {
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b! >= 64 && b! <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b! >= 16 && b! <= 31) ||
    (a === 192 && b === 168)
  );
}

/**
 * Shared local, loopback, private, shared, link-local, unspecified and metadata
 * host profile used across SSRF and mapped-destination checks.
 * Expects a WHATWG-normalized URL hostname (IPv6 compressed lowercase in `[...]`).
 */
export function localOrPrivateHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.+$/, "");
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (metadataHosts.has(host)) return true;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host))
    return nonpublicIpv4(host.split(".").map(Number));
  if (host === "[::]" || host === "[::1]") return true;
  // fc00::/7 unique local, fe80::/10 link-local, fec0::/10 deprecated site-local.
  // Require 4 hex digits in the first group: `[fd::1]` is public `00fd::1`.
  if (
    /^\[f[cd][0-9a-f]{2}:/.test(host) ||
    /^\[fe[89ab][0-9a-f]:/.test(host) ||
    /^\[fe[cdef][0-9a-f]:/.test(host)
  )
    return true;
  const mapped = /^\[::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})\]$/.exec(host);
  if (mapped) {
    const high = parseInt(mapped[1]!, 16);
    const low = parseInt(mapped[2]!, 16);
    return nonpublicIpv4([high >>> 8, high & 255, low >>> 8, low & 255]);
  }
  return false;
}

/**
 * Extracts a fixed HTTP(S) origin prefix from an n8n URL expression only when
 * the scheme and full authority are terminated by a literal `/`, `?`, or `#`
 * before the first `{{` interpolation (or when no `{{` appears).
 */
export function fixedHttpOriginPrefix(rawUrl: string): URL | undefined {
  const text = rawUrl.startsWith("=") ? rawUrl.slice(1) : rawUrl;
  const open = text.indexOf("{{");
  if (open < 0) {
    const parsed = URL.parse(text);
    return parsed && ["http:", "https:"].includes(parsed.protocol)
      ? parsed
      : undefined;
  }
  const literal = text.slice(0, open);
  const match = /^(https?:\/\/[^/?#{}\\\s]+)[/?#]/i.exec(literal);
  return match ? (URL.parse(match[1]!) ?? undefined) : undefined;
}

export function isFlowConstantString(
  value: AbstractValue,
): value is AbstractValue & {
  constant: string;
} {
  return (
    value.status === "resolved" &&
    typeof value.constant === "string" &&
    value.origins.every((origin) => origin.kind === "literal")
  );
}

/**
 * Resolves a fixed HTTP(S) origin prefix when leading literal text and/or
 * flow-proven literal constant interpolations establish the scheme + authority
 * followed by a literal `/`, `?`, or `#` delimiter before any non-constant hole.
 */
export function resolvedHttpOriginPrefix(
  nodeKey: string,
  rawUrl: string,
  flow: ValueFlow,
): { exactUrl?: URL; fixedOrigin?: URL } {
  const direct = flow.resolve(nodeKey, rawUrl);
  if (isFlowConstantString(direct)) {
    const parsed = URL.parse(direct.constant);
    if (parsed && ["http:", "https:"].includes(parsed.protocol)) {
      return { exactUrl: parsed, fixedOrigin: parsed };
    }
  }
  if (!rawUrl.startsWith("=")) {
    const fixed = fixedHttpOriginPrefix(rawUrl);
    return fixed ? { exactUrl: fixed, fixedOrigin: fixed } : {};
  }
  const template = parameterTemplate(rawUrl);
  if (template.malformed) return {};
  const text = template.text;
  let cursor = 0;
  let prefix = "";
  let allHolesConstant = template.holes.length > 0;
  for (const hole of template.holes) {
    prefix += text.slice(cursor, hole.offset);
    const resolved = flow.resolve(nodeKey, "=" + hole.expression);
    if (!isFlowConstantString(resolved)) {
      allHolesConstant = false;
      break;
    }
    prefix += resolved.constant;
    cursor = hole.end;
  }
  if (template.holes.length === 0 || allHolesConstant) {
    prefix += text.slice(cursor);
    const fullParsed = URL.parse(prefix);
    if (fullParsed && ["http:", "https:"].includes(fullParsed.protocol)) {
      return { exactUrl: fullParsed, fixedOrigin: fullParsed };
    }
  }
  const match = /^(https?:\/\/[^/?#{}\\\s]+)[/?#]/i.exec(prefix);
  if (!match) return {};
  const parsed = URL.parse(match[1]!);
  return parsed && ["http:", "https:"].includes(parsed.protocol)
    ? { fixedOrigin: parsed }
    : {};
}
