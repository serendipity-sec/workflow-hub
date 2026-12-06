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
