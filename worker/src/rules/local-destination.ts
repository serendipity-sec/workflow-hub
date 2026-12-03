/** Cloud instance metadata services reached by name instead of address (#60). */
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
 * Loopback, private, shared, link-local, unspecified and metadata hosts, shared
 * by the SSRF and mapped-destination rules. `hostname` is WHATWG-normalized, so
 * "http://0/" arrives as 0.0.0.0 and IPv6 in brackets in compressed lowercase
 * form. Names are never resolved, so this is not a complete special-address or
 * DNS policy.
 */
export function localOrPrivateHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.+$/, "");
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (metadataHosts.has(host)) return true;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host))
    return nonpublicIpv4(host.split(".").map(Number));
  if (host === "[::]" || host === "[::1]") return true;
  // fc00::/7 unique local and fe80::/10 link-local need the full first group:
  // WHATWG drops leading zeros, so "[fd::1]" is 00fd::1, a public address.
  if (/^\[f[cd][0-9a-f]{2}:/.test(host) || /^\[fe[89ab][0-9a-f]:/.test(host))
    return true;
  const mapped = /^\[::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})\]$/.exec(host);
  if (mapped) {
    const high = parseInt(mapped[1]!, 16);
    const low = parseInt(mapped[2]!, 16);
    return nonpublicIpv4([high >>> 8, high & 255, low >>> 8, low & 255]);
  }
  return false;
}
