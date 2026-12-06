const providerSecretPrefix =
  /^(?:sk-|sk_|pk_|rk_|ghp_|gho_|ghu_|ghs_|github_pat_|glpat-|AKIA|ASIA|AIza|xox[bpoa]-|eyJ|-----BEGIN|SG\.|hf_|re_|whsec_|sq0|EAAG)/i;
const authSchemePrefix = /^(?:Bearer|Token|Basic|ApiKey)\s+/i;
const wrappedMarker =
  /^(?:<([A-Za-z0-9_ .-]{2,48})>|\[([A-Za-z0-9_ .-]{2,48})\]|\{([A-Za-z0-9_ .-]{2,48})\}|__([A-Z][A-Z0-9_]{1,40})__)$/;
const setupSentinelPrefix =
  /^(?:YOUR|REPLACE|CHANGE|INSERT|ENTER|PUT|ADD|PASTE|SET|MY|EXAMPLE|SAMPLE|DUMMY|PLACEHOLDER|TODO|TBD)(?:[-_ ](?:ME|WITH|YOUR|THE|HERE|NEW|REAL|ACTUAL|VALID|API|ACCESS|REFRESH|AUTH|BEARER|CLIENT|WEBHOOK|SECRET|PRIVATE|PUBLIC|APP|BOT|SERVICE|TOKEN|KEY|PASSWORD|PASSWD|CREDENTIAL|CREDENTIALS|[A-Za-z]{2,16})){0,5}$/i;
const allCapsEnvPlaceholder =
  /^(?:[A-Z]{2,20}_){0,4}(?:API_?KEY|ACCESS_?TOKEN|REFRESH_?TOKEN|AUTH_?TOKEN|BEARER_?TOKEN|CLIENT_?SECRET|WEBHOOK_?SECRET|SECRET_?KEY|PRIVATE_?KEY|PASSWORD|PASSWD|SECRET|TOKEN|AUTH|CREDENTIAL)$/;
const repeatedMask = /^(?:x{4,}|X{4,}|\*{4,}|0{6,}|\.{4,})$/;
const highEntropyHexOrBase64 = /^[A-Za-z0-9+/=_-]{16,}$/;

function hasRandomMixedCaseSegment(value: string): boolean {
  for (const part of value.split(/[-_\s]+/)) {
    if (!part) continue;
    const isAllUpper = /^[A-Z]+$/.test(part);
    const isAllLower = /^[a-z]+$/.test(part);
    const isTitleCase = /^[A-Z][a-z]+$/.test(part);
    if (!isAllUpper && !isAllLower && !isTitleCase) return true;
  }
  return false;
}

/**
 * Classifies explicit setup placeholders without ever downgrading expressions,
 * provider-prefixed secrets, digits/high-entropy strings, or Gitleaks findings.
 */
export function isCredentialPlaceholder(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith("=") || trimmed.length > 96) return false;
  if (trimmed.includes("://")) return false;
  const candidate = trimmed.replace(authSchemePrefix, "").trim();
  if (!candidate || candidate.split(/\s+/).length > 5) return false;
  if (providerSecretPrefix.test(candidate)) return false;
  if (repeatedMask.test(candidate)) return true;

  const wrapped = wrappedMarker.exec(candidate);
  if (wrapped) {
    const inner = (
      wrapped[1] ??
      wrapped[2] ??
      wrapped[3] ??
      wrapped[4] ??
      ""
    ).trim();
    if (
      !inner ||
      providerSecretPrefix.test(inner) ||
      (/\d/.test(inner) && highEntropyHexOrBase64.test(inner))
    )
      return false;
    return !/[a-f0-9]{16,}/i.test(inner);
  }

  // Reject any value containing digits outside explicit wrapped markers so
  // tokens like "secret123" or "AKIAIOSFODNN7EXAMPLE" remain secret candidates.
  if (/\d/.test(candidate)) return false;

  if (allCapsEnvPlaceholder.test(candidate)) return true;

  if (setupSentinelPrefix.test(candidate)) {
    return !hasRandomMixedCaseSegment(candidate);
  }

  return false;
}
