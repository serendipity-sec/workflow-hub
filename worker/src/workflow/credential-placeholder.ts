const providerSecretPrefix =
  /^(?:sk-|sk_|pk_|rk_|ghp_|gho_|ghu_|ghs_|github_pat_|glpat-|AKIA|ASIA|AIza|xox[bpoa]-|eyJ|-----BEGIN|SG\.|hf_|re_|whsec_|sq0|EAAG)/i;
const authSchemePrefix = /^(?:Bearer|Token|Basic|ApiKey)\s+/i;
const wrappedMarker =
  /^(?:<([A-Za-z0-9_ .-]{2,48})>|\[([A-Za-z0-9_ .-]{2,48})\]|\{([A-Za-z0-9_ .-]{2,48})\}|__([A-Z][A-Z0-9_]{1,40})__)$/;
const setupSentinelPrefix =
  /^(?:(?:YOUR|MY|EXAMPLE|SAMPLE|DUMMY)[-_ ](?:API[-_ ]?KEY|ACCESS[-_ ]TOKEN|REFRESH[-_ ]TOKEN|AUTH[-_ ]TOKEN|CLIENT[-_ ]SECRET|WEBHOOK[-_ ]SECRET|SECRET|TOKEN|KEY|PASSWORD|PASSWD|CREDENTIALS?)|(?:REPLACE|CHANGE)[-_ ]ME(?:[-_ ](?:WEBHOOK|API|KEY|TOKEN|SECRET|PASSWORD|HERE)){0,4}|(?:INSERT|ENTER|PUT|ADD|PASTE|SET)[-_ ](?:YOUR[-_ ])?(?:API[-_ ]?KEY|TOKEN|SECRET|PASSWORD)(?:[-_ ]HERE)?|PLACEHOLDER|TODO|TBD)$/i;
const allCapsEnvPlaceholder =
  /^(?:[A-Z]{2,20}_){0,4}(?:API_?KEY|ACCESS_?TOKEN|REFRESH_?TOKEN|AUTH_?TOKEN|BEARER_?TOKEN|CLIENT_?SECRET|WEBHOOK_?SECRET|SECRET_?KEY|PRIVATE_?KEY|PASSWORD|PASSWD|SECRET|TOKEN|AUTH|CREDENTIAL)$/;
const repeatedMask = /^(?:x{4,}|X{4,}|\*{4,}|\.{4,})$/;
const credentialLabel =
  /^(?:api[-_ ]?key|access[-_ ]?token|refresh[-_ ]?token|client[-_ ]?secret|webhook[-_ ]?secret|password|passwd|secret|token|credential)s?$/i;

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
      /\d/.test(inner) ||
      hasRandomMixedCaseSegment(inner)
    )
      return false;
    // Delimiters can be part of a real password. Require a semantic setup
    // marker instead of treating every bracketed word as a placeholder.
    return (
      allCapsEnvPlaceholder.test(inner) ||
      setupSentinelPrefix.test(inner) ||
      credentialLabel.test(inner)
    );
  }

  // Reject any value containing digits so
  // tokens like "secret123" or "AKIAIOSFODNN7EXAMPLE" remain secret candidates.
  if (/\d/.test(candidate)) return false;

  if (allCapsEnvPlaceholder.test(candidate)) return true;

  if (setupSentinelPrefix.test(candidate)) {
    return !hasRandomMixedCaseSegment(candidate);
  }

  return false;
}
