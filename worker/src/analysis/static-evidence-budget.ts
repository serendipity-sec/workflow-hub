import {
  reportStatus,
  stableId,
  staticLimits,
} from "../contracts/static-contract.js";
import type {
  RuleResult,
  StaticReportSuccess,
} from "../contracts/static-contract.js";

const rootLocation = { nodeKey: null, pointer: "/nodes" };

function evidenceLimit(rule: RuleResult): string {
  const code = "definition_evidence_limit";
  const id = stableId(rule.ruleId, rootLocation, code);
  if (rule.diagnostics.some((d) => d.id === id)) return id;
  if (rule.diagnostics.length >= 256) {
    // Reserve room without silently losing diagnostic locations or leaving
    // dangling coverage references when the rule already filled its budget.
    const limitCode = "definition_diagnostic_limit";
    const limitId = stableId(rule.ruleId, rootLocation, limitCode);
    const displaced = new Set<string>();
    while (
      rule.diagnostics.length >=
      (rule.diagnostics.some((d) => d.id === limitId) ? 256 : 255)
    ) {
      const index = rule.diagnostics.findLastIndex((d) => d.id !== limitId);
      displaced.add(rule.diagnostics.splice(index, 1)[0]!.id);
    }
    if (!rule.diagnostics.some((d) => d.id === limitId))
      rule.diagnostics.push({
        id: limitId,
        code: limitCode,
        location: rootLocation,
      });
    for (const scope of rule.coverage)
      scope.diagnosticIds = [
        ...new Set(
          scope.diagnosticIds.map((old) =>
            displaced.has(old) ? limitId : old,
          ),
        ),
      ];
  }
  rule.diagnostics.push({ id, code, location: rootLocation });
  return id;
}

/** Paths are analyzed in full before presentation is bounded. Retain finding
 * identities, claims, assumptions and primary evidence even when repeated path
 * locations would otherwise discard the entire report at the output boundary. */
export function boundStaticEvidence(report: StaticReportSuccess): void {
  let cap = Math.max(
    1,
    ...report.rules.flatMap((rule) =>
      rule.findings.map((finding) => finding.evidence.length),
    ),
  );
  while (
    cap > 1 &&
    Buffer.byteLength(JSON.stringify(report)) > staticLimits.resultBytes
  ) {
    cap = Math.max(1, Math.floor(cap / 2));
    for (const rule of report.rules) {
      const truncated = new Set<string>();
      for (const finding of rule.findings) {
        if (finding.evidence.length <= cap) continue;
        finding.evidence = finding.evidence.slice(0, cap);
        truncated.add(finding.id);
      }
      if (!truncated.size) continue;
      const id = evidenceLimit(rule);
      for (const scope of rule.coverage) {
        if (!scope.findingIds.some((finding) => truncated.has(finding)))
          continue;
        if (!scope.diagnosticIds.includes(id)) scope.diagnosticIds.push(id);
        scope.status = "partial";
      }
    }
    report.status = reportStatus(report.rules);
  }
}
