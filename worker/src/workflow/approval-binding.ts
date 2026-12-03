import { compareEvidenceTimestamps } from "../assessment/assessment-evidence.js";
import type {
  DeclaredApprovalAttempt,
  DeclaredApprovalBinding,
} from "../assessment/assessment-evidence.js";

export interface ApprovalAnalysisContext {
  inputSha256?: string;
  /** Static analysis call identity, not an observed runtime invocation. */
  callContextRef?: string;
}
export interface ApprovalBindingComparison {
  evidenceLevel: "declared";
  status: "matches" | "mismatch" | "unresolved";
  reasonCodes: string[];
  limitations: string[];
}

/** Compare supplied scope claims with each other and with a statically known
 * route. Opaque equality is declaration coherence, never actual authorization. */
export function compareDeclaredApproval(
  binding: DeclaredApprovalBinding,
  attempt: DeclaredApprovalAttempt,
  actual: ApprovalAnalysisContext & {
    agentNodeKey: string;
    toolNodeKey: string;
    operation: string;
    retryApproval?: "same_arguments" | "every_attempt" | "unspecified";
    routeSupported?: boolean;
  },
): ApprovalBindingComparison {
  const reasons: string[] = [],
    unresolved: string[] = [];
  if (attempt.bindingId !== binding.id)
    reasons.push("declared_approval_binding_reference_mismatch");
  if (actual.routeSupported === false)
    unresolved.push("declared_approval_actual_route_semantics_unresolved");
  for (const field of [
    "inputSha256",
    "agentNodeKey",
    "toolNodeKey",
    "operation",
    "callContextRef",
    "logicalOperationRef",
    "argumentRef",
    "policyRef",
  ] as const)
    if (binding[field] !== attempt[field])
      reasons.push(
        `declared_approval_${field.replace(/[A-Z]/g, (c) => "_" + c.toLowerCase())}_mismatch`,
      );
  for (const field of ["agentNodeKey", "toolNodeKey"] as const)
    if (attempt[field] !== actual[field])
      reasons.push(
        `declared_approval_actual_${field.replace(/[A-Z]/g, (c) => "_" + c.toLowerCase())}_mismatch`,
      );
  if (actual.operation === "unknown")
    unresolved.push("declared_approval_actual_operation_unresolved");
  else if (attempt.operation !== actual.operation)
    reasons.push("declared_approval_actual_operation_mismatch");
  for (const field of ["inputSha256", "callContextRef"] as const) {
    if (!actual[field])
      unresolved.push(
        `declared_approval_actual_${field === "inputSha256" ? "workflow" : "call_context"}_unbound`,
      );
    else if (attempt[field] !== actual[field])
      reasons.push(
        `declared_approval_actual_${field === "inputSha256" ? "workflow" : "call_context"}_mismatch`,
      );
  }
  if (!binding.subjectRef || !attempt.subjectRef)
    unresolved.push("declared_approval_subject_unbound");
  else if (binding.subjectRef !== attempt.subjectRef)
    reasons.push("declared_approval_subject_mismatch");
  if (binding.decision !== "approved") reasons.push("declared_approval_denied");
  if (compareEvidenceTimestamps(attempt.attemptedAt, binding.issuedAt) < 0)
    reasons.push("declared_approval_not_yet_valid");
  if (compareEvidenceTimestamps(attempt.attemptedAt, binding.expiresAt) >= 0)
    reasons.push("declared_approval_expired");
  if (attempt.useIndex > binding.maxUses)
    reasons.push("declared_approval_use_limit_exceeded");
  if (binding.retryApproval === "every_attempt" && attempt.useIndex > 1)
    reasons.push("declared_approval_retry_requires_new_binding");
  if (
    actual.retryApproval === "every_attempt" &&
    binding.retryApproval === "same_arguments"
  )
    reasons.push("declared_approval_retry_policy_mismatch");
  return {
    evidenceLevel: "declared",
    status: reasons.length
      ? "mismatch"
      : unresolved.length
        ? "unresolved"
        : "matches",
    reasonCodes: [...new Set([...reasons, ...unresolved])],
    limitations: [
      "approval_subject_and_runtime_enforcement_unverified",
      "approval_runtime_arguments_and_call_unverified",
      "approval_current_freshness_revocation_and_use_count_unverified",
    ],
  };
}
