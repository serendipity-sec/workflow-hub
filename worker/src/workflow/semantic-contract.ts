import type { AbstractValue, Origin, Sensitivity } from "./value-flow.js";

/** Internal proof scopes. None of these symbols represents observed execution. */
export interface ValueIdentity {
  valueId: string;
  revision: number;
  itemContextId: string;
  branchContextId: string;
  callContextId: string;
}
export interface ItemContext {
  contextId: string;
  selector: "current" | "first" | "all" | "index" | "paired" | "unknown";
  index?: number;
  nodeKey: string;
  inputPort: number;
  outputPort: number;
  runContext: string;
  callContext: string;
  relation:
    "one_to_one" | "filtered" | "many_to_one" | "one_to_many" | "unknown";
  parentContextRefs: string[];
  cardinality: "zero" | "one" | "many" | "unknown";
  /** Joined items are summarized without proving their runtime position. */
  orderUncertain?: true;
}
export interface TransferExtent {
  kind: "whole_origin" | "projection" | "aggregate" | "unknown";
  originRefs: string[];
  serialized: boolean;
  completeness: "known" | "partial";
}
export interface ValueFacts {
  identity: ValueIdentity;
  origins: Origin[];
  sensitivityClasses: Sensitivity[];
  transferExtent: TransferExtent;
  diagnosticCodes: string[];
}
export interface GuardProof {
  identity: ValueIdentity;
  kind: "number_type" | "equals_literal" | "not_equals_literal";
  branchOutputs: number[];
  nodeKey: string;
}
export interface EffectSummary {
  kind: "log" | "read" | "write" | "call" | "throw" | "return";
  identity?: ValueIdentity;
  origins: Origin[];
  diagnosticCodes: string[];
  evidenceLevel:
    | "static_possible"
    | "declared"
    | "configured"
    | "verified_snapshot"
    | "observed_call";
}
export interface AnalysisObligation {
  sinkNodeKey: string;
  ruleId: string;
  identity?: ValueIdentity;
  status: "analyzed" | "unresolved" | "unsupported" | "budget_exceeded";
  reasonCodes: string[];
}
export function sameValueIdentity(
  left: ValueIdentity,
  right: ValueIdentity,
): boolean {
  return (
    left.valueId === right.valueId &&
    left.revision === right.revision &&
    left.itemContextId === right.itemContextId &&
    left.branchContextId === right.branchContextId &&
    left.callContextId === right.callContextId
  );
}
export function transferExtentOf(value: AbstractValue): TransferExtent {
  const wholeOrigin =
    value.fullObject &&
    value.origins.some(
      (origin) => origin.kind !== "literal" && origin.fieldPath === "",
    );
  return {
    kind:
      value.transferExtent?.kind === "aggregate"
        ? "aggregate"
        : wholeOrigin
          ? "whole_origin"
          : value.fullObject || value.fields
            ? "aggregate"
            : "projection",
    originRefs: [...new Set(value.origins.map((origin) => origin.nodeKey))],
    serialized: value.transforms.some(
      (transform) => transform.kind === "serialization",
    ),
    completeness: value.status === "resolved" ? "known" : "partial",
  };
}
