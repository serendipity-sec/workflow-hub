import { createHash } from "node:crypto";
import type { AbstractValue } from "./value-flow.js";
import type { ItemContext, ValueIdentity } from "./semantic-contract.js";
import { sameValueIdentity } from "./semantic-contract.js";

const key = (value: unknown): string =>
  createHash("sha256").update(JSON.stringify(value)).digest("hex");

/** Selectors are symbolic scopes, not claims about runtime item count/order. */
export function selectItem(
  value: AbstractValue,
  nodeKey: string,
  selector: ItemContext["selector"],
  index?: number,
  callContext = "root",
  pairedProven = false,
): AbstractValue {
  const parentContextRefs = value.itemContext
    ? [value.itemContext.contextId]
    : [];
  const contextId = key([nodeKey, selector, index, callContext]);
  const itemContext: ItemContext = {
    contextId,
    selector,
    index,
    nodeKey,
    inputPort: 0,
    outputPort: 0,
    runContext: "symbolic_run",
    callContext,
    parentContextRefs,
    relation: selector === "current" ? "one_to_one" : "unknown",
    cardinality:
      selector === "first" || selector === "index" ? "one" : "unknown",
    ...(value.itemContext?.orderUncertain
      ? { orderUncertain: true as const }
      : {}),
  };
  const valueId =
    selector === "current" ? value.valueId : key([value.valueId, contextId]);
  const identity: ValueIdentity = {
    valueId,
    revision: value.identity?.revision ?? value.transforms.length,
    itemContextId: contextId,
    branchContextId:
      value.identity?.branchContextId ??
      key(value.guards.map((guard) => [guard.nodeKey, guard.outputs])),
    callContextId: callContext,
  };
  const uncertain =
    (selector === "paired" && !pairedProven) || selector === "unknown";
  const orderUncertain =
    (selector === "first" || selector === "index") &&
    value.itemContext?.orderUncertain === true;
  if (selector === "paired" && pairedProven)
    itemContext.relation = "one_to_one";
  return {
    ...value,
    valueId,
    identity,
    itemContext,
    guards: selector === "current" ? value.guards : [],
    status:
      (uncertain || orderUncertain) && value.status === "resolved"
        ? "partial"
        : value.status,
    diagnosticCodes:
      uncertain || orderUncertain
        ? [
            ...new Set([
              ...value.diagnosticCodes,
              ...(uncertain ? ["item_lineage_unresolved"] : []),
              ...(orderUncertain ? ["item_order_unverified"] : []),
            ]),
          ]
        : value.diagnosticCodes,
  };
}

export function guardAppliesToIdentity(
  value: AbstractValue,
  guard: { valueId: string; identity?: ValueIdentity },
): boolean {
  if (guard.valueId !== value.valueId) return false;
  return guard.identity && value.identity
    ? sameValueIdentity(guard.identity, value.identity)
    : !guard.identity && !value.identity;
}

export function rebindCall(
  value: AbstractValue,
  callContextId: string,
): AbstractValue {
  const selected = selectItem(
    value,
    value.itemContext?.nodeKey ?? "call",
    value.itemContext?.selector ?? "unknown",
    value.itemContext?.index,
    callContextId,
  );
  return {
    ...selected,
    guards: [],
    fields: value.fields
      ? Object.fromEntries(
          Object.entries(value.fields).map(([name, field]) => [
            name,
            rebindCall(field, callContextId),
          ]),
        )
      : undefined,
  };
}
