import assert from "node:assert/strict";
import test from "node:test";
import {
  buildValueFlow,
  mappedValue,
  applyValueUncertainty,
} from "../../dist/workflow/value-flow.js";
import { createContext } from "../../dist/workflow/static-context.js";
const node = (name, type, parameters = {}, typeVersion = 1) => ({
  id: name,
  name,
  type: "n8n-nodes-base." + type,
  typeVersion,
  parameters,
});
const edge = (node) => ({ node, type: "main", index: 0 });
const context = () =>
  createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          node("Trigger", "executeWorkflowTrigger", {}, 1.1),
          node("Sink", "noOp"),
        ],
        connections: { Trigger: { main: [[edge("Sink")]] } },
      }),
    ),
  );
const sourceContext = createContext(
  Buffer.from(
    JSON.stringify({
      nodes: [node("Source", "webhook", {}, 2.1)],
      connections: {},
    }),
  ),
);
const sourceKey = sourceContext.nodeByName.get("Source").key;
const sourceFlow = buildValueFlow(sourceContext, { callContext: "parent" });
const diagnostic = "subworkflow_argument_flow_budget_exceeded";

test("a changed input value revision cannot return its prior observation as resolved", () => {
  const ctx = context();
  const sink = ctx.nodeByName.get("Sink").key;
  let version = 1;
  const replacement = mappedValue(
    { "/password": sourceFlow.resolve(sourceKey, "public") },
    sourceKey,
  );
  const flow = buildValueFlow(ctx, {
    inputBindingState: {
      revision: () => version,
      valueRevision: () => version,
      get: () =>
        version === 1 ? sourceFlow.output(sourceKey, "/body") : replacement,
      diagnosticCodes: () => [],
    },
    resolveForeignOrigin: (origin, path) => {
      version = 2;
      return sourceFlow.projectOrigin(origin, path);
    },
  });
  const previous = flow.resolve(sink, "={{ $json.password }}");
  assert.equal(previous.status, "partial");
  assert.ok(
    previous.diagnosticCodes.includes("subworkflow_binding_value_changed"),
  );
  assert.ok(previous.sensitivityClasses.includes("secret_candidate"));
  const current = flow.resolve(sink, "={{ $json.password }}");
  assert.equal(current.status, "resolved");
  assert.equal(current.constant, "public");
});

test("binding state is shared by existing, constructing and later flows, including cached observations", () => {
  const ctx = context(),
    trigger = ctx.nodeByName.get("Trigger").key,
    sink = ctx.nodeByName.get("Sink").key;
  const cell = {
    revision: 1,
    codes: [],
    value: sourceFlow.output(sourceKey, "/body"),
  };
  const provider = {
    revision: () => cell.revision,
    valueRevision: () => 1,
    get: () => cell.value,
    diagnosticCodes: () => cell.codes,
  };
  let changeDuringProjection = false;
  const make = () =>
    buildValueFlow(ctx, {
      callContext: "child",
      inputBindingState: provider,
      resolveForeignOrigin: (origin, path) => {
        const result = sourceFlow.projectOrigin(origin, path);
        if (changeDuringProjection) {
          changeDuringProjection = false;
          cell.codes = [diagnostic];
          cell.revision++;
        }
        return result;
      },
    });
  const existing = make();
  const before = existing.resolve(sink, "={{ $json.password }}");
  assert.ok(before.sensitivityClasses.includes("secret_candidate"));
  assert.equal(before.status, "resolved");
  existing.output(trigger, "/password");
  existing.inspectCodeLogs(sink, "console.log($json.password)");
  changeDuringProjection = true;
  const constructing = make();
  const during = constructing.resolve(sink, "={{ $json.password }}");
  assert.equal(during.status, "partial");
  assert.ok(during.diagnosticCodes.includes(diagnostic));
  for (const flow of [existing, constructing, make()]) {
    for (const value of [
      flow.resolve(sink, "={{ $json.password }}"),
      flow.resolveExpression(sink, "$json.password"),
      flow.output(trigger, "/password"),
      flow.selectValue(sink, cell.value, ["password"]),
      ...flow.inspectCodeLogs(sink, "console.log($json.password)").arguments,
    ]) {
      assert.equal(value.status, "partial");
      assert.ok(value.diagnosticCodes.includes(diagnostic));
      assert.ok(value.sensitivityClasses.includes("secret_candidate"));
      assert.deepEqual(value.guards, []);
    }
    assert.ok(
      flow.diagnostics.some(
        (d) => d.nodeKey === trigger && d.code === diagnostic,
      ),
    );
  }
  // Consumer/provider mistakes cannot turn a previously observed partial flow clean.
  cell.codes = [];
  cell.revision++;
  assert.ok(
    existing.output(trigger, "/password").diagnosticCodes.includes(diagnostic),
  );
  for (const constant of ["public", ""]) {
    const resolved = existing.resolve(sink, constant);
    assert.equal(resolved.status, "resolved");
    assert.equal(resolved.constant, constant);
    assert.equal(resolved.diagnosticCodes.includes(diagnostic), false);
  }
});

test("subworkflow diagnostic uncertainty is scoped to callers without polluting parent triggers", () => {
  const ctx = createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          node("Trigger", "executeWorkflowTrigger", {}, 1.1),
          node("Call", "executeWorkflow", {}, 1.4),
          node("FromTrigger", "noOp"),
          node("FromCall", "noOp"),
        ],
        connections: {
          Trigger: { main: [[edge("FromTrigger")]] },
          Call: { main: [[edge("FromCall")]] },
        },
      }),
    ),
  );
  const trigger = ctx.nodeByName.get("Trigger").key;
  const callKey = ctx.nodeByName.get("Call").key;
  const fromTrigger = ctx.nodeByName.get("FromTrigger").key;
  const fromCall = ctx.nodeByName.get("FromCall").key;
  let subCodes = [];
  let rev = 1;
  const childOutput = sourceFlow.output(sourceKey, "/body");
  const flow = buildValueFlow(ctx, {
    callContext: "caller",
    inputBindingState: {
      revision: () => rev,
      valueRevision: () => 1,
      get: () => sourceFlow.output(sourceKey, "/body"),
      diagnosticCodes: () => [],
      subworkflowDiagnosticCodes: (key) => (key === callKey ? subCodes : []),
    },
    resolveSubworkflowOutput: (key) =>
      key === callKey ? childOutput : undefined,
    resolveForeignOrigin: (origin, path) =>
      sourceFlow.projectOrigin(origin, path),
  });
  assert.equal(
    flow.resolve(fromCall, "={{ $json.password }}").status,
    "resolved",
  );
  assert.equal(
    flow.resolve(fromTrigger, "={{ $json.password }}").status,
    "resolved",
  );
  subCodes = [diagnostic];
  rev++;
  const tainted = flow.resolve(fromCall, "={{ $json.password }}");
  assert.equal(tainted.status, "partial");
  assert.ok(tainted.diagnosticCodes.includes(diagnostic));
  const cleanTrigger = flow.resolve(fromTrigger, "={{ $json.password }}");
  assert.equal(cleanTrigger.status, "resolved");
  assert.equal(cleanTrigger.diagnosticCodes.includes(diagnostic), false);
  assert.ok(
    flow.diagnostics.some(
      (d) => d.nodeKey === callKey && d.code === diagnostic,
    ),
  );
  assert.equal(
    flow.diagnostics.some(
      (d) => d.nodeKey === trigger && d.code === diagnostic,
    ),
    false,
  );
});

test("provider absence is authoritative over a legacy binding snapshot", () => {
  const ctx = context(),
    trigger = ctx.nodeByName.get("Trigger").key;
  const legacy = sourceFlow.output(sourceKey, "/body/password");
  const flow = buildValueFlow(ctx, {
    inputBindings: new Map([[trigger, legacy]]),
    inputBindingState: {
      revision: () => 1,
      valueRevision: () => 1,
      get: () => undefined,
      diagnosticCodes: () => [],
    },
  });
  assert.ok(
    !flow.output(trigger, "").sensitivityClasses.includes("secret_candidate"),
  );
});

test("uncertainty overlay visits cached structured values without deleting candidate evidence", () => {
  const candidate = sourceFlow.output(sourceKey, "/body/password");
  const literal = sourceFlow.resolve(sourceKey, "public");
  const raw = mappedValue(
    { "/candidate": candidate, "/literal": literal },
    sourceKey,
  );
  raw.representativeElement = candidate;
  raw.projectionAlternatives = [candidate];
  raw.projectionDependencies = [candidate];
  const value = applyValueUncertainty(raw, [diagnostic]);
  for (const part of [
    value,
    value.fields["/candidate"],
    value.fields["/literal"],
    value.representativeElement,
    ...value.projectionAlternatives,
    ...value.projectionDependencies,
  ]) {
    assert.notEqual(part.status, "resolved");
    assert.ok(part.diagnosticCodes.includes(diagnostic));
    assert.equal(part.constant, undefined);
    assert.deepEqual(part.guards, []);
  }
  assert.deepEqual(value.fields["/candidate"].origins, candidate.origins);
  assert.ok(
    value.fields["/candidate"].sensitivityClasses.includes("secret_candidate"),
  );
  assert.equal(literal.constant, "public");
});

test("an uncertain observation remains projectable without promoting structurally unknown inputs", () => {
  const ctx = context(),
    key = ctx.nodeByName.get("Sink").key;
  const flow = buildValueFlow(ctx, {
    callContext: "consumer",
    resolveForeignOrigin: (origin, path) =>
      sourceFlow.projectOrigin(origin, path),
  });
  const raw = sourceFlow.output(sourceKey, "/body");
  const view = applyValueUncertainty(raw, [diagnostic]);
  const repeated = applyValueUncertainty(structuredClone(view), [diagnostic]);
  const projected = flow.selectValue(key, repeated, ["password"]);
  assert.ok(projected.sensitivityClasses.includes("secret_candidate"));
  assert.equal(projected.status, "partial");
  assert.equal(
    projected.diagnosticCodes.filter((code) => code === diagnostic).length,
    1,
  );
  assert.deepEqual(projected.guards, []);
  const unknown = {
    ...raw,
    status: "unknown",
    diagnosticCodes: ["unsupported_shape"],
    origins: [],
    fields: undefined,
  };
  const absent = flow.selectValue(
    key,
    applyValueUncertainty(unknown, [diagnostic]),
    ["password"],
  );
  assert.notEqual(absent.status, "resolved");
  assert.ok(!absent.sensitivityClasses.includes("secret_candidate"));
});
