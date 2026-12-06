import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { assessBytes } from "../dist/assessment/assessment-engine.js";
import { classifyCoverageCause } from "../dist/service/coverage-policy.js";
import { buildServiceReport } from "../dist/service/service-report.js";

const mockTools = async () => ({
  gitleaks: {
    tool: "gitleaks",
    version: "8.30.1",
    status: "completed",
    findings: [],
  },
  native: {
    tool: "native_inspection",
    version: "1.0.0",
    modes: ["nlp", "python"].map((mode) => ({
      mode,
      status: "completed",
      findings: [],
      diagnostics: [],
      versions: {
        python: "3.12.10",
        presidio: mode === "nlp" ? "2.2.366" : null,
        spacy: mode === "nlp" ? "3.8.18" : null,
        model: mode === "nlp" ? "en_core_web_sm@3.8.0" : null,
      },
    })),
  },
});

const workerRoot = fileURLToPath(new URL("..", import.meta.url));
const nonDiagnosticIdentifiers = new Set([
  "external_trigger",
  "javascript_alias_flow_candidate",
  "memory",
  "model_generated",
  "no_supported_sink",
  "node_output",
  "retrieval_tool",
  "retry_approval_same_argument_policy_declared",
  "run_once",
  "same_arguments",
  "static_possible",
  "supported_path",
]);

function walkTs(dir) {
  const results = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) results.push(...walkTs(full));
    else if (entry.name.endsWith(".ts")) results.push(full);
  }
  return results;
}

function collectStrings(node) {
  if (!node) return [];
  const out = [];
  const visit = (n) => {
    if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n))
      out.push(n.text);
    else ts.forEachChild(n, visit);
  };
  visit(node);
  return out;
}

function collectEmittedDiagnostics() {
  const emitted = new Map();
  const record = (code, file) => {
    if (
      !code ||
      !/^[a-z][a-z0-9_]+$/.test(code) ||
      nonDiagnosticIdentifiers.has(code)
    )
      return;
    if (!emitted.has(code)) emitted.set(code, new Set());
    emitted.get(code).add(path.relative(workerRoot, file).replace(/\\/g, "/"));
  };

  for (const file of walkTs(path.join(workerRoot, "src"))) {
    const rel = path.relative(workerRoot, file).replace(/\\/g, "/");
    if (
      rel === "src/service/coverage-policy.ts" ||
      rel === "src/service/service-report.ts"
    )
      continue;
    const text = readFileSync(file, "utf8");
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
    const visit = (node) => {
      if (ts.isCallExpression(node)) {
        const exprText = node.expression.getText(sf);
        const name = ts.isIdentifier(node.expression)
          ? node.expression.text
          : ts.isPropertyAccessExpression(node.expression)
            ? node.expression.name.text
            : "";
        if (
          name === "push" &&
          /\.(diagnostics|gaps|diagnosticCodes)$/.test(exprText)
        ) {
          for (const arg of node.arguments)
            for (const str of collectStrings(arg))
              if (str.includes("_")) record(str, file);
        } else if (
          exprText === "scope.diagnostic" ||
          exprText === "this.diagnostic" ||
          exprText === "diagnostic" ||
          exprText === "diag"
        ) {
          const arg =
            exprText === "diagnostic" && node.arguments.length >= 3
              ? node.arguments[2]
              : node.arguments[0];
          for (const str of collectStrings(arg))
            if (str.includes("_")) record(str, file);
        } else if (name === "addDiagnostic" || name === "addDiag") {
          for (const str of collectStrings(node.arguments[1]))
            if (str.includes("_")) record(str, file);
        } else if (
          exprText === "this.note" ||
          exprText === "host.note" ||
          exprText === "note"
        ) {
          const arg =
            exprText === "this.note" ? node.arguments[1] : node.arguments[0];
          for (const str of collectStrings(arg))
            if (str.includes("_")) record(str, file);
        } else if (exprText === "this.unknown" || exprText === "host.unknown") {
          const arg =
            exprText === "this.unknown" ? node.arguments[1] : node.arguments[0];
          for (const str of collectStrings(arg))
            if (str.includes("_")) record(str, file);
        } else if (
          name === "partialValue" ||
          name === "applyValueUncertainty"
        ) {
          for (const str of collectStrings(node.arguments[1]))
            if (str.includes("_")) record(str, file);
        } else if (exprText === "unresolved") {
          for (const str of collectStrings(node.arguments[0]))
            if (str.includes("_")) record(str, file);
        } else if (exprText === "unsupported" && node.arguments.length >= 2) {
          for (const str of collectStrings(node.arguments[1]))
            if (str.includes("_")) record(str, file);
        } else if (
          exprText === "failure" &&
          rel === "src/runtime/native-inspection.ts"
        ) {
          for (const str of collectStrings(node.arguments[1]))
            if (str.includes("_")) record(str, file);
        }
      } else if (ts.isPropertyAssignment(node)) {
        const key = node.name.getText(sf).replace(/["']/g, "");
        if (
          (key === "diagnostics" ||
            key === "diagnosticCodes" ||
            key === "gaps") &&
          !rel.startsWith("src/contracts/")
        ) {
          for (const str of collectStrings(node.initializer))
            if (str.includes("_")) record(str, file);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }

  const pyPath = path.join(workerRoot, "tools/native-inspection.py");
  const py = readFileSync(pyPath, "utf8");
  for (const m of py.matchAll(/diagnostic\(\s*"([a-z0-9_]+)"/g))
    record(m[1], pyPath);
  for (const m of py.matchAll(/"code"\s*:\s*"([a-z0-9_]+)"/g))
    record(m[1], pyPath);

  record(
    "subworkflow_definition_unresolved",
    path.join(workerRoot, "src/service/service-report.ts"),
  );
  return emitted;
}

test("every emitted diagnostic code across src/ and tools/ is registered in coverage-policy and described in service-report", async () => {
  const emitted = collectEmittedDiagnostics();
  assert.ok(emitted.size >= 400);

  const unclassified = [];
  for (const [code, files] of emitted) {
    const cause = classifyCoverageCause(code);
    if (cause.kind === "unclassified")
      unclassified.push({ code, files: [...files] });
  }
  assert.deepEqual(
    unclassified,
    [],
    `Unclassified diagnostic codes found: ${JSON.stringify(unclassified)}`,
  );

  const srText = readFileSync(
    path.join(workerRoot, "src/service/service-report.ts"),
    "utf8",
  );
  const described = new Set(
    [...srText.matchAll(/"([a-z][a-z0-9_]{3,})"/g)].map((m) => m[1]),
  );
  const missingDescription = [...emitted.keys()].filter(
    (code) => !described.has(code),
  );
  assert.deepEqual(
    missingDescription,
    [],
    `Missing describe() entry in service-report.ts: ${missingDescription.join(", ")}`,
  );

  const baseReport = await assessBytes(
    Buffer.from(
      JSON.stringify({
        nodes: [
          {
            id: "Start",
            name: "Start",
            type: "n8n-nodes-base.manualTrigger",
            typeVersion: 1,
            parameters: {},
          },
        ],
        connections: {},
      }),
    ),
    { collectTools: mockTools, now: "2026-12-05T00:00:00.000Z" },
  );
  const targetRule = baseReport.files[0].extensionRules.find(
    (r) => r.ruleId === "CONTEXT_RUNTIME_EVIDENCE",
  );
  assert.ok(targetRule && targetRule.diagnostics.length > 0);
  for (const code of emitted.keys()) {
    const clone = structuredClone(baseReport);
    const rule = clone.files[0].extensionRules.find(
      (r) => r.ruleId === "CONTEXT_RUNTIME_EVIDENCE",
    );
    rule.diagnostics[0].code = code;
    const service = buildServiceReport(clone);
    const allCards = [
      ...service.analysisGaps,
      ...service.environmentChecks,
      ...service.scopeNotes,
    ];
    assert.ok(
      !allCards.some((card) => card.code === "unrecognized_diagnostic"),
      `Code "${code}" fell back to unrecognized_diagnostic in buildServiceReport`,
    );
    assert.ok(
      allCards.some((card) => card.code === code),
      `Code "${code}" did not appear in serviceReport diagnostic groups`,
    );
  }
});
