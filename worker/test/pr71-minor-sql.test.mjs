import assert from "node:assert/strict";
import test from "node:test";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";
import {
  sqlQueryFacts,
  sqlLexicalView,
  inspectSqlOperation,
} from "../dist/workflow/sql-semantics.js";
import { analyzeAdvancedRisks } from "../dist/rules/advanced-risks.js";
import { analyzeStatic } from "../dist/analysis/static-engine.js";
import { classifyCoverageCause } from "../dist/service/coverage-causes.js";

test("PR71 minor: plain Postgres substitution retains escaped opening delimiters", () => {
  for (const slashes of ["", "\\", "\\\\"]) {
    const query = "SELECT E'" + slashes + "{{ $json.body.label }}' AS label";
    const bytes = Buffer.from(
      JSON.stringify({
        nodes: [
          {
            id: "input",
            name: "Input",
            type: "n8n-nodes-base.webhook",
            typeVersion: 2.1,
            parameters: {},
          },
          {
            id: "db",
            name: "DB",
            type: "n8n-nodes-base.postgres",
            typeVersion: 2.8,
            parameters: { operation: "executeQuery", query },
          },
        ],
        connections: {
          Input: { main: [[{ node: "DB", type: "main", index: 0 }]] },
        },
      }),
    );
    const c = createContext(bytes),
      flow = buildValueFlow(c);
    const facts = sqlQueryFacts(query, c.nodes[1].key, flow);
    assert.equal(facts.templates.length, 1);
    assert.ok(facts.templates[0].value.origins.length > 0);
    assert.ok(
      analyzeAdvancedRisks(c, flow)
        .flatMap((r) => r.findings)
        .some((f) =>
          f.evidence.some(
            (e) => e.code === "sql_structure_or_quoted_input_candidate",
          ),
        ),
    );
    const base = analyzeStatic(bytes, {
      tool: "gitleaks",
      version: "8.30.1",
      status: "completed",
      findings: [],
    });
    assert.notEqual(base.status, "error");
    assert.ok(
      base.rules.some((r) => r.category === "sql" && r.findings.length > 0),
    );
  }
});

test("PR71 minor: CR, LF and CRLF terminate Postgres line comments before casts", () => {
  for (const end of ["\r", "\n", "\r\n"]) {
    const query = "-- note" + end + "SELECT $1::int";
    assert.ok(
      sqlLexicalView(query, "Postgresql").text.includes("SELECT $1::int"),
    );
    const parsed = inspectSqlOperation(query);
    assert.equal(parsed.status, "parsed");
    assert.deepEqual(parsed.operations, ["select"]);
    assert.equal(parsed.valueParameterCount, 1);
  }
});

test("PR71: plain Postgres unclosed braces stay SQL data while syntax errors and limits stay distinct", () => {
  const makeSql = (query) =>
    Buffer.from(
      JSON.stringify({
        nodes: [
          {
            id: "db",
            name: "DB",
            type: "n8n-nodes-base.postgres",
            typeVersion: 2.8,
            parameters: { operation: "executeQuery", query },
          },
        ],
        connections: {},
      }),
    );
  const gitleaks = {
    tool: "gitleaks",
    version: "8.30.1",
    status: "completed",
    findings: [],
  };

  const literal = makeSql("SELECT '{{' AS marker");
  const literalCtx = createContext(literal);
  const literalFacts = sqlQueryFacts(
    "SELECT '{{' AS marker",
    literalCtx.nodes[0].key,
    buildValueFlow(literalCtx),
  );
  assert.equal(literalFacts.malformed, false);
  assert.deepEqual(literalFacts.templates, []);
  assert.equal(literalFacts.dynamicQuery, undefined);
  assert.equal(
    analyzeAdvancedRisks(
      literalCtx,
      buildValueFlow(literalCtx),
    )[0].diagnostics.some(
      (d) => d.code === "sql_dynamic_expression_unresolved",
    ),
    false,
  );
  assert.equal(
    analyzeStatic(literal, gitleaks).rules.some(
      (r) =>
        r.category === "sql" &&
        (r.findings.length > 0 ||
          r.diagnostics.some(
            (d) => d.code === "sql_dynamic_expression_unresolved",
          )),
    ),
    false,
  );

  for (const broken of [
    "=SELECT '{{' AS marker",
    "SELECT '{{ 1 + }}' AS broken",
  ]) {
    const brokenCtx = createContext(makeSql(broken));
    const brokenFacts = sqlQueryFacts(
      broken,
      brokenCtx.nodes[0].key,
      buildValueFlow(brokenCtx),
    );
    assert.equal(brokenFacts.malformed, true, broken);
    assert.ok(
      analyzeAdvancedRisks(brokenCtx, buildValueFlow(brokenCtx))
        .flatMap((r) => r.diagnostics)
        .some((d) => d.code === "sql_dynamic_expression_unresolved"),
      broken,
    );
  }

  const manyQuery = "SELECT " + Array(4097).fill("{{ 1 }}").join(" + ");
  const manyBytes = makeSql(manyQuery);
  const manyCtx = createContext(manyBytes);
  const manyFacts = sqlQueryFacts(
    manyQuery,
    manyCtx.nodes[0].key,
    buildValueFlow(manyCtx),
  );
  assert.equal(manyFacts.limitExceeded, true);
  const advDiags = analyzeAdvancedRisks(manyCtx, buildValueFlow(manyCtx))
    .flatMap((r) => r.diagnostics)
    .map((d) => d.code);
  assert.ok(advDiags.includes("sql_template_limit"));
  assert.equal(advDiags.includes("sql_dynamic_expression_unresolved"), false);
  const staticDiags = analyzeStatic(manyBytes, gitleaks)
    .rules.flatMap((r) => r.diagnostics)
    .map((d) => d.code);
  assert.ok(staticDiags.includes("sql_template_limit"));
  assert.equal(
    classifyCoverageCause("sql_template_limit").kind,
    "analyzer_extension",
  );
  assert.equal(
    classifyCoverageCause("item_order_unverified").kind,
    "mixed_provenance",
  );
});
