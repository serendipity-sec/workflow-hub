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
