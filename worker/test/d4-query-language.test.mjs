import assert from "node:assert/strict";
import test from "node:test";
import { parameterTemplate } from "../dist/workflow/parameter-template.js";
import { createContext } from "../dist/workflow/static-context.js";
import { analyzeQueryLanguage } from "../dist/rules/query-language.js";
import { ruleResultSchema } from "../dist/contracts/static-contract.js";
const fixed = "https://docs.google.com/spreadsheets/d/synthetic/gviz/tq";
test("tq candidate overflow preserves findings and a valid partial rule across nodes", () => {
  const nodes = Array.from({ length: 3 }, (_, i) => ({
    id: `Query${i}`,
    name: `Query${i}`,
    type: "n8n-nodes-base.httpRequest",
    typeVersion: 4.2,
    parameters: {
      url: fixed,
      sendQuery: true,
      queryParameters: {
        parameters: Array.from({ length: 100 }, () => ({
          name: "tq",
          value: "={{ $json.userQuery }}",
        })),
      },
    },
  }));
  const result = ruleResultSchema.parse(
    analyzeQueryLanguage(
      createContext(Buffer.from(JSON.stringify({ nodes, connections: {} }))),
    )[0],
  );
  assert.equal(result.findings.length, 240);
  assert.ok(
    result.diagnostics.some(
      (diagnostic) =>
        diagnostic.code === "query_language_field_limit" &&
        diagnostic.location.nodeKey === null,
    ),
  );
  assert.ok(result.coverage.every((scope) => scope.status === "partial"));
});
function inspect(value, url = fixed, version = 4.2) {
  const c = createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          {
            id: "in",
            name: "Input",
            type: "n8n-nodes-base.webhook",
            typeVersion: 2.1,
            parameters: {},
          },
          {
            id: "out",
            name: "Query",
            type: "n8n-nodes-base.httpRequest",
            typeVersion: version,
            parameters: {
              url,
              sendQuery: true,
              queryParameters: { parameters: [{ name: "tq", value }] },
            },
          },
        ],
        connections: {
          Input: { main: [[{ node: "Query", type: "main", index: 0 }]] },
        },
      }),
    ),
  );
  return ruleResultSchema.parse(analyzeQueryLanguage(c)[0]);
}
test("S08: pinned n8n delimiter ends at the first unescaped closer even in JS; valid escapes preserve code", () => {
  for (const value of [
    '={{ "\\}}" }}',
    "={{ ({x:{y:2} }).x }}",
    '={{ /\\}}/.test("\\}}") }}',
    "={{ `prefix ${ {a:1}.a } suffix` }}",
    "={{ 1 /* \\}} */ }}",
  ]) {
    const p = parameterTemplate(value);
    assert.equal(p.malformed, false, value);
    assert.equal(p.holes.length, 1, value);
    assert.equal(
      p.holes[0].expression,
      value.slice(1).replace(/\\\}\}/g, "}}"),
    );
  }
  for (const value of [
    '={{ "}}" }}',
    "={{ ({x:{y:2}}).x }}",
    '={{ /}}/.test("}}") }}',
    "={{ 1 /* }} */ }}",
  ])
    assert.equal(parameterTemplate(value).malformed, true, value);
  assert.equal(parameterTemplate("=literal \\{{ noCode }}").holes.length, 0);
  assert.equal(parameterTemplate('={{ "unterminated }}').malformed, true);
  assert.equal(parameterTemplate("literal {{ $json.input }}").holes.length, 0);
});
test("S11/S12/S13: Google tq risk with source evidence; constants safe, encoding not a proof", () => {
  assert.equal(
    inspect("=select A where B = '{{ $json.body.name }}'").findings.length,
    1,
  );
  const encoded = inspect("={{ encodeURIComponent($json.body.query) }}");
  assert.equal(encoded.findings.length, 1);
  assert.ok(
    encoded.findings[0].evidence.some(
      (e) => e.code === "declared_value_origin",
    ),
  );
  assert.equal(inspect("select A where B = 'fixed'").findings.length, 0);
  assert.equal(inspect("={{ 'select A' }}").findings.length, 0);
  assert.equal(
    inspect("={{ $json.body.choice ? 'select A' : 'select B' }}").findings
      .length,
    0,
  );
  assert.equal(
    inspect(
      "=select A where B = date '{{ new Date($json.body.date).toISOString().slice(0, 10) }}'",
    ).findings.length,
    0,
  );
  assert.equal(
    inspect("={{ $json.body.choice ? 'select A' : $json.body.query }}").findings
      .length,
    1,
  );
  assert.equal(
    inspect("=select A where B = date '{{ $json.body.date }}'").findings.length,
    1,
  );
  assert.equal(
    inspect("unused", fixed + "?tq={{ $json.body.query }}").findings.length,
    0,
  ); // no '=' marker: literal node parameter
  assert.equal(
    inspect(
      "unused",
      "=" + fixed + "?tq={{ encodeURIComponent($json.body.query) }}",
    ).findings.length,
    1,
  );
});
test("S14: tq label alone is not proof of Google language; unsupported versions and malformed input stay partial", () => {
  const unknown = inspect(
    "={{ $json.body.query }}",
    "https://example.test/search",
  );
  assert.equal(unknown.findings.length, 0);
  assert.ok(
    unknown.diagnostics.some(
      (d) => d.code === "query_language_endpoint_unresolved",
    ),
  );
  assert.equal(
    inspect("={{ $json.body.query }}", fixed, 999).coverage[0].status,
    "partial",
  );
  assert.equal(
    inspect("={{ $json.body.query ", fixed).coverage[0].status,
    "partial",
  );
});
