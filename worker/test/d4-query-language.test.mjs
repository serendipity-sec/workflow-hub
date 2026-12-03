import assert from "node:assert/strict";
import test from "node:test";
import { parameterTemplate } from "../dist/workflow/parameter-template.js";
import { createContext } from "../dist/workflow/static-context.js";
import { analyzeQueryLanguage } from "../dist/rules/query-language.js";
import { ruleResultSchema } from "../dist/contracts/static-contract.js";
const fixed = "https://docs.google.com/spreadsheets/d/synthetic/gviz/tq";
test("expression-created URL query delimiters and unresolved suffixes are accounted for", () => {
  const suffix = "{{ $json.query }}";
  assert.equal(
    inspect("", "=" + fixed + "?lang=en{{ '&tq=' }}" + suffix, 4.2, []).findings
      .length,
    1,
  );
  const unknown = inspect(
    "",
    "=" + fixed + "?lang=en{{ $json.suffix }}",
    4.2,
    [],
  );
  assert.ok(unknown.coverage.some(({ status }) => status === "partial"));
  assert.equal(
    inspect("", "=" + fixed + "?lang=en%26tq%3D" + suffix, 4.2, []).findings
      .length,
    0,
  );
  assert.equal(
    inspect("", "=" + fixed + "#note{{ '&tq=' }}" + suffix, 4.2, []).findings
      .length,
    0,
  );
  for (const prefix of ["?TQ=docs&lang=en", "?lang=x?tq=docs&lang=en"])
    assert.ok(
      inspect(
        "",
        "=" + fixed + prefix + "{{ $json.suffix }}",
        4.2,
        [],
      ).coverage.some(({ status }) => status === "partial"),
    );
  assert.equal(
    inspect("", "=" + fixed + "?lang={{ 'en' }}", 4.2, []).coverage[0].status,
    "not_applicable",
  );
});
test("an unresolved Visualization URL suffix can introduce a query outside the fragment", () => {
  const suffix = "{{ $json.suffix }}";
  const result = inspect("unused", "=" + fixed + suffix, 4.2, []);
  assert.deepEqual(result.findings, []);
  assert.ok(result.coverage.some(({ status }) => status === "partial"));
  assert.ok(
    result.diagnostics.some(
      ({ code }) => code === "query_language_context_unresolved",
    ),
  );
  const fragment = inspect("unused", "=" + fixed + "#local" + suffix, 4.2, []);
  assert.equal(fragment.coverage[0].status, "not_applicable");
  const dynamicSheet =
    "=https://docs.google.com/spreadsheets/d/{{ $json.sheetId }}/gviz/tq{{ $json.suffix }}";
  assert.ok(
    inspect("unused", dynamicSheet, 4.2, []).coverage.some(
      ({ status }) => status === "partial",
    ),
  );
});
test("a defined query delimiter differs from encoded data and unresolved expressions", () => {
  const url = (separator) =>
    "=" + fixed + "?tq" + separator + "{{ $json.body.query }}";
  assert.equal(inspect("unused", url("{{ '=' }}")).findings.length, 1);
  assert.equal(inspect("unused", url("%3D")).findings.length, 0);
  const unresolved = inspect("unused", url("{{ $json.separator }}"));
  assert.ok(unresolved.coverage.some((entry) => entry.status === "partial"));
  assert.ok(
    unresolved.diagnostics.some(
      (d) => d.code === "query_language_context_unresolved",
    ),
  );
});
test("PR71 minor: dynamic endpoint paths remain partial without hiding possible tq candidates", () => {
  for (const [path, gap, possible] of [
    ["{{ $json.sheet }}", true, true],
    ["{{ 'fixed' }}", false, true],
    ["{{ 'team/archive' }}", true, false],
    ["{{ '..' }}", true, false],
    ["{{ '.' }}", true, false],
    ["{{ '%2e%2e' }}", true, false],
  ]) {
    const url = "=" + fixed.replace("/synthetic/", "/" + path + "/");
    for (const query of ["select%20A", "{{ $json.body.query }}"]) {
      const result = inspect("unused", url + "?tq=" + query);
      assert.equal(
        result.diagnostics.some(
          (d) => d.code === "query_language_endpoint_unresolved",
        ),
        gap,
      );
      assert.equal(
        result.findings.length,
        possible && query.includes("$json") ? 1 : 0,
      );
      if (gap)
        assert.ok(result.coverage.some((entry) => entry.status === "partial"));
    }
  }
  assert.equal(
    inspect("unused", "=" + fixed + "#note?tq={{ $json.body.query }}").findings
      .length,
    0,
  );
});
test("PR71 minor: fixed path delimiters define the actual query without inventing expressions", () => {
  for (const [piece, found] of [
    ["synthetic/gviz/tq?ignored=", false],
    ["synthetic/gviz/tq#fragment", false],
    ["synthetic/gviz/tq?tq=select%20A&ignored=", false],
    ["synthetic/gviz/tq?tq=", true],
    ["synthetic/gviz/tq?t\tq=", true],
    ["synthetic/gviz/tq?\ttq=", true],
    ["synthetic/gviz/tq?t\nq=", true],
    ["synthetic/gviz/tq?tq\r=", true],
    ["synthetic/gviz/tq?t%09q=", false],
    [
      "synthetic/gviz/tq?tq=%7B%7B%20%24json.body.other%20%7D%7D&ignored=",
      false,
    ],
  ]) {
    const url =
      "=https://docs.google.com/spreadsheets/d/{{ " +
      JSON.stringify(piece) +
      " }}/gviz/tq?tq={{ $json.body.query }}";
    const r = inspect("unused", url);
    assert.equal(r.findings.length > 0, found, piece);
  }
  const literalControl =
    "=https://docs.goo\tgle.com/spreadsheets/d/fixed/gviz/tq?t\nq={{ $json.body.query }}";
  assert.equal(inspect("unused", literalControl).findings.length, 1);
});
test("PR71: normalized query names preserve original expression boundaries", () => {
  for (const control of ["\t", "\r", "\n"]) {
    const inactiveName = "{" + control + "{ 't' }}{{ 'q' }}";
    assert.equal(
      inspect(
        "unused",
        "=" + fixed + "?" + inactiveName + "={{ $json.body.query }}",
      ).findings.length,
      0,
    );
    assert.equal(
      inspect(
        "unused",
        "=" +
          fixed +
          "?{{ 't' }}" +
          control +
          "{{ 'q' }}={{ $json.body.query }}",
      ).findings.length,
      1,
    );
    const piece = 'synthetic/gviz/tq?{"t"}';
    assert.equal(
      inspect(
        "unused",
        "=https://docs.google.com/spreadsheets/d/{{ " +
          JSON.stringify(piece.replace('{\"t\"}', "{" + control + "{ 't' }}")) +
          " }}{{ 'q' }}={{ $json.body.query }}",
      ).findings.length,
      0,
    );
  }
});
test("PR71: cached name pieces cannot amplify past the string inference budget", () => {
  const name = "{{ $json.key }}".repeat(8);
  const c = createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          {
            id: "Name",
            name: "Name",
            type: "n8n-nodes-base.set",
            typeVersion: 3.4,
            parameters: {
              assignments: {
                assignments: [
                  { name: "key", type: "string", value: "x".repeat(16000) },
                ],
              },
            },
          },
          {
            id: "Query",
            name: "Query",
            type: "n8n-nodes-base.httpRequest",
            typeVersion: 4.2,
            parameters: {
              url: "=" + fixed + "?" + name + "={{ $json.body.query }}",
            },
          },
        ],
        connections: {
          Name: { main: [[{ node: "Query", type: "main", index: 0 }]] },
        },
      }),
    ),
  );
  const result = ruleResultSchema.parse(analyzeQueryLanguage(c)[0]);
  assert.equal(result.findings.length, 0);
  assert.ok(
    result.diagnostics.some(
      (d) => d.code === "query_language_parameter_name_unresolved",
    ),
  );
  assert.ok(result.coverage.some((c) => c.status === "partial"));
});
test("PR71: expression-valued query names resolve constants and retain unknown mapping gaps", () => {
  for (const [name, found, gap] of [
    ["={{ 'tq' }}", true, false],
    ["={{ 'lang' }}", false, false],
    ["={{ $json.name }}", false, true],
  ]) {
    for (const sendQuery of [true, false]) {
      const c = createContext(
        Buffer.from(
          JSON.stringify({
            nodes: [
              {
                id: "q",
                name: "Query",
                type: "n8n-nodes-base.httpRequest",
                typeVersion: 4.2,
                parameters: {
                  url: fixed,
                  sendQuery,
                  queryParameters: {
                    parameters: [{ name, value: "={{ $json.body.query }}" }],
                  },
                },
              },
            ],
            connections: {},
          }),
        ),
      );
      const result = ruleResultSchema.parse(analyzeQueryLanguage(c)[0]);
      assert.equal(result.findings.length > 0, sendQuery && found);
      assert.equal(
        result.diagnostics.some(
          (d) => d.code === "query_language_parameter_name_unresolved",
        ),
        sendQuery && gap,
      );
      if (sendQuery && gap)
        assert.ok(result.coverage.some((c) => c.status === "partial"));
    }
  }
  assert.equal(
    inspect("unused", "=" + fixed + "?{{ 'tq' }}={{ $json.body.query }}")
      .findings.length,
    1,
  );
  const unknown = inspect(
    "unused",
    "=" + fixed + "?{{ $json.key }}={{ $json.body.query }}",
  );
  assert.ok(
    unknown.diagnostics.some(
      (d) => d.code === "query_language_parameter_name_unresolved",
    ),
  );
});
test("PR71: a possible dynamic JSON query mode remains partial", () => {
  for (const sendQuery of [true, "={{ $json.enabled }}", false]) {
    const context = createContext(
      Buffer.from(
        JSON.stringify({
          nodes: [
            {
              id: "q",
              name: "Query",
              type: "n8n-nodes-base.httpRequest",
              typeVersion: 4.2,
              parameters: {
                url: fixed,
                sendQuery,
                specifyQuery: "={{ $json.mode }}",
                jsonQuery: "={{ $json.queryObject }}",
              },
            },
          ],
          connections: {},
        }),
      ),
    );
    const result = ruleResultSchema.parse(analyzeQueryLanguage(context)[0]);
    const codes = result.diagnostics.map((d) => d.code);
    assert.equal(
      codes.includes("query_language_json_mapping_unresolved"),
      sendQuery !== false,
    );
    assert.equal(
      codes.includes("query_language_query_activation_unresolved"),
      sendQuery !== false,
    );
    if (sendQuery !== false)
      assert.ok(result.coverage.some((c) => c.status === "partial"));
  }
});
test("tq candidate overflow preserves findings and a valid partial rule across nodes", () => {
  const nodes = Array.from({ length: 3 }, (_, i) => ({
    id: `Query${i}`,
    name: `Query${i}`,
    type: "n8n-nodes-base.httpRequest",
    typeVersion: 4.3,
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
function inspect(
  value,
  url = fixed,
  version = 4.2,
  parameters = [{ name: "tq", value }],
) {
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
              queryParameters: { parameters },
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

test("repeated Visualization keypairs are overwritten only on older HTTP node versions", () => {
  const dynamic = { name: "tq", value: "={{ $json.body.query }}" };
  const fixedQuery = { name: "={{ 'tq' }}", value: "select A" };
  assert.equal(
    inspect("", fixed, 4.2, [dynamic, fixedQuery]).findings.length,
    0,
  );
  assert.equal(
    inspect("", fixed, 4.2, [fixedQuery, dynamic]).findings.length,
    1,
  );
  assert.equal(
    inspect("", fixed, 4.3, [dynamic, fixedQuery]).findings.length,
    1,
  );
});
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

test("PR71: URL names decode once and only original template holes carry provenance", () => {
  const query = "{{ $json.body.query }}";
  for (const key of ["tq", "%74q", "t%71", "%74%71"])
    assert.equal(
      inspect("unused", "=" + fixed + "?" + key + "=" + query).findings.length,
      1,
      key,
    );
  assert.equal(
    inspect("unused", "=" + fixed + "?%2574q=" + query).findings.length,
    0,
  );
  const literal = "%7B%7B%20%24json.body.query%20%7D%7D";
  for (const suffix of [
    "",
    "&other={{ 'fixed' }}",
    "&other={{ $json.body.other }}",
  ])
    assert.equal(
      inspect("unused", "=" + fixed + "?tq=" + literal + suffix).findings
        .length,
      0,
    );
  assert.equal(
    inspect("unused", "=" + fixed + "?tq=" + literal + "{{ $json.body.query }}")
      .findings.length,
    1,
  );
  assert.equal(
    inspect("unused", "=" + fixed + "?tq={{ $json.body.query + '&tail' }}")
      .findings.length,
    1,
  );
  assert.equal(
    inspect("unused", "=" + fixed + "?tq=%257B%257B%20literal%257D%257D")
      .findings.length,
    0,
  );
});

test("PR71: URL query provenance excludes unrelated dynamic parameters", () => {
  for (const query of ["{{ $json.query }}", "{{ $json.body.query }}"])
    for (const extra of ["", "&other={{ $json.other }}"])
      for (const literal of ["select%20A", "%7B%7B%20literal%20%7D%7D"])
        for (const key of ["tq", "%74q"]) {
          const context = createContext(
            Buffer.from(
              JSON.stringify({
                nodes: [
                  {
                    id: "set",
                    name: "Fixed query",
                    type: "n8n-nodes-base.set",
                    typeVersion: 3.4,
                    parameters: {
                      assignments: {
                        assignments: [
                          { name: "query", type: "string", value: "select A" },
                        ],
                      },
                      includeOtherFields: true,
                    },
                  },
                  {
                    id: "query",
                    name: "Query",
                    type: "n8n-nodes-base.httpRequest",
                    typeVersion: 4.2,
                    parameters: {
                      url:
                        "=" + fixed + "?" + key + "=" + literal + query + extra,
                    },
                  },
                ],
                connections: {
                  "Fixed query": {
                    main: [[{ node: "Query", type: "main", index: 0 }]],
                  },
                },
              }),
            ),
          );
          const result = ruleResultSchema.parse(
            analyzeQueryLanguage(context)[0],
          );
          assert.equal(result.findings.length, query.includes("body") ? 1 : 0);
        }
});

test("PR71: query parameter extraction scopes to query segment and normalizes expression names", () => {
  assert.equal(
    inspect(
      "unused",
      "=https://{{ 'user&x=y' }}@docs.google.com/spreadsheets/d/synthetic/gviz/tq?tq={{ $json.body.query }}",
    ).findings.length,
    1,
  );
  assert.equal(
    inspect("unused", `=${fixed}#section?tq={{ $json.body.query }}`).findings
      .length,
    0,
  );
  for (const control of ["\t", "\r", "\n"]) {
    assert.equal(
      inspect(
        "unused",
        `=${fixed}?{{ 't' + ${JSON.stringify(control)} + 'q' }}={{ $json.body.query }}`,
      ).findings.length,
      1,
    );
  }
  assert.equal(
    inspect("unused", `=${fixed}?{{ 't%09q' }}={{ $json.body.query }}`).findings
      .length,
    0,
  );
  const injectedName = inspect(
    "unused",
    `=${fixed}?{{ 'a&tq' }}={{ $json.body.query }}`,
  );
  assert.equal(injectedName.findings.length, 1);
});
