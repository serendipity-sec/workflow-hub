import assert from "node:assert/strict";
import test from "node:test";
import { createContext } from "../dist/workflow/static-context.js";
import { analyzeFlow } from "../dist/rules/static-flow.js";
import { analyzeAdvancedRisks } from "../dist/rules/advanced-risks.js";
import { analyzeSettings } from "../dist/rules/static-settings.js";
import { analyzeContent } from "../dist/rules/static-content.js";
import { ruleResultSchema } from "../dist/contracts/static-contract.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";

const node = (name, type, version, parameters = {}) => ({
  id: name,
  name,
  type: "n8n-nodes-base." + type,
  typeVersion: version,
  parameters,
});
function workflow(
  query = "=SELECT * FROM orders WHERE amount = {{ $json.body.amount }}",
) {
  const nodes = [
    node("Input", "webhook", 2.1),
    node("Guard", "if", 2.2, {
      conditions: {
        combinator: "and",
        options: { version: 2, typeValidation: "strict", caseSensitive: true },
        conditions: [
          {
            leftValue: "={{ $json.body.amount }}",
            rightValue: 7,
            operator: { type: "number", operation: "equals" },
          },
        ],
      },
    }),
    node("Database", "postgres", 2.8, { operation: "executeQuery", query }),
  ];
  return {
    nodes,
    connections: {
      Input: { main: [[{ node: "Guard", type: "main", index: 0 }]] },
      Guard: { main: [[{ node: "Database", type: "main", index: 0 }]] },
    },
  };
}
const codes = (r) => r.findings.flatMap((f) => f.evidence.map((e) => e.code));
const inspect = (document) => {
  const context = createContext(Buffer.from(JSON.stringify(document)));
  const base = ruleResultSchema.parse(
    analyzeFlow(context).find((r) => r.category === "sql"),
  );
  const extended = ruleResultSchema.parse(
    analyzeAdvancedRisks(context).find((r) => r.category === "sql"),
  );
  return { base, extended };
};
const assertRisk = (document) => {
  const { base, extended } = inspect(document);
  assert.ok(codes(base).includes("dynamic_sql_text"));
  assert.ok(
    codes(extended).some((c) =>
      [
        "sql_text_input_candidate",
        "sql_structure_or_quoted_input_candidate",
        "sql_dynamic_query_text_candidate",
      ].includes(c),
    ),
  );
  assert.ok(!codes(extended).includes("sql_numeric_value_guard_observed"));
};

test("both SQL rules accept the same checked value in SELECT * scalar position", () => {
  const { base, extended } = inspect(workflow());
  assert.equal(base.findings.length, 0);
  assert.ok(codes(extended).includes("sql_numeric_value_guard_observed"));
  assert.equal(base.profileVersion, "1.6.0");
  assert.equal(extended.profileVersion, "1.6.0");
});

test("many constant query holes do not spend the flow budget twice before a later guard", () => {
  const w = workflow();
  w.nodes.unshift(
    ...Array.from({ length: 4 }, (_, i) =>
      node("Fixed" + i, "postgres", 2.8, {
        operation: "executeQuery",
        query: "=SELECT " + Array(500).fill("{{ '7' }}").join(","),
      }),
    ),
  );
  // S10: the same stressed graph must retain its proof independently of the
  // serialized node order. Connections and stable IDs remain unchanged.
  for (const nodes of [
    w.nodes,
    [...w.nodes].reverse(),
    [...w.nodes.slice(4), ...w.nodes.slice(0, 4)],
  ]) {
    const { base, extended } = inspect({ ...w, nodes });
    const target = `/nodes/${nodes.findIndex((entry) => entry.name === "Database")}/parameters`;
    assert.ok(
      !base.findings.some((f) => f.location.pointer.startsWith(target)),
    );
    assert.ok(
      extended.findings.some(
        (f) =>
          f.location.pointer.startsWith(target) &&
          f.evidence.some((e) => e.code === "sql_numeric_value_guard_observed"),
      ),
    );
    assert.equal(
      [...base.diagnostics, ...extended.diagnostics].some((entry) =>
        /budget_exceeded/.test(entry.code),
      ),
      false,
    );
  }
});

for (const [name, mutate] of [
  [
    "different field",
    (w) => {
      w.nodes[1].parameters.conditions.conditions[0].leftValue =
        "={{ $json.body.other }}";
    },
  ],
  [
    "false output",
    (w) => {
      w.connections.Guard.main = [[], w.connections.Guard.main[0]];
    },
  ],
  [
    "bypass path",
    (w) => {
      w.connections.Input.main[0].push({
        node: "Database",
        type: "main",
        index: 0,
      });
    },
  ],
  [
    "original re-reference",
    (w) => {
      w.nodes[2].parameters.query =
        "SELECT * FROM orders WHERE amount = {{ $('Input').first().json.body.amount }}";
    },
  ],
  [
    "loose validation",
    (w) => {
      w.nodes[1].parameters.looseTypeValidation = true;
    },
  ],
  [
    "guard errors continue",
    (w) => {
      w.nodes[1].onError = "continueRegularOutput";
    },
  ],
  [
    "unknown guard version",
    (w) => {
      w.nodes[1].typeVersion = 99;
    },
  ],
  [
    "OR alternatives",
    (w) => {
      const f = w.nodes[1].parameters.conditions;
      f.combinator = "or";
      f.conditions.push({
        leftValue: "={{ $json.body.other }}",
        rightValue: 7,
        operator: { type: "number", operation: "equals" },
      });
    },
  ],
  [
    "quoted position",
    (w) => {
      w.nodes[2].parameters.query =
        "SELECT * FROM orders WHERE amount = '{{ $json.body.amount }}'";
    },
  ],
  [
    "dollar-quoted position",
    (w) => {
      w.nodes[2].parameters.query = "=SELECT $$ a = {{ $json.body.amount }} $$";
    },
  ],
  [
    "nested SQL comments",
    (w) => {
      w.nodes[2].parameters.query =
        "=SELECT 1 /* outer /* inner */ x = {{ $json.body.amount }} */";
    },
  ],
  [
    "structure position",
    (w) => {
      w.nodes[2].parameters.query = "SELECT * FROM {{ $json.body.amount }}";
    },
  ],
  [
    "multiple statements",
    (w) => {
      w.nodes[2].parameters.query += "; SELECT 1";
    },
  ],
  [
    "whole dynamic query",
    (w) => {
      w.nodes[2].parameters.query = "={{ $json.body.amount }}";
    },
  ],
])
  test("both SQL rules preserve risk: " + name, () => {
    const w = workflow();
    mutate(w);
    assertRisk(w);
  });

test("mutating the checked value after the guard invalidates both SQL proofs", () => {
  const w = workflow();
  w.nodes.push(
    node("Rewrite", "set", 3.4, {
      assignments: {
        assignments: [
          {
            name: "body.amount",
            value: "={{ $json.body.other }}",
            type: "string",
          },
        ],
      },
      options: {},
    }),
  );
  w.connections.Guard.main[0][0].node = "Rewrite";
  w.connections.Rewrite = {
    main: [[{ node: "Database", type: "main", index: 0 }]],
  };
  assertRisk(w);
});

for (const query of [
  "=SELECT * FROM orders WHERE amount = 7",
  "={{ 'SELECT * FROM orders WHERE amount = 7' }}",
  "=SELECT * FROM orders WHERE amount = {{ '7' }}",
  "={{ \"SELECT '\\u007b\\u007b literal \\u007d\\u007d'\" }}",
])
  test("both SQL rules preserve bounded constant definition: " + query, () => {
    const { base, extended } = inspect(workflow(query));
    assert.equal(base.findings.length, 0);
    assert.ok(
      !codes(extended).some((c) =>
        [
          "sql_text_input_candidate",
          "sql_structure_or_quoted_input_candidate",
          "sql_dynamic_query_text_candidate",
        ].includes(c),
      ),
    );
  });

for (const command of [
  "=echo synthetic",
  "={{ 'echo synthetic' }}",
  "=echo {{ 'synthetic' }}",
  "echo {{ literal }}",
  "=echo }}",
]) {
  test(
    "constant command keeps capability without dynamic-input warning: " +
      command,
    () => {
      const context = createContext(
        Buffer.from(
          JSON.stringify({
            nodes: [node("Shell", "executeCommand", 1, { command })],
            connections: {},
          }),
        ),
      );
      const result = analyzeSettings(context).find(
        (r) => r.ruleId === "N8N_EXECUTABLE_CONTENT",
      );
      assert.ok(codes(result).includes("command_execution_capability"));
      assert.ok(!codes(result).includes("dynamic_command_expression"));
    },
  );
}

for (const command of [
  "=echo {{ $json.body.amount }}",
  "={{ $json.body.amount }}",
  "=echo {{ broken",
  "={{ unknownFunction() }}",
]) {
  test("dynamic or malformed command retains warning: " + command, () => {
    const w = workflow();
    w.nodes[2] = node("Database", "executeCommand", 1, { command });
    const result = analyzeSettings(
      createContext(Buffer.from(JSON.stringify(w))),
    ).find((r) => r.ruleId === "N8N_EXECUTABLE_CONTENT");
    assert.ok(
      codes(result).some((c) =>
        [
          "dynamic_command_expression",
          "webhook_body_used_in_command_expression",
        ].includes(c),
      ),
    );
    assert.ok(codes(result).includes("command_execution_capability"));
  });
}

test("S08/S09 pinned n8n escaped openers remain literal even beside a constant interpolation", () => {
  for (const query of [
    "=SELECT '\\{{ $json.body.amount }}'",
    "=SELECT '\\{{ $json.body.amount }}', {{ '7' }}",
  ]) {
    const { base, extended } = inspect(workflow(query));
    assert.equal(codes(base).includes("dynamic_sql_text"), false);
    assert.equal(
      codes(extended).includes("sql_numeric_value_guard_observed"),
      false,
    );
  }
});

test("malformed template retains known origins and remains partial", () => {
  const w = workflow();
  const context = createContext(Buffer.from(JSON.stringify(w)));
  const v = buildValueFlow(context).resolve(
    context.nodes[2].key,
    "=prefix {{ $json.body.amount }} {{",
  );
  assert.notEqual(v.status, "resolved");
  assert.ok(v.origins.some((o) => o.kind === "webhook"));
  assert.ok(v.diagnosticCodes.includes("expression_syntax_unsupported"));
});

test("S09 SQL backslash ambiguity and quoted escape strings never borrow a numeric proof", () => {
  for (const query of [
    String.raw`=SELECT '\' AS c, {{ $json.body.amount }} AS amount`,
    String.raw`=SELECT E'\\' AS c, '{{ $json.body.amount }}' AS amount`,
  ])
    assertRisk(workflow(query));
});

test("S06 constant SQL and command classification retain independently detected secret evidence", () => {
  for (const [type, version, field, value] of [
    ["postgres", 2.8, "query", "=SELECT '{{ 'synthetic-secret' }}' AS token"],
    ["executeCommand", 1, "command", "=echo {{ 'synthetic-secret' }}"],
  ]) {
    const context = createContext(
      Buffer.from(
        JSON.stringify({
          nodes: [
            node("Fixed", type, version, {
              operation: "executeQuery",
              [field]: value,
            }),
          ],
          connections: {},
        }),
      ),
    );
    const source = context.fields.find(
      (entry) => entry.kind === "value" && entry.value === value,
    );
    // Verify consumption of an independent scanner finding, not Gitleaks pattern accuracy.
    const [secrets] = analyzeContent(context, {
      tool: "gitleaks",
      version: "8.30.1",
      status: "completed",
      findings: [
        { fieldIndex: source.index, ruleId: "synthetic-contract-fixture" },
      ],
    });
    assert.ok(codes(secrets).includes("gitleaks_secret_candidate"));
    assert.ok(!JSON.stringify(secrets).includes("synthetic-secret"));
    if (field === "query") {
      assert.equal(
        analyzeFlow(context).find((rule) => rule.category === "sql").findings
          .length,
        0,
      );
    } else {
      const rule = analyzeSettings(context).find(
        (entry) => entry.ruleId === "N8N_EXECUTABLE_CONTENT",
      );
      assert.ok(codes(rule).includes("command_execution_capability"));
      assert.ok(!codes(rule).includes("dynamic_command_expression"));
    }
  }
});
