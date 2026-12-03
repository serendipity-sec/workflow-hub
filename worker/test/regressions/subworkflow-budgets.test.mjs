import assert from "node:assert/strict";
import test from "node:test";
import {
  planSubworkflows,
  buildSubworkflowFlows,
} from "../../dist/assessment/assessment-subworkflows.js";
import { assessBytes } from "../../dist/assessment/assessment-engine.js";
import { inspectSqlOperation } from "../../dist/workflow/sql-semantics.js";

const node = (name, type, parameters = {}, typeVersion = 1) => ({
  id: name,
  name,
  type: "n8n-nodes-base." + type,
  typeVersion,
  parameters,
});
const edge = (name) => ({ node: name, type: "main", index: 0 });
const tools = async () => ({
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
const codes = (file) =>
  file.extensionRules.flatMap((rule) =>
    rule.findings.flatMap((f) => f.evidence.map((e) => e.code)),
  );

test("explicit child field bindings do not promise pre-conversion constants", () => {
  const child = {
    nodes: [
      node(
        "Trigger",
        "executeWorkflowTrigger",
        {
          inputSource: "workflowInputs",
          workflowInputs: { values: [{ name: "amount", type: "number" }] },
        },
        1.1,
      ),
    ],
    connections: {},
  };
  for (const attemptToConvertTypes of [false, true]) {
    const document = {
      nodes: [
        node("Input", "webhook", {}, 2.1),
        node(
          "Call",
          "executeWorkflow",
          {
            source: "parameter",
            workflowJson: JSON.stringify(child),
            mode: "each",
            workflowInputs: {
              mappingMode: "defineBelow",
              value: { amount: "7" },
              schema: [],
              attemptToConvertTypes,
            },
          },
          1.4,
        ),
      ],
      connections: { Input: { main: [[edge("Call")]] } },
    };
    const { inputs, links } = planSubworkflows(
      Buffer.from(JSON.stringify(document)),
    );
    const flow = buildSubworkflowFlows(inputs, links, () => []).getFlow(
      inputs[1],
    );
    const value = flow.output(inputs[1].context.nodes[0].key, "/amount");
    assert.equal(value.constant, attemptToConvertTypes ? undefined : "7");
    assert.equal(value.status, attemptToConvertTypes ? "partial" : "resolved");
    assert.equal(
      value.diagnosticCodes.includes("subworkflow_type_conversion_unresolved"),
      attemptToConvertTypes,
    );
  }
});

test("PR71: unused large call mappers cannot hide sibling Code transfers or child effects", async () => {
  const child = {
    nodes: [
      node(
        "Trigger",
        "executeWorkflowTrigger",
        { inputSource: "passthrough" },
        1.1,
      ),
      node(
        "Body",
        "code",
        {
          jsCode:
            "console.log($credentials.apiKey);return [{json:{ok:'public'}}]",
        },
        2,
      ),
    ],
    connections: { Trigger: { main: [[edge("Body")]] } },
  };
  const expression =
    "={{ " +
    Array.from({ length: 16 }, (_, i) => "$json.body.v" + i).join(" + ") +
    " }}";
  const values = Object.fromEntries(
    Array.from({ length: 100 }, (_, i) => [
      "f" + i,
      expression.replace(" }}", " + " + i + " }}"),
    ]),
  );
  const calls = Array.from({ length: 4 }, (_, i) =>
    node(
      "Call" + i,
      "executeWorkflow",
      {
        source: "parameter",
        workflowJson: JSON.stringify(child),
        mode: "each",
        workflowInputs: {
          mappingMode: "defineBelow",
          value: values,
          schema: Object.keys(values).map((id) => ({
            id,
            displayName: id,
            type: "string",
          })),
        },
        options: {},
      },
      1.4,
    ),
  );
  for (const [value, expected] of [
    ["$json.body.password", true],
    ["'public'", false],
  ]) {
    const document = {
      nodes: [
        node("Input", "webhook", {}, 2.1),
        ...calls,
        node(
          "SecretCode",
          "code",
          { jsCode: `return [{json:{value:${value}}}]` },
          2,
        ),
        node(
          "Send",
          "httpRequest",
          {
            method: "POST",
            url: "https://example.test",
            sendBody: true,
            specifyBody: "json",
            jsonBody: "={{ JSON.stringify($json) }}",
          },
          4.2,
        ),
      ],
      connections: {
        Input: {
          main: [[...calls.map((c) => edge(c.name)), edge("SecretCode")]],
        },
        SecretCode: { main: [[edge("Send")]] },
      },
    };
    const report = await assessBytes(Buffer.from(JSON.stringify(document)), {
      collectTools: tools,
    });
    assert.notEqual(report.status, "error");
    assert.equal(report.execution, "not_run");
    assert.equal(
      codes(report.files[0]).includes("secret_candidate_transferred"),
      expected,
    );
    assert.equal(report.files.length, 5);
    assert.ok(
      report.files
        .slice(1)
        .every((file) => codes(file).includes("secret_candidate_transferred")),
    );
    assert.ok(
      report.files[0].extensionRules.some((rule) =>
        rule.diagnostics.some((d) => d.code === "flow_budget_exceeded"),
      ),
    );
  }
});

test("PR71: actual SELECT INTO creates a table while ordinary SELECT and quoted INTO remain reads", () => {
  for (const query of [
    "SELECT 1",
    "SELECT 'INTO target' AS label",
    "SELECT id FROM items",
  ])
    assert.deepEqual(inspectSqlOperation(query).operations, ["select"]);
  assert.deepEqual(
    inspectSqlOperation("SELECT id INTO audit_copy FROM items").operations,
    ["select", "create"],
  );
});

test("PR71: ordinary sink budget cannot erase a later child argument", async () => {
  const child = {
    nodes: [
      node(
        "Trigger",
        "executeWorkflowTrigger",
        {
          inputSource: "workflowInputs",
          workflowInputs: { values: [{ name: "value", type: "string" }] },
        },
        1.1,
      ),
      node(
        "Log",
        "code",
        { jsCode: "console.log($json.value);return [{json:{ok:true}}]" },
        2,
      ),
    ],
    connections: { Trigger: { main: [[edge("Log")]] } },
  };
  const sinks = Array.from({ length: 100 }, (_, i) =>
    node(
      "Sink" + i,
      "httpRequest",
      {
        method: "POST",
        url: "https://example.test",
        sendBody: true,
        specifyBody: "json",
        jsonBody:
          "={{ " +
          Array.from({ length: 32 }, (_, j) => "$json.body.f" + j).join(" + ") +
          " + " +
          i +
          " }}",
      },
      4.2,
    ),
  );
  for (const [value, expected] of [
    ["={{ $json.body.password }}", true],
    ["public", false],
  ]) {
    const call = node(
      "Call",
      "executeWorkflow",
      {
        source: "parameter",
        workflowJson: JSON.stringify(child),
        mode: "each",
        workflowInputs: {
          mappingMode: "defineBelow",
          value: { value },
          schema: [{ id: "value", displayName: "value", type: "string" }],
        },
        options: {},
      },
      1.4,
    );
    const document = {
      nodes: [node("Input", "webhook", {}, 2.1), ...sinks, call],
      connections: {
        Input: { main: [[...sinks.map((s) => edge(s.name)), edge("Call")]] },
      },
    };
    const report = await assessBytes(Buffer.from(JSON.stringify(document)), {
      collectTools: tools,
    });
    assert.notEqual(report.status, "error");
    assert.equal(report.files.length, 2);
    assert.ok(
      report.files[0].extensionRules.some((rule) =>
        rule.diagnostics.some((d) => d.code === "flow_budget_exceeded"),
      ),
    );
    assert.equal(
      codes(report.files[1]).includes("secret_candidate_transferred"),
      expected,
    );
  }
});

test("PR71: a call exhausting its own mapping budget remains explicitly partial", async () => {
  const child = {
    nodes: [
      node(
        "Trigger",
        "executeWorkflowTrigger",
        { inputSource: "passthrough" },
        1.1,
      ),
      node(
        "Log",
        "code",
        {
          jsCode: "console.log($credentials.apiKey);return [{json:{ok:true}}]",
        },
        2,
      ),
    ],
    connections: { Trigger: { main: [[edge("Log")]] } },
  };
  const value = Object.fromEntries(
    Array.from({ length: 128 }, (_, i) => [
      "field" + i,
      "={{ " +
        Array.from({ length: 64 }, (_, j) => "$json.body.v" + j).join(" + ") +
        " + " +
        i +
        " }}",
    ]),
  );
  const call = node(
    "Call",
    "executeWorkflow",
    {
      source: "parameter",
      workflowJson: JSON.stringify(child),
      mode: "each",
      workflowInputs: { mappingMode: "defineBelow", value, schema: [] },
      options: {},
    },
    1.4,
  );
  const report = await assessBytes(
    Buffer.from(
      JSON.stringify({
        nodes: [node("Input", "webhook", {}, 2.1), call],
        connections: { Input: { main: [[edge("Call")]] } },
      }),
    ),
    { collectTools: tools },
  );
  assert.notEqual(report.status, "error");
  const link = report.subworkflows[0];
  assert.ok(
    link.callSummary.gaps.includes("subworkflow_argument_flow_budget_exceeded"),
  );
  assert.equal(link.callSummary.contextKey, link.childAnalysisKey);
  const childFile = report.files.find(
    (file) => file.analysisKey === link.childAnalysisKey,
  );
  const coverage = childFile.extensionRules.find(
    (rule) => rule.ruleId === "N8N_VALUE_FLOW_COVERAGE",
  );
  assert.ok(
    coverage.diagnostics.some(
      (d) => d.code === "subworkflow_argument_flow_budget_exceeded",
    ),
  );
  assert.ok(coverage.coverage.some((entry) => entry.status === "partial"));
  assert.ok(codes(childFile).includes("secret_candidate_transferred"));
});

test("PR71: cyclic call input cannot recursively allocate mapping flows", () => {
  const child = {
    nodes: [
      node(
        "Trigger",
        "executeWorkflowTrigger",
        { inputSource: "passthrough" },
        1.1,
      ),
    ],
    connections: {},
  };
  for (const cycle of [false, true]) {
    const document = {
      nodes: [
        node("Input", "webhook", {}, 2.1),
        node(
          "Call",
          "executeWorkflow",
          {
            source: "parameter",
            workflowJson: JSON.stringify(child),
            mode: "each",
            options: {},
          },
          1.4,
        ),
      ],
      connections: {
        Input: { main: [[edge("Call")]] },
        ...(cycle ? { Call: { main: [[edge("Call")]] } } : {}),
      },
    };
    const { inputs, links } = planSubworkflows(
      Buffer.from(JSON.stringify(document)),
    );
    let flowsBuilt = 0;
    const graph = buildSubworkflowFlows(inputs, links, () => {
      flowsBuilt++;
      return [];
    });
    const flow = graph.getFlow(inputs[0]);
    const key = inputs[0].context.nodeByName.get("Call").key;
    const value = flow.output(key, "");
    assert.equal(flowsBuilt, 3);
    assert.equal(
      links[0].callSummary.gaps.includes(
        "subworkflow_argument_cycle_unresolved",
      ),
      cycle,
    );
    if (cycle) {
      assert.equal(value.status, "partial");
      assert.ok(value.origins.some((origin) => origin.kind === "webhook"));
      assert.ok(
        links[0].codes.includes("subworkflow_argument_cycle_unresolved"),
      );
      assert.ok(
        graph
          .getFlow(inputs[1])
          .diagnostics.some(
            (d) => d.code === "subworkflow_argument_cycle_unresolved",
          ),
      );
    }
    flow.output(key, "");
    assert.equal(flowsBuilt, 3);
  }
});

test("PR71: normal nested calls preserve mapped origins without cyclic gaps", async () => {
  const trigger = () =>
    node(
      "Trigger",
      "executeWorkflowTrigger",
      {
        inputSource: "workflowInputs",
        workflowInputs: { values: [{ name: "value", type: "string" }] },
      },
      1.1,
    );
  const call = (child, value) =>
    node(
      "Call",
      "executeWorkflow",
      {
        source: "parameter",
        workflowJson: JSON.stringify(child),
        mode: "each",
        workflowInputs: {
          mappingMode: "defineBelow",
          value: { value },
          schema: [{ id: "value", displayName: "value", type: "string" }],
        },
        options: {},
      },
      1.4,
    );
  const leaf = {
    nodes: [
      trigger(),
      node(
        "Log",
        "code",
        { jsCode: "console.log($json.value);return [{json:{ok:true}}]" },
        2,
      ),
    ],
    connections: { Trigger: { main: [[edge("Log")]] } },
  };
  const middle = {
    nodes: [trigger(), call(leaf, "={{ $json.value }}")],
    connections: { Trigger: { main: [[edge("Call")]] } },
  };
  for (const [value, expected] of [
    ["={{ $json.body.password }}", true],
    ["public", false],
  ]) {
    const document = {
      nodes: [node("Input", "webhook", {}, 2.1), call(middle, value)],
      connections: { Input: { main: [[edge("Call")]] } },
    };
    const report = await assessBytes(Buffer.from(JSON.stringify(document)), {
      collectTools: tools,
    });
    assert.notEqual(report.status, "error");
    assert.equal(report.files.length, 3);
    assert.equal(
      codes(report.files[2]).includes("secret_candidate_transferred"),
      expected,
    );
    assert.ok(
      report.subworkflows.every(
        (link) =>
          link.callSummary.contextKey === link.childAnalysisKey &&
          !link.callSummary.gaps.includes(
            "subworkflow_argument_cycle_unresolved",
          ),
      ),
    );
  }
});

test("PR71: late foreign projections synchronize the owning call's budget gap", () => {
  const child = {
    nodes: [
      node(
        "Trigger",
        "executeWorkflowTrigger",
        { inputSource: "passthrough" },
        1.1,
      ),
      node("Sink", "noOp"),
    ],
    connections: { Trigger: { main: [[edge("Sink")]] } },
  };
  for (const count of [58, 59, 60]) {
    const value = {
      obj: "={{ $json.body }}",
      ...Object.fromEntries(
        Array.from({ length: count }, (_, i) => [
          "extra" + i,
          "={{ " +
            Array.from({ length: 32 }, (_, j) => "$json.body.f" + j).join(
              " + ",
            ) +
            " + " +
            i +
            " }}",
        ]),
      ),
    };
    const document = {
      nodes: [
        node("Input", "webhook", {}, 2.1),
        node(
          "Call",
          "executeWorkflow",
          {
            source: "parameter",
            workflowJson: JSON.stringify(child),
            mode: "each",
            workflowInputs: { mappingMode: "defineBelow", value, schema: [] },
            options: {},
          },
          1.4,
        ),
      ],
      connections: { Input: { main: [[edge("Call")]] } },
    };
    const { inputs, links } = planSubworkflows(
      Buffer.from(JSON.stringify(document)),
    );
    const graph = buildSubworkflowFlows(inputs, links, () => []),
      flow = graph.getFlow(inputs[1]);
    const key = inputs[1].context.nodeByName.get("Sink").key;
    assert.deepEqual(links[0].callSummary.gaps, []);
    let lost = false;
    for (let i = 0; i < 256; i++) {
      const resolved = flow.resolve(key, "={{ $json.obj.password" + i + " }}");
      if (i === 0) {
        assert.ok(resolved.sensitivityClasses.includes("secret_candidate"));
        assert.ok(resolved.origins.some((origin) => origin.kind === "webhook"));
      }
      if (!resolved.sensitivityClasses.includes("secret_candidate"))
        lost = true;
    }
    assert.equal(lost, true);
    assert.ok(
      links[0].callSummary.gaps.includes(
        "subworkflow_argument_flow_budget_exceeded",
      ),
    );
    assert.ok(
      links[0].codes.includes("subworkflow_argument_flow_budget_exceeded"),
    );
    assert.ok(
      flow.diagnostics.some(
        (d) => d.code === "subworkflow_argument_flow_budget_exceeded",
      ),
    );
  }
});

test("PR71: cyclic call preparation preserves actual child report sensitivity", async () => {
  const child = {
    nodes: [
      node(
        "Trigger",
        "executeWorkflowTrigger",
        {
          inputSource: "workflowInputs",
          workflowInputs: { values: [{ name: "value", type: "string" }] },
        },
        1.1,
      ),
      node(
        "Log",
        "code",
        { jsCode: "console.log($json.value);return [{json:{ok:true}}]" },
        2,
      ),
    ],
    connections: { Trigger: { main: [[edge("Log")]] } },
  };
  for (const cycle of [false, true])
    for (const [value, expected] of [
      ["={{ $json.body.password }}", true],
      ["public", false],
    ]) {
      const call = node(
        "Call",
        "executeWorkflow",
        {
          source: "parameter",
          workflowJson: JSON.stringify(child),
          mode: "each",
          workflowInputs: {
            mappingMode: "defineBelow",
            value: { value },
            schema: [{ id: "value", displayName: "value", type: "string" }],
          },
          options: {},
        },
        1.4,
      );
      const document = {
        nodes: [node("Input", "webhook", {}, 2.1), call],
        connections: {
          Input: { main: [[edge("Call")]] },
          ...(cycle ? { Call: { main: [[edge("Call")]] } } : {}),
        },
      };
      const report = await assessBytes(Buffer.from(JSON.stringify(document)), {
        collectTools: tools,
      });
      assert.notEqual(report.status, "error");
      assert.equal(
        codes(report.files[1]).includes("secret_candidate_transferred"),
        expected,
      );
      assert.equal(
        report.subworkflows[0].callSummary.gaps.includes(
          "subworkflow_argument_cycle_unresolved",
        ),
        cycle,
      );
      if (cycle)
        assert.ok(
          report.files[1].extensionRules.some((rule) =>
            rule.diagnostics.some(
              (d) => d.code === "subworkflow_argument_cycle_unresolved",
            ),
          ),
        );
    }
});

test("PR71: declared child fields inherit projected parent origins with explicit and removed precedence", async () => {
  const child = {
    nodes: [
      node(
        "Trigger",
        "executeWorkflowTrigger",
        {
          inputSource: "workflowInputs",
          workflowInputs: { values: [{ name: "body", type: "object" }] },
        },
        1.1,
      ),
      node(
        "Log",
        "code",
        {
          jsCode: "console.log($json.body.password);return [{json:{ok:true}}]",
        },
        2,
      ),
    ],
    connections: { Trigger: { main: [[edge("Log")]] } },
  };
  for (const [mode, expected] of [
    ["inherit", true],
    ["overlay_other", true],
    ["override", false],
    ["removed", false],
    ["absent", false],
  ]) {
    const workflowInputs =
      mode === "inherit" || mode === "absent"
        ? undefined
        : {
            mappingMode: "defineBelow",
            value:
              mode === "override"
                ? { body: { label: "public" } }
                : { other: "public" },
            schema:
              mode === "removed"
                ? [{ displayName: "body", removed: true }]
                : [],
          };
    const call = node(
      "Call",
      "executeWorkflow",
      {
        source: "parameter",
        workflowJson: JSON.stringify(child),
        mode: "each",
        ...(workflowInputs ? { workflowInputs } : {}),
        options: {},
      },
      1.4,
    );
    const source =
      mode === "absent"
        ? node(
            "Input",
            "set",
            {
              assignments: {
                assignments: [
                  { name: "other", type: "string", value: "public" },
                ],
              },
            },
            3.4,
          )
        : node("Input", "webhook", {}, 2.1);
    const report = await assessBytes(
      Buffer.from(
        JSON.stringify({
          nodes: [source, call],
          connections: { Input: { main: [[edge("Call")]] } },
        }),
      ),
      { collectTools: tools },
    );
    assert.notEqual(report.status, "error", mode);
    assert.equal(
      codes(report.files[1]).includes("secret_candidate_transferred"),
      expected,
      mode,
    );
  }
  const overflowValue = Object.fromEntries([
    ...Array.from({ length: 129 }, (_, index) => [`extra${index}`, "public"]),
    ["body", "={{ $credentials.apiKey }}"],
  ]);
  const overflowCall = node(
    "Call",
    "executeWorkflow",
    {
      source: "parameter",
      workflowJson: JSON.stringify(child),
      mode: "each",
      workflowInputs: {
        mappingMode: "defineBelow",
        value: overflowValue,
        schema: [],
      },
      options: {},
    },
    1.4,
  );
  const overflowReport = await assessBytes(
    Buffer.from(
      JSON.stringify({
        nodes: [
          node(
            "Input",
            "set",
            {
              assignments: {
                assignments: [
                  { name: "other", type: "string", value: "public" },
                ],
              },
            },
            3.4,
          ),
          overflowCall,
        ],
        connections: { Input: { main: [[edge("Call")]] } },
      }),
    ),
    { collectTools: tools },
  );
  assert.notEqual(overflowReport.status, "error");
  assert.ok(
    codes(overflowReport.files[1]).includes("secret_candidate_transferred"),
  );
});
