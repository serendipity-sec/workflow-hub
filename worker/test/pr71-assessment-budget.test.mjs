import assert from "node:assert/strict";
import test from "node:test";
import { assessBytes } from "../dist/assessment/assessment-engine.js";
import { inspectSqlOperation } from "../dist/workflow/sql-semantics.js";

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
