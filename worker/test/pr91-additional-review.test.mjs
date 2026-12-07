import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { pythonExecutable } from "../test-support/python-executable.mjs";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";
import {
  planSubworkflows,
  buildSubworkflowFlows,
} from "../dist/assessment/assessment-subworkflows.js";
import { inspectShellSupplyChain } from "../dist/workflow/shell-supply-chain.js";
import { runNativeInspection } from "../dist/runtime/native-inspection.js";
import { analyzeExtendedSinks } from "../dist/rules/extended-sinks.js";

const node = (name, type, parameters = {}, typeVersion = 1) => ({
  id: name,
  name,
  type: `n8n-nodes-base.${type}`,
  parameters,
  typeVersion,
});
const chain = (...nodes) => ({
  nodes,
  connections: Object.fromEntries(
    nodes
      .slice(0, -1)
      .map((n, i) => [
        n.name,
        { main: [[{ node: nodes[i + 1].name, type: "main", index: 0 }]] },
      ]),
  ),
});
const key = (ctx, name) => ctx.nodeByName.get(name).key;
const secret = (v) => v.sensitivityClasses.includes("secret_candidate");
const self = (name, value) =>
  node(
    name,
    "executeWorkflow",
    {
      workflowId: "={{ $workflow.id }}",
      workflowInputs: { mappingMode: "defineBelow", value },
    },
    1.4,
  );
const runChild = (child, value = { payload: "public" }) => {
  const doc = chain(
    node("Start", "manualTrigger"),
    node(
      "Child",
      "executeWorkflow",
      {
        source: "parameter",
        workflowJson: JSON.stringify(child),
        workflowInputs: { mappingMode: "defineBelow", value },
      },
      1.4,
    ),
  );
  const planned = planSubworkflows(Buffer.from(JSON.stringify(doc)));
  const flows = buildSubworkflowFlows(planned.inputs, planned.links, () => []);
  return { ...planned, ...flows, input: planned.inputs[1] };
};
const codeFlow = (jsCode) => {
  const ctx = createContext(
    Buffer.from(
      JSON.stringify(
        chain(
          node("Read", "webhook"),
          node("Code", "code", { jsCode }, 2),
          node("Http", "httpRequest", { url: "https://example.test" }, 4.2),
        ),
      ),
    ),
  );
  return { ctx, flow: buildValueFlow(ctx) };
};

test("PR91 additional review Python non-interface options preserve stdin mode", () => {
  for (const args of ["-u", "-u -B", "-Bu", "-I -OO", "-u -", "-u -- -"])
    assert.ok(
      inspectShellSupplyChain(
        `curl https://example.test/x | python3 ${args}`,
      ).risks.some(
        (r) => r.code === "command_remote_script_execution_candidate",
      ),
      args,
    );
  for (const args of [
    "-u -c 'print(1)'",
    "-u -m example",
    "-u ./local.py",
    "--version",
    "-h",
  ])
    assert.equal(
      inspectShellSupplyChain(`curl https://example.test/x | python3 ${args}`)
        .risks.length,
      0,
      args,
    );
  for (const args of ["--unknown", "-X custom", "-i -c 'print(1)'"])
    assert.equal(
      inspectShellSupplyChain(`curl https://example.test/x | python3 ${args}`)
        .complete,
      false,
      args,
    );
});

test("PR91 additional review make directory options cannot prove pinned source builds", () => {
  const prefix = `git clone https://example.test/a.git && cd a && git checkout ${"a".repeat(40)} && `;
  for (const command of [
    "make -C ..",
    "make --directory=..",
    "make -f alternate",
    "make -C .",
  ])
    assert.ok(
      inspectShellSupplyChain(prefix + command).risks.some(
        (r) => r.code === "command_unpinned_remote_source_build_candidate",
      ),
      command,
    );
  for (const command of ["make", "make install", "make all install"])
    assert.equal(
      inspectShellSupplyChain(prefix + command).risks.length,
      0,
      command,
    );
});

test("PR91 additional review malformed Trigger schemas preserve ordinary and self sources", () => {
  for (const values of [{}, "invalid", null]) {
    const child = chain(
      node(
        "Trigger",
        "executeWorkflowTrigger",
        { inputSource: "workflowInputs", workflowInputs: { values } },
        1.1,
      ),
      self("Self", { selfOnly: "={{ $credentials.selfKey }}" }),
    );
    const run = runChild(child, {
        ordinaryOnly: "={{ $credentials.ordinaryKey }}",
      }),
      flow = run.getFlow(run.input);
    for (const [field, originField] of [
      ["ordinaryOnly", "/credentials/ordinaryKey"],
      ["selfOnly", "/credentials/selfKey"],
    ]) {
      const value = flow.output(key(run.input.context, "Trigger"), field);
      assert.equal(secret(value), true);
      assert.ok(
        value.origins.some(
          (origin) =>
            origin.kind === "credential" && origin.fieldPath === originField,
        ),
      );
    }
    assert.ok(
      flow
        .output(key(run.input.context, "Trigger"), "")
        .diagnosticCodes.includes("subworkflow_trigger_schema_unresolved"),
    );
    const ordinaryLink = run.links.find(
      (l) =>
        l.childAnalysisKey === run.input.analysisKey &&
        l.parentAnalysisKey !== run.input.analysisKey,
    );
    const selfLink = run.links.find(
      (l) =>
        l.parentAnalysisKey === run.input.analysisKey &&
        l.caller.nodeKey === key(run.input.context, "Self"),
    );
    assert.ok(
      ordinaryLink.codes.includes("subworkflow_trigger_schema_unresolved"),
    );
    assert.ok(selfLink.codes.includes("subworkflow_trigger_schema_unresolved"));
  }
  for (const workflowInputs of [undefined, {}, { values: [] }]) {
    const child = chain(
      node(
        "Trigger",
        "executeWorkflowTrigger",
        { inputSource: "workflowInputs", workflowInputs },
        1.1,
      ),
    );
    const run = runChild(child, { payload: "={{ $credentials.apiKey }}" });
    assert.equal(
      secret(
        run
          .getFlow(run.input)
          .output(key(run.input.context, "Trigger"), "payload"),
      ),
      false,
    );
    assert.equal(
      run.links.some((l) =>
        l.codes.includes("subworkflow_trigger_schema_unresolved"),
      ),
      false,
    );
  }
});

test("PR91 additional review later self mappings retain Trigger sources after earlier work", () => {
  const child = chain(
    node("Trigger", "executeWorkflowTrigger", { inputSource: "passthrough" }),
  );
  child.nodes.push(
    self(
      "Budget",
      Object.fromEntries(
        Array.from({ length: 128 }, (_, j) => [
          "f" + j,
          Array.from({ length: 40 }, (_, k) => j * 40 + k),
        ]),
      ),
    ),
  );
  for (let i = 0; i < 18; i++)
    child.nodes.push(
      self(
        "Self" + i,
        Object.fromEntries(
          Array.from({ length: 128 }, (_, j) => ["f" + j, i * 128 + j]),
        ),
      ),
    );
  child.nodes.push(self("Secret", { f0: "={{ $credentials.apiKey }}" }));
  const run = runChild(child, { f0: "public" }),
    flow = run.getFlow(run.input);
  assert.equal(
    secret(flow.output(key(run.input.context, "Trigger"), "f0")),
    true,
  );
  assert.ok(
    run.links.some(
      (link) =>
        link.caller.nodeKey === key(run.input.context, "Budget") &&
        link.codes.includes("subworkflow_argument_flow_budget_exceeded"),
    ),
  );
  assert.equal(
    run.links.some(
      (link) =>
        link.caller.nodeKey === key(run.input.context, "Secret") &&
        link.codes.includes("subworkflow_argument_flow_budget_exceeded"),
    ),
    false,
  );
});

test("PR91 additional review loop-carried hasher writes preserve subsequent origins", () => {
  for (const [list, tail, expected] of [
    ["[1,2]", "", true],
    ["$json.items", "", true],
    ["[1]", "", false],
    ["[1,2]", "break;", false],
    ["[1,2]", "continue;", true],
  ]) {
    const code = `const h=require('crypto').createHash('sha256');let carry='public';for(const x of ${list}){h.update(carry);carry=$json.secret;${tail}}return [{json:{hash:h.digest('hex')}}];`;
    const { ctx, flow } = codeFlow(code),
      value = flow.output(key(ctx, "Code"), "hash");
    assert.equal(secret(value), expected, `${list} ${tail}`);
    if (expected)
      assert.ok(
        value.diagnosticCodes.includes("code_loop_carried_state_unverified"),
      );
  }
  for (const [code, expected] of [
    [
      "const h=require('crypto').createHash('sha256');for(const x of [])h.update($json.secret);return [{json:{hash:h.digest('hex')}}];",
      false,
    ],
    [
      "let a='public',b='public';const h=require('crypto').createHash('sha256');for(const x of [1,2]){h.update(a);a=b;b=$json.secret;}return [{json:{hash:h.digest('hex')}}];",
      false,
    ],
    [
      "const unused=$json.secret;const h=require('crypto').createHash('sha256');for(const x of [1,2])h.update('public');return [{json:{hash:h.digest('hex')}}];",
      false,
    ],
    [
      "let unused='public';const h=require('crypto').createHash('sha256');for(const x of [1,2]){h.update('public');unused=$json.secret;}return [{json:{hash:h.digest('hex')}}];",
      false,
    ],
    [
      "const h=require('crypto').createHash('sha256');const other=require('crypto').createHash('sha256');for(const x of [1,2]){h.update('public');other.update($json.secret);}return [{json:{hash:h.digest('hex')}}];",
      false,
    ],
    [
      "const h=require('crypto').createHash('sha256');for(const x of [1,2]){if($json.flag){h.update($json.secret);return [];}h.update('public');}return [{json:{hash:h.digest('hex')}}];",
      false,
    ],
    [
      "let carry='public',unused='public';const h=require('crypto').createHash('sha256');for(const x of [1,2]){h.update(carry);carry='public';unused=$json.secret;}return [{json:{hash:h.digest('hex')}}];",
      false,
    ],
    [
      "const bag={h:require('crypto').createHash('sha256')};const out=require('crypto').createHash('sha256');for(const x of [1,2]){out.update(bag.h.digest('hex'));bag.h.update($json.secret);}return [{json:{hash:out.digest('hex')}}];",
      true,
    ],
  ]) {
    const { ctx, flow } = codeFlow(code);
    assert.equal(secret(flow.output(key(ctx, "Code"), "hash")), expected, code);
  }
});

test("PR91 additional review definite helper throws stop only normally unreachable callers", () => {
  const stop = "function stop(){if(true)throw new Error('stop');}";
  for (const call of ["stop();return [{json:{ok:true}}];", "return stop();"]) {
    const { ctx, flow } = codeFlow(stop + call);
    assert.ok(flow.isBlockedByUpstreamGuard(key(ctx, "Http")), call);
  }
  for (const code of [
    "function* stop(){if(true)throw new Error('stop');}stop();return [{json:{ok:true}}];",
    "function stop(){if(true)throw new Error('stop');}[].map(stop);return [{json:{ok:true}}];",
    "function stop(){if(true)throw new Error('stop');}$json.items.map(stop);return [{json:{ok:true}}];",
    stop + "try{stop();}catch(e){}return [{json:{ok:true}}];",
    "function stop(){if($json.flag)throw new Error('stop');return true;}stop();return [{json:{ok:true}}];",
  ]) {
    const { ctx, flow } = codeFlow(code);
    assert.equal(flow.isBlockedByUpstreamGuard(key(ctx, "Http")), undefined);
  }
});

test("PR91 additional review relative import diagnostics survive the native runner", async () => {
  const ctx = createContext(
    Buffer.from(
      JSON.stringify(
        chain(
          node(
            "Python",
            "code",
            {
              language: "pythonNative",
              pythonCode:
                "import sqlite3 as db\nif False:\n from . import db\ncur=db.connect(':memory:').cursor()\ncur.execute(_query)",
            },
            2,
          ),
        ),
      ),
    ),
  );
  const result = await runNativeInspection(ctx, {
    modes: ["python"],
    pythonExecutable: pythonExecutable(),
  });
  assert.equal(result.modes[0].status, "completed");
  assert.ok(
    result.modes[0].findings.some(
      (f) => f.code === "python_sql_execution_call",
    ),
  );
  assert.ok(
    result.modes[0].diagnostics.some(
      (d) => d.code === "python_relative_import_binding_unresolved",
    ),
  );
});

test("PR91 additional review chained self inputs preserve later reentry sources", () => {
  const child = chain(
    node("Trigger", "executeWorkflowTrigger", { inputSource: "passthrough" }),
    node(
      "Http",
      "httpRequest",
      {
        url: "https://example.test",
        sendBody: true,
        specifyBody: "json",
        jsonBody: "={{ $json.c }}",
      },
      4.2,
    ),
  );
  for (const [name, value] of [
    ["B", { b: "={{ $json.a }}" }],
    ["C", { c: "={{ $json.b }}" }],
  ])
    child.nodes.push(self(name, value));
  child.connections.Trigger.main[0].push(
    ...["B", "C"].map((name) => ({ node: name, type: "main", index: 0 })),
  );
  const run = runChild(child, {
      a: "={{ $credentials.apiKey }}",
      public: "safe",
    }),
    flow = run.getFlow(run.input);
  assert.equal(
    secret(flow.output(key(run.input.context, "Trigger"), "c")),
    true,
  );
  assert.ok(
    analyzeExtendedSinks(run.input.context, flow)
      .flatMap((r) => r.findings)
      .some((f) =>
        f.evidence.some((e) => e.code === "secret_candidate_transferred"),
      ),
  );
});

test("PR91 additional review literal self alternatives cannot crowd out database origins", () => {
  for (const count of [63, 64]) {
    const child = chain(
      node("Trigger", "executeWorkflowTrigger", { inputSource: "passthrough" }),
    );
    for (let i = 0; i < count; i++)
      child.nodes.push(self("Public" + i, { payload: "public" }));
    child.nodes.push(
      node(
        "Db",
        "postgres",
        { operation: "executeQuery", query: "select synthetic from example" },
        2.8,
      ),
      self("Database", { payload: "={{ $node['Db'].json.data }}" }),
    );
    child.connections.Trigger = {
      main: [[{ node: "Db", type: "main", index: 0 }]],
    };
    child.connections.Db = {
      main: [[{ node: "Database", type: "main", index: 0 }]],
    };
    const run = runChild(child),
      flow = run.getFlow(run.input);
    const value = flow.output(key(run.input.context, "Trigger"), "payload");
    assert.ok(
      value.origins.some((o) => o.kind === "database"),
      String(count),
    );
    assert.ok(value.origins.length <= 64);
  }
});

test("PR91 additional review relative imports preserve possible absolute DB API aliases", () => {
  const sources = [
    "import sqlite3 as db\nif False:\n from . import db\ncur=db.connect(':memory:').cursor()\ncur.execute(query)",
    "from . import db\ncur=db.connect(':memory:').cursor()\ncur.execute(query)",
    "import sqlite3 as db\nfrom . import db\ncur=db.connect(':memory:').cursor()\ncur.execute(query)",
  ];
  const result = JSON.parse(
    execFileSync(
      pythonExecutable(),
      [
        fileURLToPath(
          new URL("../tools/native-inspection.py", import.meta.url),
        ),
        "python",
      ],
      {
        input: JSON.stringify({
          fields: sources.map((value, index) => ({
            index,
            value,
            inputProfile: "model_tool",
          })),
        }),
        encoding: "utf8",
        windowsHide: true,
      },
    ),
  );
  assert.equal(result.status, "completed");
  for (const index of [0, 2])
    assert.ok(
      result.findings.some(
        (f) =>
          f.fieldIndex === index && f.code === "python_external_input_sql_call",
      ),
    );
  assert.equal(
    result.findings.some((f) => f.fieldIndex === 1 && f.code.includes("sql")),
    false,
  );
  assert.ok(
    result.diagnostics.some(
      (d) => d.code === "python_relative_import_binding_unresolved",
    ),
  );
});
