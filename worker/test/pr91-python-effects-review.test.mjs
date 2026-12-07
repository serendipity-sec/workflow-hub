import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { pythonExecutable } from "../test-support/python-executable.mjs";
import { createContext } from "../dist/workflow/static-context.js";
import {
  runNativeInspection,
  analyzeNativeInspection,
} from "../dist/runtime/native-inspection.js";
const python = (sources) => {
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
            inputProfile: "code",
          })),
        }),
        encoding: "utf8",
        windowsHide: true,
      },
    ),
  );
  assert.equal(result.status, "completed");
  assert.equal(
    result.diagnostics.some((d) =>
      ["python_analysis_failed", "python_parse_unavailable"].includes(d.code),
    ),
    false,
    JSON.stringify(result.diagnostics),
  );
  return result;
};
const has = (result, index, code) =>
  result.findings.some((f) => f.fieldIndex === index && f.code === code);

test("PR91 Python effects review uninspected helper SQL retains baseline evidence", () => {
  const result = python([
    "import sqlite3\ndef run():\n db=sqlite3.connect(':memory:')\n db.execute(_json['query'])\ndef unused():\n run()\nalias=run\nalias()",
    "import sqlite3\ndef run():\n db=sqlite3.connect(':memory:')\n db.execute(_json['query'])\ndef unused():\n run()",
    "import sqlite3\ndef run(db, query):\n db.execute(query)\nalias=run\nalias(sqlite3.connect(':memory:'), 'SELECT 1')",
  ]);
  for (const index of [0, 1])
    assert.ok(
      has(result, index, "python_external_input_sql_call"),
      String(index),
    );
  assert.ok(has(result, 2, "python_sql_execution_call"));
  assert.equal(has(result, 2, "python_dynamic_sql_call"), false);
  assert.equal(has(result, 2, "python_external_input_sql_call"), false);
});

test("PR91 Python effects review nonlocal writes withdraw only affected SQL proofs", () => {
  const prefix =
    "import sqlite3\ndef outer(query):\n db=sqlite3.connect(':memory:')\n";
  const result = python([
    prefix +
      " def change():\n  nonlocal query\n  query=_json['query']\n change()\n db.execute(query)\nouter('SELECT 1')",
    prefix +
      " def read():\n  print(query)\n read()\n db.execute(query)\nouter('SELECT 1')",
    prefix +
      " def change():\n  nonlocal query\n  query='SELECT 2'\n change()\n db.execute(query)\nouter('SELECT 1')",
  ]);
  assert.ok(has(result, 0, "python_external_input_sql_call"));
  for (const index of [1, 2]) {
    assert.ok(has(result, index, "python_sql_execution_call"));
    assert.equal(has(result, index, "python_dynamic_sql_call"), false);
    assert.equal(has(result, index, "python_external_input_sql_call"), false);
  }
});

test("PR91 Python effects review global writes reach later caller sinks without local leakage", () => {
  const result = python([
    "saved='public'\ndef save(value):\n global saved\n saved=value\nsave(_json)\nprint(saved)",
    "saved='public'\ndef save(value):\n global saved\n saved=value\nsave('public')\nprint(saved)",
    "saved='public'\ndef save(value):\n global saved\n saved=value\nprint(saved)\nsave(_json)",
    "saved='public'\ndef save(value):\n saved=value\nsave(_json)\nprint(saved)",
    "saved='public'\ndef save(value):\n global saved\n yield None\n saved=value\nsave(_json)\nprint(saved)",
    "saved='public'\nasync def save(value):\n global saved\n saved=value\nsave(_json)\nprint(saved)",
    "saved='public'\ndef save(value):\n global saved\n return\n saved=value\nsave(_json)\nprint(saved)",
  ]);
  assert.ok(has(result, 0, "python_external_input_log_call"));
  for (const index of [1, 2, 3, 4, 5, 6]) {
    assert.ok(has(result, index, "python_log_call"), String(index));
    assert.equal(
      has(result, index, "python_external_input_log_call"),
      false,
      String(index),
    );
  }
});

test("PR91 Python effects review caller assignment order preserves copied values", () => {
  const prefix =
    "saved='public'\ndef save(value):\n global saved\n saved=value\n";
  const result = python([
    prefix + "before=saved\nsave(_json)\nprint(before)",
    prefix + "save(_json)\nafter=saved\nprint(after)",
    prefix + "save(_json)\nsave('public')\nprint(saved)",
    "a=_json\nb='public'\na,b=b,a\nprint(b)",
  ]);
  assert.equal(has(result, 0, "python_external_input_log_call"), false);
  assert.ok(has(result, 1, "python_external_input_log_call"));
  assert.equal(has(result, 2, "python_external_input_log_call"), false);
  assert.ok(has(result, 3, "python_external_input_log_call"));
});

test("PR91 Python effects review summaries propagate through wrappers and replay cached writes", () => {
  const result = python([
    "saved='public'\ndef save(value):\n global saved\n saved=value\ndef middle(value):\n save(value)\nmiddle(_json)\nprint(saved)",
    "saved='public'\ndef save(value):\n global saved\n saved=value\nsave(_json)\nsaved='public'\nsave(_json)\nprint(saved)",
    "import sqlite3\ndef outer(query):\n db=sqlite3.connect(':memory:')\n def middle():\n  def change():\n   nonlocal query\n   query=_json['query']\n  change()\n middle()\n db.execute(query)\nouter('SELECT 1')",
  ]);
  for (const index of [0, 1])
    assert.ok(has(result, index, "python_external_input_log_call"));
  assert.ok(has(result, 2, "python_external_input_sql_call"));
});

test("PR91 Python effects review recursive write uncertainty is accepted by the native path", async () => {
  const pythonCode =
    "import sqlite3\ndef outer(query):\n db=sqlite3.connect(':memory:')\n def change():\n  nonlocal query\n  if _json['again']:\n   change()\n  query=_json['query']\n change()\n db.execute(query)\nouter('SELECT 1')";
  const ctx = createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          {
            id: "P",
            name: "P",
            type: "n8n-nodes-base.code",
            typeVersion: 2,
            parameters: { language: "pythonNative", pythonCode },
          },
        ],
        connections: {},
      }),
    ),
  );
  const raw = await runNativeInspection(ctx, {
    modes: ["python"],
    pythonExecutable: pythonExecutable(),
  });
  assert.equal(raw.modes[0].status, "completed");
  assert.ok(
    raw.modes[0].diagnostics.some(
      (d) => d.code === "python_call_effect_unresolved",
    ),
  );
  assert.ok(
    analyzeNativeInspection(ctx, raw)
      .flatMap((r) => r.findings)
      .some((f) =>
        f.evidence.some((e) => e.code === "python_external_input_sql_call"),
      ),
  );
});

test("PR91 Python effects review transitive cached calls observe current globals", () => {
  const result = python([
    "import sqlite3\ndb=sqlite3.connect(':memory:')\nq='SELECT 1'\ndef run():\n db.execute(q)\ndef wrap():\n run()\nwrap()\nq=_json['query']\nwrap()",
    "q='public'\nsaved='public'\ndef save():\n global saved\n saved=q\ndef wrap():\n save()\nwrap()\nq=_json\nwrap()\nprint(saved)",
    "def outer():\n q='public'\n saved='public'\n def save():\n  nonlocal saved\n  saved=q\n def wrap():\n  save()\n wrap()\n q=_json\n wrap()\n print(saved)\nouter()",
  ]);
  assert.ok(has(result, 0, "python_external_input_sql_call"));
  for (const index of [1, 2])
    assert.ok(has(result, index, "python_external_input_log_call"));
});

test("PR91 Python effects review source declarations bind at their own positions", () => {
  const result = python([
    "import os as api\napi.system(_json['cmd'])\nimport logging as api",
    "import os as api\napi.system(_json['cmd'])\ndef api():\n pass",
    "import sqlite3\nq='SELECT 1'\ndef api():\n global q\n q=_json['query']\napi()\nimport logging as api\ndb=sqlite3.connect(':memory:')\ndb.execute(q)",
    "import sqlite3\nq='SELECT 1'\ndef change():\n global q\n q=_json['query']\nchange()\ndef change():\n pass\ndb=sqlite3.connect(':memory:')\ndb.execute(q)",
  ]);
  for (const index of [0, 1])
    assert.ok(has(result, index, "python_external_input_shell_call"));
  for (const index of [2, 3])
    assert.ok(has(result, index, "python_external_input_sql_call"));
});

test("PR91 Python effects review arguments and callables freeze before later argument effects", () => {
  const prefix =
    "import sqlite3\nq=_json['query']\ndef reset():\n global q\n q='SELECT 1'\n return ()\ndef run(query, extra):\n db=sqlite3.connect(':memory:')\n db.execute(query)\n";
  const result = python([
    prefix + "run(q,reset())",
    prefix + "run(query=q,extra=reset())",
    "import sqlite3\nq='SELECT 1'\ndef danger(arg):\n global q\n q=_json['query']\ndef safe(arg):\n pass\nf=danger\ndef reset():\n global f\n f=safe\n return 0\nf(reset())\ndb=sqlite3.connect(':memory:')\ndb.execute(q)",
    "saved='public'\ndef poison():\n global saved\n saved=_json\n return 0\nprint(saved,poison())",
    prefix + "run(extra=reset(),*(q,))",
    "import sqlite3\nq='SELECT 1'\ndef poison():\n global q\n q=_json['query']\n return 0\ndef run(query,extra):\n db=sqlite3.connect(':memory:')\n db.execute(query)\nrun(extra=poison(),*(q,))",
  ]);
  for (const index of [0, 1, 2, 4])
    assert.ok(
      has(result, index, "python_external_input_sql_call"),
      String(index),
    );
  assert.equal(has(result, 3, "python_external_input_log_call"), false);
  assert.equal(has(result, 5, "python_external_input_sql_call"), false);
  assert.equal(has(result, 5, "python_dynamic_sql_call"), false);
});

test("PR91 Python effects review defaults preserve definition time values", () => {
  const result = python([
    "import sqlite3\nq=_json['query']\ndef run(value=q):\n db=sqlite3.connect(':memory:')\n db.execute(value)\nq='SELECT 1'\nrun()",
    "import sqlite3\nq='SELECT 1'\ndef run(value=q):\n db=sqlite3.connect(':memory:')\n db.execute(value)\nq=_json['query']\nrun()",
    "import sqlite3\ndef outer(value):\n def run(query=value):\n  db=sqlite3.connect(':memory:')\n  db.execute(query)\n run()\nouter('SELECT 1')\nouter(_json['query'])",
    "import sqlite3\nf=None\ndef store(value):\n global f\n def run(query=value):\n  db=sqlite3.connect(':memory:')\n  db.execute(query)\n f=run\nstore(_json['query'])\nold=f\nstore('SELECT 1')\nold()",
    "import sqlite3\nf=None\ndef store(value):\n global f\n def run(query=value):\n  db=sqlite3.connect(':memory:')\n  db.execute(query)\n f=run\nstore(_json['query'])\nstore('SELECT 1')\nf()",
  ]);
  assert.ok(has(result, 0, "python_external_input_sql_call"));
  assert.ok(has(result, 2, "python_external_input_sql_call"));
  assert.ok(has(result, 3, "python_external_input_sql_call"));
  assert.equal(has(result, 4, "python_external_input_sql_call"), false);
  assert.equal(has(result, 4, "python_dynamic_sql_call"), false);
  assert.ok(has(result, 1, "python_sql_execution_call"));
  assert.equal(has(result, 1, "python_external_input_sql_call"), false);
  assert.equal(has(result, 1, "python_dynamic_sql_call"), false);
});

test("PR91 Python effects review conditional aliases retain possible helper and API paths", () => {
  const result = python([
    "import os\napi=os\nif _json['cond']:\n api='noop'\napi.system(_json['cmd'])",
    "import sqlite3\ndef run(query):\n db=sqlite3.connect(':memory:')\n db.execute(query)\nrun('SELECT 1')\nf=run\nif _json['cond']:\n f='noop'\nf(_json['query'])",
  ]);
  assert.ok(has(result, 0, "python_external_input_shell_call"));
  assert.ok(has(result, 1, "python_external_input_sql_call"));
});

test("PR91 Python effects review depth limits withdraw transitive write proofs", () => {
  const chain = Array.from(
    { length: 35 },
    (_, i) => `def f${i}():\n ${i === 34 ? "change" : `f${i + 1}`}()`,
  ).join("\n");
  const result = python([
    `import sqlite3\nq='SELECT 1'\ndef change():\n global q\n q=_json['query']\n${chain}\nf0()\ndb=sqlite3.connect(':memory:')\ndb.execute(q)`,
    `import sqlite3\nq='SELECT 1'\ndef change():\n global q\n from config import query as q\n${chain}\nf0()\ndb=sqlite3.connect(':memory:')\ndb.execute(q)`,
    `import sqlite3\nq='SELECT 1'\ndef write():\n global q\n q=_json['query']\ndef change():\n invoke(write)\ndef invoke(fn):\n fn()\n${chain}\nf0()\ndb=sqlite3.connect(':memory:')\ndb.execute(q)`,
  ]);
  assert.ok(
    result.diagnostics.some((d) => d.code === "python_call_argument_limit"),
  );
  assert.ok(
    result.diagnostics.some((d) => d.code === "python_call_effect_unresolved"),
  );
  for (const index of [0, 1, 2])
    assert.ok(
      has(result, index, "python_dynamic_sql_call") ||
        has(result, index, "python_external_input_sql_call"),
      String(index),
    );
  const ordinary = python([
    `import sqlite3\ndef run(db, query):\n db.execute(query)\ndb=sqlite3.connect(':memory:')\n${Array.from({ length: 1200 }, (_, i) => `v${i}=0`).join("\n")}\nrun(db,_json['query'])`,
  ]);
  assert.ok(has(ordinary, 0, "python_external_input_sql_call"));
});

test("PR91 Python effects review consumed deferred calls withdraw stale SQL proofs", () => {
  const suffix = "\ndb=sqlite3.connect(':memory:')\ndb.execute(q)";
  const result = python([
    "import sqlite3, asyncio\nq='SELECT 1'\nasync def change():\n global q\n q=_json['query']\nasyncio.run(change())" +
      suffix,
    "import sqlite3\nq='SELECT 1'\ndef change():\n global q\n q=_json['query']\n yield None\nlist(change())" +
      suffix,
    "import sqlite3\nq='SELECT 1'\ndef change():\n global q\n q=_json['query']\n yield None\nfor value in change():\n pass" +
      suffix,
    "import sqlite3\nq='SELECT 1'\ndef change():\n global q\n q=_json['query']\n yield None\ngen=change()\nfirst,=gen" +
      suffix,
    "import sqlite3\nq='SELECT 1'\ndef change():\n global q\n q=_json['query']\n yield None\ngen=change()\nfor value in gen:\n pass" +
      suffix,
    "import sqlite3\nq='SELECT 1'\ndef change():\n global q\n q=_json['query']\n yield None\ngen=change()\ngen.__next__()" +
      suffix,
    "import sqlite3\nq='SELECT 1'\ndef change():\n global q\n q=_json['query']\n yield None\ngen=change()\nif _json['c']:\n consume=list\nelse:\n consume=tuple\nconsume(gen)" +
      suffix,
    "saved='public'\ndef change():\n global saved\n saved=_json\n yield None\nnext(change())\nprint(saved)",
  ]);
  for (const index of [0, 1, 2, 3, 4, 5, 6])
    assert.ok(
      has(result, index, "python_dynamic_sql_call") ||
        has(result, index, "python_external_input_sql_call"),
      String(index),
    );
  assert.ok(has(result, 7, "python_external_input_log_call"));
});

test("PR91 Python effects review alias alternatives stay bounded and retain independent candidates", async () => {
  const pythonCode =
    "import os\nx=os\n" +
    Array.from(
      { length: 28 },
      (_, i) => `if _json["flag${i}"]:\n x=x.a${i}`,
    ).join("\n") +
    "\nos.system(_json['cmd'])";
  const ctx = createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          {
            id: "P",
            name: "P",
            type: "n8n-nodes-base.code",
            typeVersion: 2,
            parameters: { language: "pythonNative", pythonCode },
          },
        ],
        connections: {},
      }),
    ),
  );
  const raw = await runNativeInspection(ctx, {
    modes: ["python"],
    pythonExecutable: pythonExecutable(),
  });
  assert.equal(raw.modes[0].status, "completed");
  assert.ok(
    raw.modes[0].diagnostics.some((d) => d.code === "python_alias_value_limit"),
  );
  assert.ok(
    analyzeNativeInspection(ctx, raw)
      .flatMap((r) => r.findings)
      .some((f) =>
        f.evidence.some((e) => e.code === "python_external_input_shell_call"),
      ),
  );
});

test("PR91 Python effects final review escaped helpers preserve separate captured cells", () => {
  const sources = [
    "f=None\ndef store():\n global f\n value=_json['x']\n def run():\n  print(value)\n f=run\nstore()\nf()",
    "f=None\ndef store(value):\n global f\n def run():\n  print(value)\n f=run\nstore(_json)\nold=f\nstore('public')\nold()",
    "f=None\ndef store(value):\n global f\n def run():\n  print(value)\n f=run\nstore(_json)\nstore('public')\nf()",
    "f=None\ndef store():\n global f\n value='public'\n def run():\n  print(value)\n f=run\n value=_json\nstore()\nf()",
    "get=None\nset=None\ndef store():\n global get,set\n value='public'\n def read():\n  print(value)\n def write():\n  nonlocal value\n  value=_json\n get=read\n set=write\nstore()\nget()\nset()\nget()",
  ];
  const result = python(sources);
  for (const index of [0, 1, 3, 4])
    assert.ok(
      has(result, index, "python_external_input_log_call"),
      String(index),
    );
  assert.equal(has(result, 2, "python_external_input_log_call"), false);
});

test("PR91 Python effects final review decorators precede default evaluation", () => {
  const result = python([
    "import sqlite3\nq='SELECT 1'\ndef poison():\n global q\n q=_json['query']\n return lambda f:f\n@poison()\ndef run(value=q):\n db=sqlite3.connect(':memory:')\n db.execute(value)\nrun()",
    "import sqlite3\nq=_json['query']\ndef reset():\n global q\n q='SELECT 1'\n return lambda f:f\n@reset()\ndef run(value=q):\n db=sqlite3.connect(':memory:')\n db.execute(value)\nrun()",
  ]);
  assert.ok(has(result, 0, "python_external_input_sql_call"));
  assert.equal(has(result, 1, "python_external_input_sql_call"), false);
  assert.equal(has(result, 1, "python_dynamic_sql_call"), false);
});

test("PR91 Python effects final review chained writes precede later target expressions", () => {
  const result = python([
    "saved='public'\na=[0]\ndef check():\n print(saved)\n return 0\nsaved=a[check()]=_json['value']",
    "saved='public'\na=[0]\ndef check():\n print(saved)\n return 0\na[check()]=saved=_json['value']",
    "saved='public'\na=[0]\ndef check():\n print(saved)\n return 0\nsaved,a[check()]=(_json['value'],0)",
  ]);
  assert.ok(has(result, 0, "python_external_input_log_call"));
  assert.equal(has(result, 1, "python_external_input_log_call"), false);
  assert.ok(has(result, 2, "python_external_input_log_call"));
});

test("PR91 Python effects final review augmented writes use the saved left operand", () => {
  const result = python([
    "saved=_json['value']\ndef reset():\n global saved\n saved='public'\n return ''\nsaved+=reset()\nprint(saved)",
    "saved='public'\ndef poison():\n global saved\n saved=_json['value']\n return ''\nsaved+=poison()\nprint(saved)",
  ]);
  assert.ok(has(result, 0, "python_external_input_log_call"));
  assert.equal(has(result, 1, "python_external_input_log_call"), false);
});

test("PR91 Python effects final review generator expressions defer body effects until consumed", () => {
  const prefix =
    "saved='public'\ndef save(value):\n global saved\n saved=value\n";
  const result = python([
    prefix + "gen=(save(_json) for _ in [1])\nprint(saved)",
    prefix + "gen=(save(_json) for _ in [1])\nlist(gen)\nprint(saved)",
    prefix +
      "def values():\n save(_json)\n return [1]\ngen=(None for _ in values())\nprint(saved)",
  ]);
  assert.equal(has(result, 0, "python_external_input_log_call"), false);
  for (const index of [1, 2])
    assert.ok(
      has(result, index, "python_external_input_log_call"),
      String(index),
    );
});
