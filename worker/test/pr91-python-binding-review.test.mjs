import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { pythonExecutable } from "../test-support/python-executable.mjs";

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
        timeout: 10000,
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
const gap = (result, index) =>
  result.diagnostics.some(
    (d) => d.fieldIndex === index && d.code === "python_call_effect_unresolved",
  );

test("PR91 binding review chained comparisons preserve skipped call effects", () => {
  const prefix =
    "saved=_json\nn=0\ndef clear():\n global saved\n saved='public'\n return 1\n";
  const result = python([
    prefix + "0<n<clear()\nprint(saved)",
    prefix + "clear()\nprint(saved)",
    prefix + "0<clear()<n\nprint(saved)",
  ]);
  assert.ok(has(result, 0, "python_external_input_log_call"));
  for (const index of [1, 2])
    assert.equal(
      has(result, index, "python_external_input_log_call"),
      false,
      String(index),
    );
});

test("PR91 binding review positional only names remain available to kwargs", () => {
  const result = python([
    "def show(label,/,**extra):\n print(extra)\nshow('public',label=_json)",
    "def show(label,/,**extra):\n print(label)\nshow('public',label=_json)",
    "def show(label,/,**extra):\n print(extra)\nshow(_json,label='public')",
  ]);
  assert.ok(has(result, 0, "python_external_input_log_call"));
  for (const index of [1, 2])
    assert.equal(
      has(result, index, "python_external_input_log_call"),
      false,
      String(index),
    );
});

test("PR91 binding review unbound class locals fall back without changing function locals", () => {
  const result = python([
    "class A:\n print(_json)\n print=None",
    "def quiet(value):\n pass\nclass A:\n print=quiet\n print(_json)",
    "def quiet(value):\n pass\ndef run():\n print=quiet\n print(_json)\nrun()",
    "from builtins import print as log\nclass A:\n log(_json)\n log=None",
  ]);
  for (const index of [0, 3])
    assert.ok(
      has(result, index, "python_external_input_log_call"),
      String(index),
    );
  for (const index of [1, 2])
    assert.equal(
      has(result, index, "python_external_input_log_call"),
      false,
      String(index),
    );
});

test("PR91 binding review literal and unknown kwargs preserve definition defaults", () => {
  const prefix = "def log(value=_json):\n print(value)\n";
  const result = python([
    prefix + "log(**{})",
    prefix + "log(**{'value':'public'})",
    prefix + "options={}\nlog(**options)",
    prefix + "options={}\nlog(value='public',**options)",
    prefix + "log(**{'value':_json})",
  ]);
  for (const index of [0, 2, 4])
    assert.ok(
      has(result, index, "python_external_input_log_call"),
      String(index),
    );
  for (const index of [1, 3])
    assert.equal(
      has(result, index, "python_external_input_log_call"),
      false,
      String(index),
    );
  assert.ok(gap(result, 2));
});

test("PR91 binding review nonlocal imports update only their captured invocation", () => {
  const prefix =
    "read=write=None\ndef make():\n global read,write\n log=None\n def get():\n  log(_json)\n def change():\n  nonlocal log\n  from builtins import print as log\n read=get\n write=change\n";
  const result = python([
    prefix + "make()\nwrite()\nread()",
    prefix + "make()\nread()",
    prefix + "make()\noldwrite=write\noldread=read\nmake()\noldwrite()\nread()",
    prefix +
      "make()\noldwrite=write\noldread=read\nmake()\noldwrite()\noldread()",
  ]);
  for (const index of [0, 3])
    assert.ok(
      has(result, index, "python_external_input_log_call"),
      String(index),
    );
  for (const index of [1, 2])
    assert.equal(
      has(result, index, "python_external_input_log_call"),
      false,
      String(index),
    );
});

test("PR91 binding review with targets update captured cells before body calls", () => {
  const prefix =
    "from contextlib import nullcontext\nread=None\ndef make(value, entered):\n global read\n def get():\n  print(value)\n with nullcontext(entered) as value:\n  get()\n read=get\n";
  const result = python([
    prefix + "make('public',_json)",
    prefix + "make('public','public')",
    prefix + "make('public','public')\nold=read\nmake('public',_json)\nold()",
  ]);
  assert.ok(has(result, 0, "python_external_input_log_call"));
  assert.equal(has(result, 1, "python_external_input_log_call"), false);
  assert.ok(has(result, 2, "python_external_input_log_call"));
  // Calling only the earlier getter must keep that invocation's public value.
  const isolatedPrefix =
    "from contextlib import nullcontext\nread=None\ndef make(value,entered,callback):\n global read\n def get():\n  print(value)\n with nullcontext(entered) as value:\n  callback()\n read=get\ndef quiet():\n pass\nmake('public','public',quiet)\nold=read\nmake('public',_json,old)\n";
  const isolated = python([isolatedPrefix, isolatedPrefix + "read()"]);
  assert.equal(has(isolated, 0, "python_external_input_log_call"), false);
  assert.ok(has(isolated, 1, "python_external_input_log_call"));
});

test("PR91 binding review opaque deferred arguments retain gaps without executing bodies", () => {
  const result = python([
    "from collections import deque\ndeque(print(_json) for _ in [0])",
    "unknown(print(_json) for _ in [0])",
    "g=(print(_json) for _ in [0])",
    "import sqlite3\nq='SELECT 1'\ndef setq():\n global q\n q=_json['sql']\ng=(setq() for _ in [0])\nunknown(g)\ndb=sqlite3.connect(':memory:')\ndb.execute(q)",
  ]);
  assert.ok(has(result, 0, "python_external_input_log_call") || gap(result, 0));
  assert.ok(gap(result, 1));
  assert.equal(has(result, 1, "python_external_input_log_call"), false);
  assert.equal(has(result, 2, "python_external_input_log_call"), false);
  assert.ok(gap(result, 3));
  assert.ok(
    has(result, 3, "python_dynamic_sql_call") ||
      has(result, 3, "python_external_input_sql_call"),
  );
});

test("PR91 binding review decorator applications preserve definition time effects", () => {
  const prefix =
    "saved='public'\ndef decorate(fn):\n global saved\n saved=_json\n return fn\n";
  const result = python([
    prefix + "@decorate\ndef run():\n pass\nprint(saved)",
    prefix + "def run():\n pass\nprint(saved)",
    "import sqlite3\nq='SELECT 1'\n@unknown\ndef run():\n pass\ndb=sqlite3.connect(':memory:')\ndb.execute(q)",
    "saved='public'\ndef quiet():\n pass\ndef replace(fn):\n return quiet\n@replace\ndef run():\n global saved\n saved=_json\nrun()\nprint(saved)",
  ]);
  assert.ok(has(result, 0, "python_external_input_log_call"));
  assert.equal(has(result, 1, "python_external_input_log_call"), false);
  assert.ok(gap(result, 2));
  assert.ok(has(result, 2, "python_dynamic_sql_call"));
  assert.equal(has(result, 3, "python_external_input_log_call"), false);
});

test("PR91 binding local review conditional class and loop bindings keep lookup alternatives", () => {
  const result = python([
    "def quiet(value):\n pass\nclass A:\n if _json['flag']:\n  print=quiet\n print(_json)",
    "def quiet(value):\n pass\nclass A:\n for print in [quiet]:\n  print(_json)",
  ]);
  assert.ok(has(result, 0, "python_external_input_log_call"));
  assert.equal(has(result, 1, "python_external_input_log_call"), false);
});

test("PR91 binding local review class deletion restores global lookup", () => {
  const result = python([
    "class A:\n _json='public'\n del _json\n print(_json)",
    "class A:\n _json='public'\n if _json:\n  del _json\n print(_json)",
    "class A:\n _json='public'\n print(_json)",
  ]);
  for (const index of [0, 1])
    assert.ok(
      has(result, index, "python_external_input_log_call"),
      String(index),
    );
  assert.equal(has(result, 2, "python_external_input_log_call"), false);
});

test("PR91 binding local review conditional walrus writes retain skipped values", () => {
  const result = python([
    "saved=_json\n0<0<(saved:=1)\nprint(saved)",
    "saved=_json\n(saved:=1)\nprint(saved)",
    "saved=_json\n0<(saved:=1)<2\nprint(saved)",
  ]);
  assert.ok(has(result, 0, "python_external_input_log_call"));
  for (const index of [1, 2])
    assert.equal(
      has(result, index, "python_external_input_log_call"),
      false,
      String(index),
    );
});

test("PR91 binding local review pattern only nonlocal writes capture their original cell", () => {
  const prefix =
    "read=write=None\ndef make():\n global read,write\n x='public'\n def get():\n  print(x)\n def change():\n  nonlocal x\n  match _json:\n   case x:\n    pass\n read=get\n write=change\n";
  const result = python([
    prefix + "make()\nwrite()\nread()",
    prefix + "make()\nold=write\nmake()\nold()\nread()",
  ]);
  assert.ok(has(result, 0, "python_external_input_log_call"));
  assert.equal(has(result, 1, "python_external_input_log_call"), false);
});

test("PR91 binding local review pattern captures synchronize before case helper calls", () => {
  const source =
    "def make(x):\n def get():\n  print(x)\n def change():\n  nonlocal x\n  before=x\n  match _json:\n   case x:\n    get()\n change()\nmake('public')";
  assert.ok(has(python([source]), 0, "python_external_input_log_call"));
});

test("PR91 binding local review decorator returns follow reassigned callable parameters", () => {
  const prefix =
    "saved='public'\ndef dangerous():\n global saved\n saved=_json\ndef replace(fn):\n fn=dangerous\n return fn\n@replace\ndef run():\n pass\n";
  const result = python([
    prefix + "run()\nprint(saved)",
    prefix + "print(saved)",
  ]);
  assert.ok(has(result, 0, "python_external_input_log_call"));
  assert.equal(has(result, 1, "python_external_input_log_call"), false);
});

test("PR91 binding local review unknown decorator alternatives revoke static proofs", () => {
  const source =
    "import sqlite3\nq='SELECT 1'\ndef identity(fn):\n return fn\ndef dirty(fn):\n global q\n q=_json['sql']\n return fn\n@(identity if _json['flag'] else (lambda f: dirty(f)))\ndef run():\n pass\ndb=sqlite3.connect(':memory:')\ndb.execute(q)";
  const result = python([source]);
  assert.ok(gap(result, 0));
  assert.ok(
    has(result, 0, "python_dynamic_sql_call") ||
      has(result, 0, "python_external_input_sql_call"),
  );
});

test("PR91 binding local review opaque alternatives still account for deferred arguments", () => {
  const prefix =
    "import sqlite3\nfrom collections import deque\nq='SELECT 1'\ndef mutate():\n global q\n q=_json['sql']\ndef leave(g):\n pass\ng=(mutate() for _ in [0])\n";
  const result = python([
    prefix +
      "(leave if _json['flag'] else deque)(g)\ndb=sqlite3.connect(':memory:')\ndb.execute(q)",
    prefix + "leave(g)\ndb=sqlite3.connect(':memory:')\ndb.execute(q)",
  ]);
  assert.ok(gap(result, 0));
  assert.ok(
    has(result, 0, "python_dynamic_sql_call") ||
      has(result, 0, "python_external_input_sql_call"),
  );
  assert.equal(has(result, 1, "python_dynamic_sql_call"), false);
  assert.equal(has(result, 1, "python_external_input_sql_call"), false);
});
