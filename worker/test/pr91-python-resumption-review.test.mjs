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
const has = (r, index, code) =>
  r.findings.some((f) => f.fieldIndex === index && f.code === code);

test("PR91 resumption review comprehensions evaluate iterables and filters before elements", () => {
  const prefix =
    "saved='public'\ndef values():\n global saved\n saved=_json\n return [1]\n";
  const result = python([
    prefix + "out=[print(saved) for _ in values()]",
    prefix + "out={print(saved) for _ in values()}",
    prefix + "out={i:print(saved) for i in values()}",
    prefix + "out=[print(saved) for _ in [1] for i in values()]",
    prefix + "out=(print(saved) for _ in values())\nprint(saved)",
    prefix + "out=(values() for _ in [1])\nprint(saved)",
    "saved='public'\ndef allow():\n global saved\n saved=_json\n return True\nout=[print(saved) for _ in [1] if allow()]",
    "saved='public'\ndef allow():\n global saved\n saved=_json\n return True\nout=(print(saved) for _ in [1] if allow())\nprint(saved)",
  ]);
  for (const index of [0, 1, 2, 3, 4, 6])
    assert.ok(
      has(result, index, "python_external_input_log_call"),
      String(index),
    );
  assert.equal(has(result, 5, "python_external_input_log_call"), false);
  assert.equal(has(result, 7, "python_external_input_log_call"), false);
});

test("PR91 resumption review SQL receivers use the facts captured before arguments", () => {
  const prefix =
    "import sqlite3\nclass Sink:\n def execute(self,*args):\n  pass\n";
  const result = python([
    prefix +
      "db=Sink()\ndef replace():\n global db\n db=sqlite3.connect(':memory:')\n return ()\ndb.execute(_json['text'],replace())",
    prefix +
      "db=sqlite3.connect(':memory:')\ndef replace():\n global db\n db=Sink()\n return ()\ndb.execute(_json['text'],replace())",
    prefix + "db=sqlite3.connect(':memory:')\ndb.execute('SELECT 1')",
  ]);
  assert.equal(
    result.findings.some((f) => f.fieldIndex === 0 && f.code.includes("sql")),
    false,
  );
  assert.ok(has(result, 1, "python_external_input_sql_call"));
  assert.ok(has(result, 2, "python_sql_execution_call"));
  assert.equal(has(result, 2, "python_dynamic_sql_call"), false);
});

test("PR91 resumption review deferred match captures invalidate only visible targets", () => {
  const prefix = "import sqlite3,asyncio\nq='SELECT 1'\n";
  const result = python([
    prefix +
      "async def change():\n global q\n match _json:\n  case q:\n   pass\nasyncio.run(change())\ndb=sqlite3.connect(':memory:')\ndb.execute(q)",
    prefix +
      "async def change():\n global q\n match _json:\n  case [*q]:\n   pass\nasyncio.run(change())\ndb=sqlite3.connect(':memory:')\ndb.execute(q)",
    prefix +
      "async def change():\n global q\n match _json:\n  case {**q}:\n   pass\nasyncio.run(change())\ndb=sqlite3.connect(':memory:')\ndb.execute(q)",
    prefix +
      "async def read():\n print(q)\nasyncio.run(read())\ndb=sqlite3.connect(':memory:')\ndb.execute(q)",
    prefix +
      "async def change():\n match _json:\n  case q:\n   pass\nasyncio.run(change())\ndb=sqlite3.connect(':memory:')\ndb.execute(q)",
  ]);
  for (const index of [0, 1, 2])
    assert.ok(
      has(result, index, "python_dynamic_sql_call") ||
        has(result, index, "python_external_input_sql_call"),
      String(index),
    );
  for (const index of [3, 4]) {
    assert.ok(has(result, index, "python_sql_execution_call"));
    assert.equal(has(result, index, "python_dynamic_sql_call"), false);
    assert.equal(has(result, index, "python_external_input_sql_call"), false);
  }
});

test("PR91 resumption review generator expression methods consume the deferred body", () => {
  const prefix =
    "saved='public'\ndef save(value):\n global saved\n saved=value\ngen=(save(_json) for _ in [1])\n";
  const result = python([
    prefix + "gen.__next__()\nprint(saved)",
    prefix + "gen.send(None)\nprint(saved)",
    prefix + "next(gen)\nprint(saved)",
    prefix + "print(saved)",
  ]);
  for (const index of [0, 1, 2])
    assert.ok(
      has(result, index, "python_external_input_log_call"),
      String(index),
    );
  assert.equal(has(result, 3, "python_external_input_log_call"), false);
});

test("PR91 resumption review effects preserve the identity of separate captured cells", () => {
  const prefix =
    "read=None\nreset=None\ndef make(value):\n global read,reset\n def get():\n  reset()\n  print(value)\n def clear():\n  nonlocal value\n  value='public'\n read=get\n reset=clear\n";
  const result = python([
    prefix + "make(_json)\nold=read\nmake('public')\nold()",
    prefix + "make('public')\nold=read\nmake(_json)\nold()",
    prefix + "make(_json)\nread()",
    prefix + "make(_json)\nold=read\nmake('public')\nold()\nold()",
    "read=None\nwrite=None\ndef make(value):\n global read,write\n def get():\n  print(value)\n def set_value():\n  nonlocal value\n  value=_json\n read=get\n write=set_value\ndef wrap():\n read()\nmake('public')\nwrap()\nwrite()\nwrap()",
    prefix +
      "def factory(value):\n make(value)\nfactory(_json)\nold=read\nfactory(_json)\nold()",
    "read=None\ndef skip():\n pass\ndef make(value,callback):\n global read\n def old():\n  def do_log():\n   print(value)\n  do_log()\n callback()\n read=old\nmake(_json,skip)\nmake('public',read)",
    "read=None\ndef skip():\n pass\ndef make(value,callback):\n global read\n def old():\n  def do_log():\n   print(value)\n  do_log()\n callback()\n read=old\nmake('public',skip)\nmake(_json,read)",
  ]);
  for (const index of [0, 3, 4, 5, 6])
    assert.ok(
      has(result, index, "python_external_input_log_call"),
      String(index),
    );
  for (const index of [1, 2, 7])
    assert.equal(
      has(result, index, "python_external_input_log_call"),
      false,
      String(index),
    );
});

test("PR91 resumption final review comprehension and nested consumers resume existing generators", () => {
  const prefix = "saved='public'\ndef save():\n global saved\n saved=_json\n";
  const result = python([
    prefix + "g=(save() for _ in [1])\nout=[x for x in g]\nprint(saved)",
    prefix +
      "g=(list(save() for x in [1]) for _ in [1])\nnext(g)\nprint(saved)",
    prefix +
      "inner=(save() for _ in [1])\nouter=(x for x in inner)\nprint(saved)",
    prefix +
      "inner=(save() for _ in [1])\nouter=(x for x in inner)\nnext(outer)\nprint(saved)",
  ]);
  for (const index of [0, 1, 3])
    assert.ok(
      has(result, index, "python_external_input_log_call"),
      String(index),
    );
  assert.equal(has(result, 2, "python_external_input_log_call"), false);
});

test("PR91 resumption final review cursor and connect receivers retain preargument types", () => {
  const prefix =
    "import sqlite3\nclass Sink:\n def cursor(self,*args):\n  return self\n def connect(self,*args):\n  return self\n def execute(self,*args):\n  pass\n";
  const result = python([
    prefix +
      "db=Sink()\ndef replace():\n global db\n db=sqlite3.connect(':memory:')\n return None\ndb.cursor(replace()).execute(_json['sql'])",
    prefix +
      "db=Sink()\ndef replace():\n global db\n db=sqlite3.connect(':memory:')\n return None\ndb.connect(replace()).execute(_json['sql'])",
    prefix +
      "db=sqlite3.connect(':memory:')\ndef replace():\n global db\n db=Sink()\n return sqlite3.Cursor\ndb.cursor(replace()).execute(_json['sql'])",
  ]);
  for (const index of [0, 1])
    assert.equal(
      result.findings.some(
        (f) => f.fieldIndex === index && f.code.includes("sql"),
      ),
      false,
      String(index),
    );
  assert.ok(has(result, 2, "python_external_input_sql_call"));
});

test("PR91 resumption final review escaped generator expressions retain captured inputs", () => {
  const prefix =
    "saved='public'\ndef save(v):\n global saved\n saved=v\ndef make(value):\n global g\n g=(save(value) for _ in [1])\n";
  const result = python([
    prefix + "make(_json)\nnext(g)\nprint(saved)",
    prefix + "make('public')\nnext(g)\nprint(saved)",
    prefix + "make(_json)\nprint(saved)",
    prefix + "make(_json)\nold=g\nmake('public')\nnext(old)\nprint(saved)",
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

test("PR91 resumption final review deferred writes invalidate the actual captured cell", () => {
  const prefix =
    "import sqlite3,asyncio\nchange=None\nread=None\ndb=sqlite3.connect(':memory:')\ndef make(query):\n global change,read\n async def setq():\n  nonlocal query\n  query=_json\n def getq():\n  db.execute(query)\n change=setq\n read=getq\n";
  const result = python([
    prefix + "make('SELECT 1')\nasyncio.run(change())\nread()",
    prefix +
      "make('SELECT 1')\noldread=read\noldchange=change\nmake('SELECT 2')\nasyncio.run(oldchange())\noldread()",
    prefix +
      "make('SELECT 1')\noldchange=change\nmake('SELECT 2')\nasyncio.run(oldchange())\nread()",
  ]);
  for (const index of [0, 1])
    assert.ok(
      has(result, index, "python_dynamic_sql_call") ||
        has(result, index, "python_external_input_sql_call"),
      String(index),
    );
  assert.ok(has(result, 2, "python_sql_execution_call"));
  assert.equal(has(result, 2, "python_dynamic_sql_call"), false);
  assert.equal(has(result, 2, "python_external_input_sql_call"), false);
});

test("PR91 resumption final review deferred SQL arguments freeze before later effects", () => {
  const result = python([
    "import sqlite3\nq='SELECT 1'\ndb=sqlite3.connect(':memory:')\ndef change():\n global q\n q=_json['query']\n return ()\ng=(db.execute(q,change()) for _ in [1])\nnext(g)",
    "import sqlite3\nq=_json['query']\ndb=sqlite3.connect(':memory:')\ndef reset():\n global q\n q='SELECT 1'\n return ()\ng=(db.execute(q,reset()) for _ in [1])\nnext(g)",
  ]);
  assert.ok(has(result, 0, "python_sql_execution_call"));
  assert.equal(has(result, 0, "python_external_input_sql_call"), false);
  assert.equal(has(result, 0, "python_dynamic_sql_call"), false);
  assert.ok(has(result, 1, "python_external_input_sql_call"));
});
