import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { pythonExecutable } from "../test-support/python-executable.mjs";
const python = (sources) => {
  const r = JSON.parse(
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
  assert.equal(r.status, "completed");
  assert.equal(
    r.diagnostics.some((d) =>
      ["python_analysis_failed", "python_parse_unavailable"].includes(d.code),
    ),
    false,
    JSON.stringify(r.diagnostics),
  );
  return r;
};
const has = (r, index, code) =>
  r.findings.some((f) => f.fieldIndex === index && f.code === code);

test("PR91 cell merge review conditional writes retain the pre-call captured value", () => {
  const prefix =
    "read=None\nclear=None\ndef make(value):\n global read,clear\n def get():\n  print(value)\n def reset():\n  nonlocal value\n  value='public'\n read=get\n clear=reset\n";
  const result = python([
    prefix + "make(_json)\nif _json['flag']:\n clear()\nread()",
    prefix + "make(_json)\nclear()\nread()",
    prefix +
      "make(_json)\noldread=read\nmake('public')\nif _json['flag']:\n clear()\noldread()",
  ]);
  for (const index of [0, 2])
    assert.ok(
      has(result, index, "python_external_input_log_call"),
      String(index),
    );
  assert.equal(has(result, 1, "python_external_input_log_call"), false);
});

test("PR91 cell merge review write-only generator walrus targets retain their outer cell", () => {
  const prefix =
    "g=None\nread=None\ndef make():\n global g,read\n value='public'\n g=((value:=_json) for _ in [1])\n def get():\n  print(value)\n read=get\nmake()\n";
  const result = python([prefix + "next(g)\nread()", prefix + "read()"]);
  assert.ok(has(result, 0, "python_external_input_log_call"));
  assert.equal(has(result, 1, "python_external_input_log_call"), false);
});

test("PR91 cell merge review unresolved traversal retains the requested helper reference", () => {
  const prefix =
    "import sqlite3,asyncio\nread=None\nchange=None\ndb=sqlite3.connect(':memory:')\ndef make(query):\n global read,change\n async def setq():\n  nonlocal query\n  print('ready')\n  query=_json['sql']\n def getq():\n  db.execute(query)\n read=getq\n change=setq\n";
  const result = python([
    prefix + "make('SELECT 1')\nasyncio.run(change())\nread()",
    prefix +
      "make('SELECT 1')\nold=change\nmake('SELECT 2')\nasyncio.run(old())\nread()",
  ]);
  assert.ok(
    has(result, 0, "python_dynamic_sql_call") ||
      has(result, 0, "python_external_input_sql_call"),
  );
  assert.equal(has(result, 1, "python_dynamic_sql_call"), false);
  assert.equal(has(result, 1, "python_external_input_sql_call"), false);
});

test("PR91 cell merge review generator filters test truth without consuming their value", () => {
  const prefix =
    "saved='public'\ndef save(v):\n global saved\n saved=v\n return 1\ng1=(save(_json) for _ in [0])\n";
  const result = python([
    prefix + "list(0 for _ in [0] if g1)\nprint(saved)",
    prefix + "list(0 for _ in g1)\nprint(saved)",
  ]);
  assert.equal(has(result, 0, "python_external_input_log_call"), false);
  assert.ok(has(result, 1, "python_external_input_log_call"));
});

test("PR91 cell merge review min and max consume only their iterable form", () => {
  const prefix =
    "saved='public'\ndef save(v):\n global saved\n saved=v\n return 1\ng=(save(_json) for _ in [0])\n";
  const result = python([
    prefix + "max(g)\nprint(saved)",
    prefix + "min(g)\nprint(saved)",
    prefix + "max(g,g)\nprint(saved)",
    prefix + "max(*(g,))\nprint(saved)",
    prefix + "max([],default=g)\nprint(saved)",
  ]);
  for (const index of [0, 1, 3])
    assert.ok(
      has(result, index, "python_external_input_log_call"),
      String(index),
    );
  for (const index of [2, 4])
    assert.equal(
      has(result, index, "python_external_input_log_call"),
      false,
      String(index),
    );
});

test("PR91 cell merge review cache follows the mutable cells of first iterables", () => {
  const source =
    "g=None\ndef factory():\n global g\n value='public'\n def update():\n  nonlocal value\n  value=_json\n inner=((print(value),update())[0] for _ in [0,1])\n g=(x for x in inner)\ndef drain():\n next(g)\nfactory()\ndrain()\ndrain()";
  const result = python([source]);
  assert.ok(has(result, 0, "python_external_input_log_call"));
});

test("PR91 cell merge final review consumers bind positional arguments before resuming", () => {
  const prefix =
    "saved='public'\ndef save(v):\n global saved\n saved=v\n return 1\ng=(save(_json) for _ in [0])\n";
  const result = python([
    prefix + "next(*(g,))\nprint(saved)",
    prefix + "next(iter([]),g)\nprint(saved)",
    prefix + "next(iter(g))\nprint(saved)",
    prefix + "sum([],g)\nprint(saved)",
    prefix + "list(*(g,))\nprint(saved)",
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
});

test("PR91 cell merge final review loop resumptions retain the original helper cell", () => {
  const prefix =
    "r=g=None\ndef noop():\n yield 1\ndef make(q,prior):\n global r,g\n def gen():\n  nonlocal q\n  q=_json\n  yield 1\n def get():\n  print(q)\n for _ in prior():\n  pass\n r=get\n g=gen\n";
  const result = python([
    prefix + "make('public',noop)\nold=g\nmake('public',old)\nr()",
    prefix + "make('public',noop)\nold=g\noldr=r\nmake('public',old)\noldr()",
  ]);
  assert.equal(has(result, 0, "python_external_input_log_call"), false);
  assert.ok(has(result, 1, "python_external_input_log_call"));
});

test("PR91 cell merge final review unconditional definitions and aliases replace builtins", () => {
  const prefix =
    "saved='public'\ndef save(v):\n global saved\n saved=v\n return 1\ng=(save(_json) for _ in [0])\n";
  const result = python([
    prefix + "def max(x):\n return x\nmax(g)\nprint(saved)",
    prefix +
      "if _json['flag']:\n def max(x):\n  return x\nmax(g)\nprint(saved)",
    prefix + "def keep(x):\n return x\nmax=keep\nmax(g)\nprint(saved)",
    prefix +
      "def keep(x):\n return x\nif _json['flag']:\n max=keep\nmax(g)\nprint(saved)",
    prefix +
      "def keep(x):\n return x\nmax=keep if _json['flag'] else max\nmax(g)\nprint(saved)",
  ]);
  for (const index of [0, 2])
    assert.equal(
      has(result, index, "python_external_input_log_call"),
      false,
      String(index),
    );
  for (const index of [1, 3, 4])
    assert.ok(
      has(result, index, "python_external_input_log_call"),
      String(index),
    );
});
