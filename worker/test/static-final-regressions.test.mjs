import assert from "node:assert/strict";
import test from "node:test";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";

function inspect(source) {
  const context = createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          {
            id: "Input",
            name: "Input",
            type: "n8n-nodes-base.webhook",
            typeVersion: 2.1,
            parameters: {},
          },
          {
            id: "Code",
            name: "Code",
            type: "n8n-nodes-base.code",
            typeVersion: 2,
            parameters: { jsCode: source },
          },
        ],
        connections: {
          Input: { main: [[{ node: "Code", type: "main", index: 0 }]] },
        },
      }),
    ),
  );
  return buildValueFlow(context).inspectCodeLogs(
    context.nodeByName.get("Code").key,
    source,
  );
}
const secret = (value) => value.sensitivityClasses.includes("secret_candidate");
function check(source, expected, channel = "arguments") {
  const result = inspect(source);
  assert.equal(result[channel].some(secret), expected, source);
  if (expected) {
    assert.ok(
      result[channel].some(
        (value) =>
          secret(value) &&
          value.origins.some((origin) => origin.fieldPath === "/body/password"),
      ),
      source,
    );
    assert.equal(
      inspect(source.replaceAll("$json.body.password", "'public'"))[
        channel
      ].some(secret),
      false,
      source,
    );
  }
}

test("uncertain spreads capture scalar elements before later argument effects", () => {
  for (const consume of [
    "console.log(...a,(a[0]='public'))",
    "console.log([...a,(a[0]='public')])",
    "function f(...args){console.log(args)}f(...a,(a[0]='public'))",
  ]) {
    check(
      `const a=[$json.body.password];a[$json.body.index]='public';${consume}`,
      true,
    );
  }
});

test("uncertain spreads retain live object elements but detach the source container", () => {
  for (const consume of [
    "console.log(...a,(o.p='public'))",
    "console.log([...a,(o.p='public')])",
  ]) {
    check(
      `const o={p:$json.body.password};const a=[o];a[$json.body.index]='public';${consume}`,
      false,
    );
  }
  check(
    "const o={p:$json.body.password};const a=[o];a[$json.body.index]='public';console.log(...a,(a[0]='public'))",
    true,
  );
  check(
    "const o={p:'public'};const a=[o];a[$json.body.index]='public';console.log(...a,(o.p=$json.body.password,'public'))",
    true,
  );
});

test("direct array output includes named properties while JSON and iteration omit them", () => {
  for (const name of ["extra", "01", "4294967295"]) {
    const setup = `const a=[];a['${name}']=$json.body.password;`;
    check(setup + "console.log(a)", true);
    check(setup + "console.log(JSON.stringify(a))", false);
    check(setup + "console.log(...a)", false);
    check(setup + "console.log([...a])", false);
    check(setup + `a['${name}']='public';console.log(a)`, false);
  }
  check("const a=[];a.extra=$json.body.password;console.log({a})", true);
});

test("reached throws resolve current heap contents and preserve scalar snapshots", () => {
  check(
    "const o={p:$json.body.password};function clear(){o.p='public'}clear();throw o",
    false,
    "throws",
  );
  check(
    "const o={p:'public'};function fill(){o.p=$json.body.password}fill();throw o",
    true,
    "throws",
  );
  check(
    "const o={p:$json.body.password};const p=o.p;function clear(){o.p='public'}clear();throw p",
    true,
    "throws",
  );
  check(
    "const o={p:'public'};try{throw o}finally{o.p=$json.body.password}",
    true,
    "throws",
  );
});
