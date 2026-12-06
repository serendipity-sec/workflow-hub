import assert from "node:assert/strict";
import test from "node:test";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";

function inspect(jsCode) {
  const context = createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          {
            id: "Source",
            name: "Source",
            type: "n8n-nodes-base.webhook",
            typeVersion: 2.1,
            parameters: {},
          },
          {
            id: "Code",
            name: "Code",
            type: "n8n-nodes-base.code",
            typeVersion: 2,
            parameters: { mode: "runOnceForEachItem", jsCode },
          },
        ],
        connections: {
          Source: { main: [[{ node: "Code", type: "main", index: 0 }]] },
        },
      }),
    ),
  );
  const flow = buildValueFlow(context);
  return flow.inspectCodeLogs(context.nodeByName.get("Code").key, jsCode);
}
const leaked = (source) =>
  inspect(source).arguments.some((value) =>
    value.sensitivityClasses.includes("secret_candidate"),
  );

test("L01 serialization and aliases retain first/current/all/index item scope", () => {
  const selectors = [
    ["$input.first().json", "first"],
    ["$json", "current"],
    ["$input.all()", "all"],
    ["$input.all()[1].json", "index"],
  ];
  const contexts = new Set();
  for (const [expression, selector] of selectors) {
    const direct = inspect(
      `const selected=${expression};console.log(selected);`,
    ).arguments[0];
    const serialized = inspect(
      `const selected=${expression};const alias=selected;console.log(JSON.stringify(alias));`,
    ).arguments[0];
    assert.equal(direct.itemContext?.selector, selector, expression);
    assert.equal(serialized.itemContext?.selector, selector, expression);
    assert.equal(
      serialized.itemContext.contextId,
      direct.itemContext.contextId,
      expression,
    );
    assert.equal(
      serialized.identity.itemContextId,
      direct.identity.itemContextId,
      expression,
    );
    assert.equal(serialized.transferExtent.serialized, true);
    assert.equal(serialized.transferExtent.kind, "whole_origin");
    assert.deepEqual(serialized.guards, []);
    if (selector === "index") assert.equal(serialized.itemContext.index, 1);
    if (selector !== "all") {
      const field = inspect(
        `const selected=${expression};const alias=selected;console.log(JSON.stringify(alias.body));`,
      ).arguments[0];
      assert.equal(field.itemContext?.selector, selector, expression);
      assert.equal(
        field.itemContext.contextId,
        direct.itemContext.contextId,
        expression,
      );
      if (selector === "index") assert.equal(field.itemContext.index, 1);
    }
    contexts.add(serialized.itemContext.contextId);
  }
  assert.equal(contexts.size, 4);
  const mixed = inspect(
    "const a=$input.first().json;const b=$json;console.log(JSON.stringify({a,b}));",
  ).arguments[0];
  assert.equal(mixed.itemContext?.selector, "unknown");
  assert.equal(mixed.itemContext.parentContextRefs.length, 2);
  assert.deepEqual(mixed.guards, []);
});

test("C01 spread preserves exact positions and uncertain suffix origins", () => {
  for (const source of [
    "function f(a,b){console.log(b)} f(...['public',$json.body.password]);",
    "function f(a,b){console.log(b)} f(...$json.body.items,$json.body.password);",
    "function f(a,b,c){console.log(c)} f('x',...['y',$json.body.password]);",
  ])
    assert.equal(leaked(source), true, source);
  assert.equal(
    leaked(
      "function f(a,b){console.log(b)} f(...[$json.body.password,'public']);",
    ),
    false,
  );
  assert.equal(leaked("function f(a){console.log(a)} f(...[]);"), false);
});

test("L05 one Code node's exhausted budget cannot erase later log origins", () => {
  const noisy = Array.from(
    { length: 900 },
    (_, index) => `console.log($json.body.field${index});`,
  ).join("\n");
  const target =
    "const input=$input.first().json;if($json.body.flag){console.log(JSON.stringify(input,null,2));}";
  const code = (id, jsCode) => ({
    id,
    name: id,
    type: "n8n-nodes-base.code",
    typeVersion: 2,
    parameters: { jsCode },
  });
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
          code("Noise", noisy),
          code("Target", target),
        ],
        connections: {
          Input: {
            main: [
              [
                { node: "Noise", type: "main", index: 0 },
                { node: "Target", type: "main", index: 0 },
              ],
            ],
          },
        },
      }),
    ),
  );
  const noiseKey = context.nodeByName.get("Noise").key,
    targetKey = context.nodeByName.get("Target").key;
  const isolated = buildValueFlow(context).inspectCodeLogs(targetKey, target);
  const flow = buildValueFlow(context);
  const exhausted = flow.inspectCodeLogs(noiseKey, noisy);
  assert.ok(exhausted.diagnostics.includes("code_log_transfer_limit"));
  const after = flow.inspectCodeLogs(targetKey, target);
  assert.deepEqual(after, isolated);
  assert.equal(
    after.arguments.filter(
      (value) => value.transferExtent?.kind === "whole_origin",
    ).length,
    1,
  );
  assert.equal(after.arguments[0].itemContext.selector, "first");
  assert.equal(after.diagnostics.includes("flow_budget_exceeded"), false);
  assert.deepEqual(flow.inspectCodeLogs(targetKey, target), after);
  const reverse = buildValueFlow(context);
  assert.deepEqual(reverse.inspectCodeLogs(targetKey, target), isolated);
  reverse.inspectCodeLogs(noiseKey, noisy);
  assert.deepEqual(reverse.inspectCodeLogs(targetKey, target), isolated);
  // Changing a source string for the exhausted node must not mint a new budget.
  let exhaustedAgain;
  for (let index = 0; index < 32; index++) {
    exhaustedAgain = flow.inspectCodeLogs(
      noiseKey,
      `console.log(JSON.stringify($input.first().json)); // ${index}`,
    );
    if (exhaustedAgain.diagnostics.includes("flow_budget_exceeded")) break;
  }
  assert.ok(exhaustedAgain.diagnostics.includes("flow_budget_exceeded"));
  assert.ok(
    flow
      .inspectCodeLogs(
        noiseKey,
        "console.log(JSON.stringify($input.first().json)); // still exhausted",
      )
      .diagnostics.includes("flow_budget_exceeded"),
  );
});
test("C02 rest retains remaining argument indices and empty rest", () => {
  assert.equal(
    leaked(
      "function f(a,...rest){console.log(rest[1])} f('x','y',$json.body.password);",
    ),
    true,
  );
  assert.equal(
    leaked(
      "function f(a,...rest){console.log(rest[0])} f($json.body.password,'public');",
    ),
    false,
  );
  assert.equal(leaked("function f(...rest){console.log(rest)} f();"), false);
});
test("C03 heap aggregate tracks alias and nested writes without branch contamination", () => {
  for (const source of [
    "const o={};o.p=$json.body.password;console.log(o);",
    "const o=['public'];o[0]=$json.body.password;console.log(o);",
    "const o=[];o.push($json.body.password);console.log(o);",
    "const o={nested:{}};const a=o.nested;a.p=$json.body.password;console.log(JSON.stringify(o));",
    "const o={};if($json.body.flag){o.p=$json.body.password}else{o.p='public'}console.log(o);",
    "const o={};o[$json.body.key]=$json.body.password;console.log(o);",
    "const o={};const a=o;if($json.body.flag){o.p='x'}else{o.p='y'}a.p=$json.body.password;console.log(o);",
    "const o={};let a=o;if($json.body.flag){a={}}o.p=$json.body.password;console.log(a);",
  ])
    assert.equal(leaked(source), true, source);
  assert.equal(
    leaked("const o={p:$json.body.password};o.p='public';console.log(o);"),
    false,
  );
});
test("C04 for-of evaluates iterable effects with existing/destructured bindings", () => {
  assert.equal(
    leaked("let v;for(v of (console.log($json.body.password),[])){}"),
    true,
  );
  assert.equal(
    leaked("let v;for({v} of (console.log($json.body.password),[])){}"),
    true,
  );
  assert.equal(leaked("let v;for(v of (console.log('public'),[])){}"), false);
});
test("C05 catch receives possible intermediate values; finally logs preserve origin", () => {
  for (const source of [
    "let v='public';try{v=$json.body.password;throw 1}catch(e){console.log(v)}",
    "let v='public';try{v=$json.body.password;maybe();v='public'}catch(e){console.log(v)}",
    "let o={};try{o.p=$json.body.password;throw 1}catch(e){console.log(o)}",
    "let v='public';try{v=$json.body.password;throw 1}finally{console.log(v)}",
    "let v='public';try{(v=$json.body.password,maybe(),v='public')}catch(e){console.log(v)}",
    "try{throw $json.body.password}catch(e){console.log(e)}",
  ])
    assert.equal(leaked(source), true, source);
  assert.equal(
    leaked("try{throw 1}catch(e){const v='public';console.log(v)}"),
    false,
  );
  assert.equal(
    leaked(
      "try{return 'public'}finally{console.log('public')}console.log($json.body.password)",
    ),
    false,
  );
});
test("C06 accessed getters and assigned setters produce effects; definitions do not", () => {
  for (const source of [
    "const o={get p(){console.log($json.body.password);return 'public'}};o.p;",
    "const o={set p(value){console.log(value)}};o.p=$json.body.password;",
    "const o={p:$json.body.password,get q(){console.log(this.p)}};o.q;",
    "const o={get p(){return $json.body.password}};console.log(o.p);",
    "const o={get p(){return $json.body.password}};console.log(JSON.stringify(o));",
    "let o;if($json.body.flag){o={get p(){return $json.body.password}}}else{o={get p(){return 'public'}}}console.log(o.p);",
  ])
    assert.equal(leaked(source), true, source);
  assert.equal(
    leaked("const o={get p(){console.log($json.body.password)}};"),
    false,
  );
  assert.equal(
    leaked("const o={set p(value){console.log(value)}};o.p='public';"),
    false,
  );
});
test("D9 reached throws preserve only their explicit data dependencies", () => {
  assert.ok(
    inspect("throw new Error($json.body.password)").throws.some((value) =>
      value.sensitivityClasses.includes("secret_candidate"),
    ),
  );
  assert.equal(
    inspect("throw new Error('public')").throws.some((value) =>
      value.sensitivityClasses.includes("secret_candidate"),
    ),
    false,
  );
  assert.equal(
    inspect("function unused(){throw $json.body.password}").throws.length,
    0,
  );
  assert.ok(
    inspect(
      "const fail=(value)=>{throw value};fail($json.body.password)",
    ).throws.some((value) =>
      value.sensitivityClasses.includes("secret_candidate"),
    ),
  );
});
test("L05 cyclic heap and exhausted transfer budget retain earlier known sources", () => {
  assert.equal(
    leaked("const o={};o.self=o;o.p=$json.body.password;console.log(o);"),
    true,
  );
  const result = inspect(
    "console.log($json.body.password);" +
      "let x;".replace("let x;", "'public';").repeat(5000),
  );
  assert.ok(
    result.arguments.some((value) =>
      value.sensitivityClasses.includes("secret_candidate"),
    ),
  );
  assert.ok(result.diagnostics.some((code) => code.includes("limit")));
});
test("C06 unsupported dynamic accessor and recursive helper expose gaps", () => {
  assert.equal(
    leaked(
      "const o={get p(){return $json.body.password}};console.log(o[$json.body.key]);",
    ),
    true,
  );
  assert.equal(
    leaked(
      "const o={set p(value){console.log(value)}};o[$json.body.key]=$json.body.password;",
    ),
    true,
  );
  assert.ok(
    inspect(
      "const o={set p(value){console.log(value)}};o[$json.body.key]=$json.body.password;",
    ).diagnostics.includes("code_log_dynamic_accessor_unresolved"),
  );
  assert.ok(
    inspect("function f(x){f(x)} f($json.body.password);").diagnostics.includes(
      "code_log_call_unresolved",
    ),
  );
});
