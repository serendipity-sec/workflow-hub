import assert from "node:assert/strict";
import test from "node:test";
import { spawnSync } from "node:child_process";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";
import { analyzeExtendedSinks } from "../dist/rules/extended-sinks.js";

function inspect(jsCode, mode = "runOnceForEachItem") {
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
            parameters: { mode, jsCode },
          },
        ],
        connections: {
          Source: { main: [[{ node: "Code", type: "main", index: 0 }]] },
        },
      }),
    ),
  );
  const flow = buildValueFlow(context);
  const result = analyzeExtendedSinks(context, flow).find(
    (r) => r.ruleId === "N8N_EXTENDED_OUTPUT_DATA",
  );
  const codes = result.findings.flatMap((f) => f.evidence.map((e) => e.code));
  return { result, codes, flow, context };
}
const leaked = (source) =>
  inspect(source).codes.includes("secret_candidate_transferred");

test("Phase 0 direct, local alias and loop-carried logs retain sensitive origin", () => {
  for (const jsCode of [
    "console.log($json.body.password); return {json:$json};",
    "const p=$json.body.password; console.log(p); return {json:$json};",
    "let p=''; for(let i=0;i<2;i++){p=$json.body.password;} console.log(p); return {json:$json};",
  ])
    assert.equal(leaked(jsCode), true, jsCode);
});

test("Phase 0 local console and public constant do not create sensitive log transfers", () => {
  assert.equal(
    leaked(
      "const console={log:()=>{}};console.log($json.body.password);return {json:$json};",
    ),
    false,
  );
  assert.equal(leaked("console.log('completed');return {json:$json};"), false);
});

test("block bindings, overwrite and hoisted names respect lexical scope", () => {
  assert.equal(
    leaked("let p=$json.body.password; p='public'; console.log(p);"),
    false,
  );
  assert.equal(
    leaked("const p=$json.body.password; {const p='public';console.log(p);}"),
    false,
  );
  assert.equal(
    leaked(
      "const p=$json.body.password; {const p='public';console.log(p);} console.log(p);",
    ),
    true,
  );
  assert.equal(
    leaked("console.log($json.body.password); var console={log:()=>{}};"),
    false,
  );
  assert.equal(
    leaked("{ console.log($json.body.password); const console={log:()=>{}}; }"),
    false,
  );
});

test("branch alternatives and multi-step loop dependencies preserve possible secrets", () => {
  assert.equal(
    leaked(
      "let p='public';if($json.body.flag){p=$json.body.password;}console.log(p);",
    ),
    true,
  );
  assert.equal(
    leaked(
      "let a='',b='',c='';for(let i=0;i<5;i++){a=b;b=c;c=$json.body.password;}console.log(a);",
    ),
    true,
  );
});

test("console aliases and fixed computed members remain visible", () => {
  assert.equal(
    leaked("const c=console;const p=$json.body.password;c['log'](p);"),
    true,
  );
  assert.equal(
    leaked("const {log:emit}=console;emit($json.body.password);"),
    true,
  );
  assert.equal(leaked("globalThis.console.log($json.body.password);"), true);
});

test("function parameters and closures do not borrow a caller's shadowed console", () => {
  assert.equal(
    leaked(
      "function f(console){console.log($json.body.password);}f({log:()=>{}});",
    ),
    false,
  );
  assert.equal(
    leaked(
      "function f(){console.log($json.body.password);} {const console={log:()=>{}};f();}",
    ),
    true,
  );
  assert.equal(
    leaked("const p=$json.body.password;function f(){console.log(p);}f();"),
    true,
  );
  assert.equal(
    leaked("function f(p){var p;console.log(p);}f($json.body.password);"),
    true,
  );
});

test("conditional logger aliases and fall-through cannot discard a possible global log", () => {
  assert.equal(
    leaked(
      "let c={log:()=>{}};if($json.body.flag)c=console;c.log($json.body.password);",
    ),
    true,
  );
  assert.equal(
    leaked(
      "const c={log:console.log};if($json.body.flag)c.log=()=>{};c.log($json.body.password);",
    ),
    true,
  );
  assert.equal(
    leaked(
      "let p='';switch($json.body.flag){case 1:p=$json.body.password;case 2:console.log(p);break;}",
    ),
    true,
  );
});

test("recursive helpers are bounded without erasing earlier sensitive logs", () => {
  const { codes, result } = inspect(
    "console.log($json.body.password);function f(){g();}function g(){f();}f();",
  );
  assert.ok(codes.includes("secret_candidate_transferred"));
  assert.ok(
    result.diagnostics.some((d) => d.code === "code_log_call_unresolved"),
  );
});

test("conditional and logical expressions preserve callable and console alternatives", () => {
  for (const source of [
    "const c=$json.body.flag?console:console;c.log($json.body.password);",
    "const c=$json.body.flag&&console;c.log($json.body.password);",
    "function f(){console.log($json.body.password)}const x=$json.body.flag?f:f;x();",
    "const x=$json.body.flag?()=>{}:()=>console.log($json.body.password);x();",
    "function choose(){return ()=>console.log($json.body.password)}choose()();",
    "let x={};function f(){x=console;}f();x.log($json.body.password);",
    "let x={};for(let i=0;i<2;i++){x=console;}x.log($json.body.password);",
  ])
    assert.equal(leaked(source), true, source);
});

test("literal bracket reads of constructed objects keep selected sensitive fields", () => {
  assert.equal(
    leaked("console.log(({user:$json.body})['user']['password']);"),
    true,
  );
  assert.equal(
    leaked("const obj={user:$json.body};console.log(obj['user']['password']);"),
    true,
  );
});

test("constructed field names retain secret and personal hints across reads and destructuring", () => {
  for (const source of [
    "console.log(({password:$json.body.value}).password);",
    "const obj={password:$json.body.value};const {password:p}=obj;console.log(p);",
    "const obj={password:$json.body.value};console.log(obj['password']);",
  ])
    assert.equal(leaked(source), true, source);
  assert.ok(
    inspect("console.log(({email:$json.body.value}).email);").codes.includes(
      "personal_data_candidate_transferred",
    ),
  );
});

test("local logging helpers survive joins with the global console object", () => {
  assert.equal(
    leaked(
      "const c=$json.body.flag?{log:()=>console.log($json.body.password)}:console;c.log('public');",
    ),
    true,
  );
  assert.equal(
    leaked(
      "const c=$json.body.flag?console.log:console;c.log($json.body.password);",
    ),
    true,
  );
});

test("default parameters and destructuring defaults preserve callable metadata", () => {
  for (const source of [
    "function f(run=()=>console.log($json.body.password)){run();}f();",
    "const {emit=()=>console.log($json.body.password)}={};emit();",
    "const {logger=console}={};logger.log($json.body.password);",
  ])
    assert.equal(leaked(source), true, source);
});

test("computed assignment references retain key effects before the RHS", () => {
  assert.equal(
    leaked("const o={};o[console.log($json.body.password)]=1;"),
    true,
  );
  assert.equal(
    leaked("let p='';const o={};o[(p=$json.body.password)]=1;console.log(p);"),
    true,
  );
});

test("array destructuring preserves known calls and unresolved alternatives retain gaps", () => {
  assert.equal(
    leaked("const [f]=[()=>console.log($json.body.password)];f();"),
    true,
  );
  assert.equal(
    leaked(
      "const [hidden]=[()=>console.log($json.body.password)];const run=$json.body.flag?()=>{}:hidden;run();",
    ),
    true,
  );
  assert.equal(leaked("const [f]=[()=>console.log('public')];f();"), false);
  for (const source of [
    "const f=$json.body.flag?()=>{}:external;f();",
    "const f=$json.body.flag?console.log:external;f('public');",
    "const c=$json.body.flag?{log:external}:console;c.log('public');",
  ]) {
    const result = inspect(source).result;
    assert.ok(
      result.diagnostics.some((d) => d.code === "code_log_call_unresolved"),
      source,
    );
  }
});

test("default initializer effects preserve the no-default environment alternative", () => {
  assert.equal(
    leaked(
      "let p=$json.body.password;const {x=(p='public')}={x:1};console.log(p);",
    ),
    true,
  );
  assert.equal(
    leaked(
      "let p=$json.body.password;function f(x=(p='public')){}f(1);console.log(p);",
    ),
    true,
  );
});

test("compound references capture their key before RHS effects without replay", () => {
  assert.equal(
    leaked(
      "let p='';const o={};o[(p='public')]+=(p=$json.body.password);console.log(p);",
    ),
    true,
  );
});

test("fallback method calls do not replay receiver side effects after arguments", () => {
  assert.equal(
    leaked(
      "let p='';(p='public').concat(p=$json.body.password);console.log(p);",
    ),
    true,
  );
});

test("source-member shortcuts and computed destructuring retain nested log effects", () => {
  assert.equal(
    leaked("const x=$input.first(console.log($json.body.password)).json;"),
    true,
  );
  assert.equal(
    leaked("const {[console.log($json.body.password)]:x}={};"),
    true,
  );
});

test("block-level var destructuring writes the hoisted function binding", () => {
  assert.equal(leaked("{var {password:p}=$json.body;}console.log(p);"), true);
  assert.equal(
    leaked("{var {log:emit}=console;}emit($json.body.password);"),
    true,
  );
});

test("nested expression effects and conditional control dependencies retain earlier direct candidates", () => {
  for (const source of [
    "new Error(console.log($json.body.password));",
    "new Promise(resolve=>{console.log($json.body.password);resolve();});",
    "const o={[console.log($json.body.password)]:1};",
    "tag`${console.log($json.body.password)}`;",
    "outer:{console.log($json.body.password);}",
    "console.log($json.body.password?'yes':'no');",
  ])
    assert.equal(leaked(source), true, source);
});

test("shared nested object summaries stay bounded and retain aggregate sensitivity", () => {
  let source = "const v0=$json.body.password;";
  for (let i = 1; i <= 8; i++)
    source += `const v${i}={${Array.from({ length: 8 }, (_, k) => `k${k}:v${i - 1}`).join(",")}};`;
  source += "if($json.body.flag){}console.log(v8);";
  const child = spawnSync(
    process.execPath,
    ["--max-old-space-size=128", "--input-type=module", "-"],
    {
      input: `import {createContext} from './dist/workflow/static-context.js';
import {buildValueFlow} from './dist/workflow/value-flow.js';
import {analyzeExtendedSinks} from './dist/rules/extended-sinks.js';
const inspect=${inspect.toString()};
const {codes,result}=inspect(${JSON.stringify(source)});
console.log(JSON.stringify({codes,diagnostics:result.diagnostics.map(d=>d.code)}));`,
      cwd: new URL("..", import.meta.url),
      encoding: "utf8",
      timeout: 5000,
      windowsHide: true,
    },
  );
  assert.equal(child.error, undefined, child.error?.message);
  assert.equal(child.status, 0, child.stderr);
  const result = JSON.parse(child.stdout);
  assert.ok(result.codes.includes("secret_candidate_transferred"));
  assert.ok(result.diagnostics.includes("code_log_value_shape_limit"));
});

test("whole input aliases survive JSON serialization without executing code", () => {
  const { codes } = inspect(
    "const input=$input.first().json;console.log(JSON.stringify(input,null,2));throw new Error('DO_NOT_EXECUTE');",
    "runOnceForAllItems",
  );
  assert.ok(codes.includes("whole_object_transferred"));
  assert.ok(codes.includes("console_output_call_candidate"));
});

test("return excludes later console calls and catch bindings cannot impersonate the global", () => {
  assert.equal(
    leaked("return {json:$json};console.log($json.body.password);"),
    false,
  );
  assert.equal(
    leaked(
      "try{throw new Error();}catch(console){console.log($json.body.password);}",
    ),
    false,
  );
});

test("unresolved calls and source budgets keep explicit gaps", () => {
  const unknown = inspect(
    "const console=$json.logger;console.log($json.body.password);",
  ).result;
  assert.ok(
    unknown.diagnostics.some((d) => d.code === "code_log_call_unresolved"),
  );
  const tooLong = inspect(
    " ".repeat(65537) + "console.log($json.body.password);",
  ).result;
  assert.ok(
    tooLong.diagnostics.some((d) => d.code === "code_log_source_limit"),
  );
});

test("output rule version distinguishes changed log semantics from historical reports", () => {
  assert.equal(
    inspect("console.log('public');").result.profileVersion,
    "1.7.0",
  );
});
