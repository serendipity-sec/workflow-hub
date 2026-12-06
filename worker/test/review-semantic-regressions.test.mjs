import assert from "node:assert/strict";
import test from "node:test";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";
import { sqlQueryFacts } from "../dist/workflow/sql-semantics.js";
import { guardAppliesToIdentity } from "../dist/workflow/item-proofs.js";
import {
  planSubworkflows,
  buildSubworkflowFlows,
} from "../dist/assessment/assessment-subworkflows.js";
import { assessBytes } from "../dist/assessment/assessment-engine.js";
const node = (name, type, parameters = {}, typeVersion = 1) => ({
  id: name,
  name,
  type: `n8n-nodes-base.${type}`,
  typeVersion,
  parameters,
});
const edge = (name) => ({ node: name, type: "main", index: 0 });
const secret = (value) => value.sensitivityClasses.includes("secret_candidate");
function context(nodes, connections) {
  return createContext(Buffer.from(JSON.stringify({ nodes, connections })));
}
function code(source) {
  const c = context(
    [
      node("Input", "webhook", {}, 2.1),
      node("Code", "code", { jsCode: source }, 2),
    ],
    { Input: { main: [[edge("Code")]] } },
  );
  return buildValueFlow(c).inspectCodeLogs(
    c.nodeByName.get("Code").key,
    source,
  );
}
const leaks = (source) => code(source).arguments.some(secret);
const passwordOrigin = (value) =>
  value.origins.some(
    (origin) =>
      origin.kind === "webhook" && origin.fieldPath === "/body/password",
  );
const preservesPassword = (source) => {
  const inspected = code(source);
  assert.equal(
    inspected.arguments.some((value) => secret(value) && passwordOrigin(value)),
    true,
    source,
  );
  assert.equal(
    leaks(source.replaceAll("$json.body.password", "'safe'")),
    false,
    source,
  );
  assert.ok(inspected.arguments.length <= 128);
  return inspected;
};
const publics = (count) => Array(count).fill("'public'").join(",");
const params = (count) =>
  Array.from({ length: count }, (_, i) => `p${i}`).join(",");
test("R142 normal continuations restore allocations written only on throwing paths", () => {
  for (const body of [
    "if(flag){o.p=$json.body.password;throw 0}return 'public'",
    "if(flag){o.p=$json.body.password;throw 0}",
    "try{if(flag){o.p=$json.body.password;throw 0}}finally{}",
  ]) {
    const setup = `const flag=$json.body.flag;const o={p:'public'};function f(){${body}}`;
    assert.equal(leaks(setup + "f();console.log(o.p)"), false, body);
    preservesPassword(setup + "try{f()}catch(e){console.log(o.p)}");
  }
  assert.equal(
    leaks(
      "const flag=$json.body.flag;const o={p:'public',get toJSON(){if(flag){this.p=$json.body.password;throw 0}return undefined}};console.log(JSON.stringify(o))",
    ),
    false,
  );
  preservesPassword(
    "const flag=$json.body.flag;const o={p:$json.body.password};function f(){if(flag){o.p='public';throw 0}return 'public'}f();console.log(o.p)",
  );
  preservesPassword(
    "const flag=$json.body.flag;const o={p:'public'};function f(){if(flag)throw 0;o.p=$json.body.password}f();console.log(o.p)",
  );
  preservesPassword(
    "const o={p:'public'};async function f(){o.p=$json.body.password;throw 0}f();console.log(o.p)",
  );
});
test("R143 spread and rest consumers read current arrays before scalar extraction", () => {
  const consumers = [
    "console.log(...b)",
    "console.log([...b])",
    "const [...rest]=b;console.log(rest)",
    "for(const item of b){console.log(item)}",
    "function emit(...args){console.log(args)}emit(...b)",
    "console.log(...(clear(),b))",
  ];
  for (const consumer of consumers) {
    const setup =
      "const a=[$json.body.password];const b=a;function clear(){a[0]='public'}clear();";
    assert.equal(leaks(setup + consumer), false, consumer);
    preservesPassword(
      setup
        .replace("[$json.body.password]", "['public']")
        .replace("a[0]='public'", "a[0]=$json.body.password") + consumer,
    );
  }
  preservesPassword(
    "const a=[$json.body.password];function clear(){a[0]='public'}console.log(...a,clear())",
  );
  preservesPassword(
    "const a=[$json.body.password];function clear(){a[0]='public'}const b=[...a,clear()];console.log(b)",
  );
  assert.equal(
    leaks(
      "const a=[$json.body.password];function clear(){a[0]='public'}console.log(clear(),...a)",
    ),
    false,
  );
  preservesPassword(
    "const a=['public'];a[$json.body.key]=$json.body.password;function clear(){a[0]='public'}clear();console.log(...a)",
  );
});
test("R137 compound operands observe current heaps and retain read snapshots", () => {
  for (const source of [
    "const a=['public'];a[0]=$json.body.password;let out='';out+=a;console.log(out)",
    "let out=['public'];out[0]=$json.body.password;out+='';console.log(out)",
    "const a=['public'];let out=a;out+=(a[0]=$json.body.password,'');console.log(out)",
    "const a=['public'];a[0]=$json.body.password;const o={p:''};o.p+=a;console.log(o.p)",
  ])
    preservesPassword(source);
  assert.equal(
    leaks(
      "const a=[$json.body.password];a[0]='public';let out='';out+=a;console.log(out)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={p:'public'};let out=o.p;out+=(o.p=$json.body.password,'');console.log(out)",
    ),
    false,
  );
  const effects = preservesPassword(
    "const a=['public'];a[0]=$json.body.password;const o={get p(){console.log('get');return ''},set p(v){console.log(v)}};o[(console.log('key'),'p')]+=a",
  );
  assert.equal(effects.arguments.length, 3);
});
test("R138 serialization resolves partitioned toJSON alternatives", () => {
  for (const source of [
    "const s=$json.body.password;const o={toJSON(){return 'public'}};o[$json.body.key]=()=>s;console.log(JSON.stringify(o))",
    "const s=$json.body.password;const o={};o[$json.body.key]=()=>s;console.log(JSON.stringify(o))",
    "const s=$json.body.password;const o={toJSON(){throw 'public'}};o[$json.body.key]=()=>s;console.log(JSON.stringify(o))",
  ])
    preservesPassword(source);
  assert.equal(
    leaks(
      "const s=$json.body.password;const o={};o[$json.body.key]=()=>s;o.toJSON=()=> 'public';console.log(JSON.stringify(o))",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const s=$json.body.password;const o={toJSON(){return s}};o.toJSON=()=> 'public';console.log(JSON.stringify(o))",
    ),
    false,
  );
});
test("R139 serialization snapshots keys after toJSON lookup effects", () => {
  for (const source of [
    "const o={get toJSON(){this.p=$json.body.password;return undefined}};console.log(JSON.stringify(o))",
    "const o={child:{get toJSON(){this.p=$json.body.password;return undefined}}};console.log(JSON.stringify(o))",
    "const o={get toJSON(){this.p=$json.body.password;return 0}};console.log(JSON.stringify(o))",
  ])
    preservesPassword(source);
  assert.equal(
    leaks(
      "const o={p:$json.body.password,get toJSON(){this.p='public';return undefined}};console.log(JSON.stringify(o))",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={get toJSON(){this.p=$json.body.password;return ()=> 'public'}};console.log(JSON.stringify(o))",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={get a(){this.p=$json.body.password;return 'public'}};console.log(JSON.stringify(o))",
    ),
    false,
  );
  preservesPassword(
    "const flag=$json.body.flag;const o={p:$json.body.password,get toJSON(){if(flag)this.p='public';return undefined}};console.log(JSON.stringify(o))",
  );
  assert.equal(
    leaks(
      "const flag=$json.body.flag;const o={p:'public',get toJSON(){if(flag){this.p=$json.body.password;throw 0}this.p='public';return undefined}};console.log(JSON.stringify(o))",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={p:$json.body.password};function clear(){o.p='public'}clear();console.log(o.p)",
    ),
    false,
  );
});
test("R140 unresolved results retain ordinary callback throw dependencies", () => {
  for (const source of [
    "async function f(){return 'public'}const q=f().then(()=>{throw $json.body.password});try{await q}catch(e){console.log(e)}",
    "const q=external(()=>{throw $json.body.password});try{await q}catch(e){console.log(e)}",
    "const q=external(()=>{if($json.body.flag)throw $json.body.password;return 'public'});try{await q}catch(e){console.log(e)}",
    "async function f(){return 'public'}const q=f().then(()=>{throw $json.body.password}).then(v=>v);try{await q}catch(e){console.log(e)}",
  ])
    preservesPassword(source);
  assert.equal(
    leaks(
      "const s=$json.body.password;const q=external(()=>{try{throw s}catch(e){return 'public'}});try{await q}catch(e){console.log(e)}",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const q=external(()=> 'public');try{await q}catch(e){console.log(e)}",
    ),
    false,
  );
  preservesPassword(
    "function f(){throw $json.body.password}try{f()}catch(e){console.log(e)}",
  );
  preservesPassword(
    "try{external(()=>{throw $json.body.password})}catch(e){console.log(e)}",
  );
  preservesPassword(
    "const o={p:$json.body.password};external(()=>{o.p='public'});console.log(o.p)",
  );
});
test("R141 unresolved callback arity retains later optional and rest inputs", () => {
  for (const source of [
    "const s=$json.body.password;const q=external((_,v)=>v?s:'public');console.log(q)",
    "const s=$json.body.password;const q=external((_,v=false)=>v?s:'public');console.log(q)",
    "const s=$json.body.password;const q=external((_,v=s)=>v);console.log(q)",
    "const s=$json.body.password;const q=external((_,...rest)=>rest[1]?s:'public');console.log(q)",
    `const s=$json.body.password;const q=external((${params(129)})=>p128?s:'public');console.log(q)`,
  ])
    preservesPassword(source);
  assert.equal(
    leaks(
      "const s=$json.body.password;const q=external((_,v)=>'public');console.log(q)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const s=$json.body.password;function f(_,v){return v?s:'public'}console.log(f())",
    ),
    false,
  );
});
test("R132 catch defaults see their own sequential binding scope", () => {
  preservesPassword(
    "const s=$json.body.password;try{throw {a:s}}catch({a,b=a}){console.log(b)}",
  );
  preservesPassword(
    "const a='public';try{throw {a:$json.body.password}}catch({a,b=a}){console.log(b)}",
  );
  assert.equal(
    leaks(
      "const a=$json.body.password;try{throw {a:'public'}}catch({a,b=a}){console.log(b)}",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const a=$json.body.password;try{throw {}}catch({b=a,a='public'}){console.log(b)}",
    ),
    false,
  );
  preservesPassword(
    "const a=$json.body.password;try{try{throw {}}catch({a=null.x}){}}catch{}console.log(a)",
  );
  preservesPassword(
    "try{throw [$json.body.password]}catch([a,b=a]){console.log(b)}",
  );
  preservesPassword(
    "try{throw {n:{a:$json.body.password}}}catch({n:{a},b=a}){console.log(b)}",
  );
});
test("R133 nested toJSON receives its property or index key", () => {
  for (const container of [
    "{child:{toJSON(k){return k?s:'public'}}}",
    "[{toJSON(k){return k?s:'public'}}]",
  ])
    preservesPassword(
      `const s=$json.body.password;console.log(JSON.stringify(${container}))`,
    );
  assert.equal(
    leaks(
      "const s=$json.body.password;console.log(JSON.stringify({toJSON(k){return k?s:'public'}}))",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const s=$json.body.password;console.log(JSON.stringify({'':{toJSON(k){return k?s:'public'}}}))",
    ),
    false,
  );
  preservesPassword(
    "const s=$json.body.password;console.log(JSON.stringify({toJSON(){return {child:{toJSON(k){return k?s:'public'}}}}}))",
  );
});
test("R134 operand markers retain current heaps and scalar snapshots", () => {
  for (const expression of ["`${a}`", "''+a", "a+''"])
    preservesPassword(
      `const a=['public'];a[0]=$json.body.password;console.log(${expression})`,
    );
  assert.equal(
    leaks("const a=[$json.body.password];a[0]='public';console.log(`${a}`)"),
    false,
  );
  assert.equal(
    leaks(
      "const a=['public'];const v=`${a}`;a[0]=$json.body.password;console.log(v)",
    ),
    false,
  );
  preservesPassword(
    "const a=['public'];console.log(a+(a[0]=$json.body.password,''))",
  );
  assert.equal(
    leaks(
      "const a=['public'];console.log(`${a}${(a[0]=$json.body.password,'')}`)",
    ),
    false,
  );
});
test("R135 updates replace stale control proofs and preserve candidates", () => {
  for (const update of ["n++", "++n", "n--", "--n"])
    preservesPassword(
      `const s=$json.body.password;let n=0;${update};n&&console.log(s)`,
    );
  assert.equal(leaks("let n=1;n--;n&&console.log($json.body.password)"), false);
  preservesPassword("let n=$json.body.password;n++;console.log(n)");
  preservesPassword(
    "const o={n:0};o.n++;o.n&&console.log($json.body.password)",
  );
  assert.equal(
    leaks("const o={n:1};o.n--;o.n&&console.log($json.body.password)"),
    false,
  );
  assert.equal(
    leaks("let n=0;const before=n++;before&&console.log($json.body.password)"),
    false,
  );
  preservesPassword(
    "let n=0;const after=++n;after&&console.log($json.body.password)",
  );
  const once = code(
    "const o={get n(){console.log('get');return 0},set n(v){console.log('set')}};o[(console.log('key'),'n')]++",
  );
  assert.equal(once.arguments.length, 3);
  preservesPassword("const o={n:$json.body.password};console.log(o.n++)");
});
test("R136 unresolved call results retain evaluated callback dependencies", () => {
  preservesPassword(
    "async function f(){return 'public'}const p=f();const q=p.then(()=>$json.body.password);console.log(await q)",
  );
  preservesPassword("const q=external(()=>$json.body.password);console.log(q)");
  assert.equal(leaks("const q=external(()=>'public');console.log(q)"), false);
  preservesPassword(
    "const f=$json.body.flag?function(){}:external;console.log(f(()=>$json.body.password))",
  );
  preservesPassword(
    "const q=external(async()=>{throw $json.body.password});try{await q}catch(e){console.log(e)}",
  );
  preservesPassword(
    "const o={p:'public'};const q=external(()=>o);o.p=$json.body.password;console.log(q)",
  );
  assert.equal(
    leaks("console.log(JSON.stringify(()=>$json.body.password))"),
    false,
  );
});
test("R128 modeled callable placeholders preserve truthiness and defaults", () => {
  preservesPassword("const log=console.log;log&&log($json.body.password)");
  preservesPassword("const {log=()=>{}}=console;log($json.body.password)");
  preservesPassword(
    "let log=console.log;if($json.body.flag){}log&&log($json.body.password)",
  );
  preservesPassword(
    "const log=$json.body.flag?console.log:null;log&&log($json.body.password)",
  );
  for (const value of ["console.log", "console", "function(){}", "{}", "[]"])
    for (const operator of ["||", "??"])
      assert.equal(
        leaks(
          `const value=${value};value ${operator} console.log($json.body.password)`,
        ),
        false,
      );
  assert.equal(
    leaks("const {log=console.log}={log:()=>{}};log($json.body.password)"),
    false,
  );
  assert.equal(
    leaks(
      "const log=$json.body.flag?console.log:()=>{};log||console.log($json.body.password)",
    ),
    false,
  );
});
test("R129 dynamic getter choices preserve independent normal values", () => {
  for (const fields of [
    "get a(){throw 0},b:secret",
    "b:secret,get a(){throw 0}",
  ])
    preservesPassword(
      `const secret=$json.body.password;const o={${fields}};console.log(o[$json.body.key])`,
    );
  preservesPassword(
    "const o={get a(){null.x},get b(){return $json.body.password}};console.log(o[$json.body.key])",
  );
  preservesPassword(
    "const o={get a(){throw 0},get b(){return $json.body.password}};const {[ $json.body.key ]:v}=o;console.log(v)",
  );
  assert.equal(
    leaks(
      "const o={b:'public',get a(){this.b=$json.body.password;return 'public'}};console.log(o[$json.body.key])",
    ),
    false,
  );
});
test("R130 logical assignments preserve skip and write alternatives", () => {
  for (const [initial, operator] of [
    ["false", "&&="],
    ["true", "||="],
    ["'public'", "??="],
  ]) {
    preservesPassword(
      `let enabled=${initial};enabled ${operator} null.x;console.log($json.body.password)`,
    );
    assert.equal(
      leaks(
        `let enabled=${initial};enabled ${operator} console.log($json.body.password)`,
      ),
      false,
    );
  }
  for (const [initial, operator] of [
    ["true", "&&="],
    ["false", "||="],
    ["null", "??="],
  ])
    assert.equal(
      leaks(
        `try{let enabled=${initial};enabled ${operator} null.x;console.log($json.body.password)}catch{}`,
      ),
      false,
    );
  for (const operator of ["&&=", "||=", "??="])
    preservesPassword(
      `let enabled=$json.body.flag;enabled ${operator} null.x;console.log($json.body.password)`,
    );
  for (const [initial, operator] of [
    ["false", "&&="],
    ["true", "||="],
    ["'public'", "??="],
  ]) {
    const result = code(
      `const o={get p(){console.log('get');return ${initial}},set p(v){console.log($json.body.password)}};o[(console.log('key'),'p')] ${operator} console.log('rhs')`,
    );
    assert.equal(
      result.arguments.length,
      2,
      `${operator} evaluates key and getter once`,
    );
    assert.equal(result.arguments.some(secret), false);
  }
  for (const [initial, operator] of [
    ["true", "&&="],
    ["false", "||="],
    ["null", "??="],
  ]) {
    const result = code(
      `const o={get p(){console.log('get');return ${initial}},set p(v){console.log(v)}};o[(console.log('key'),'p')] ${operator} (console.log('rhs'),$json.body.password)`,
    );
    assert.equal(
      result.arguments.length,
      4,
      `${operator} evaluates key/getter/RHS/setter once`,
    );
    assert.ok(result.arguments.some((v) => secret(v) && passwordOrigin(v)));
    assert.equal(
      leaks(
        `const o={get p(){return ${initial}},set p(v){console.log($json.body.password)}};try{o.p ${operator} null.x}catch{}`,
      ),
      false,
    );
    preservesPassword(
      `const o={p:${initial}};o.p ${operator} $json.body.password;console.log(o.p)`,
    );
  }
  preservesPassword(
    "const o={p:$json.body.flag};o.p&&=null.x;console.log($json.body.password)",
  );
  assert.equal(
    leaks("const o={p:false};o[$json.body.key]&&='public';console.log(o.p)"),
    false,
  );
});
test("R131 async return adoption preserves returned rejection candidates", () => {
  for (const middle of [
    "return f()",
    "const value=f();return value",
    "return $json.body.flag?f():'public'",
  ])
    preservesPassword(
      `async function f(){throw $json.body.password}async function g(){${middle}}try{await g()}catch(e){console.log(e)}`,
    );
  assert.equal(
    leaks(
      "async function f(){throw 'public'}async function g(){return f()}try{await g()}catch(e){console.log(e)}",
    ),
    false,
  );
  preservesPassword(
    "async function f(){throw $json.body.password}async function g(){const v=f();return v}async function h(){return g()}const v=h();try{await v}catch(e){console.log(e)}",
  );
  preservesPassword(
    "async function f(){throw $json.body.password}async function g(){return $json.body.flag?'public':f()}try{await g()}catch(e){console.log(e)}",
  );
  assert.equal(
    leaks(
      "async function f(){return $json.body.password}async function g(){return f()}try{await g()}catch(e){console.log(e)}",
    ),
    false,
  );
});
test("R127 async rejections do not suppress subsequent synchronous log effects", () => {
  for (const prefix of [
    "async function f(){throw 0}f();",
    "async function f({p}){}f(null);",
    "async function f(){null.x}f();",
  ])
    preservesPassword(prefix + "console.log($json.body.password)");
  assert.equal(
    code("function f(){throw 0}f();console.log($json.body.password)").arguments
      .length,
    0,
  );
});
test("R127 evaluated async result and rejection candidates survive unresolved consumers", () => {
  for (const source of [
    "async function f(){throw $json.body.password}f().catch(e=>console.log(e))",
    "async function f(){return $json.body.password}const v=await f();console.log(v)",
    "const token=$json.body.password;async function f(){throw token}async function h(){try{await f()}catch(e){console.log(e)}}h()",
  ]) {
    const inspected = preservesPassword(source);
    assert.ok(
      inspected.diagnostics.includes("code_log_async_resumption_unresolved"),
    );
  }
});
test("R127 bounded async candidates retain late writes and rejection sources under Node256", () => {
  for (const scenario of ["late", "rejected", "public", "overwrite"]) {
    const child = spawnSync(
      process.execPath,
      [
        "--max-old-space-size=256",
        fileURLToPath(
          new URL(
            "../scripts/security-evaluation-20261202/review-r127-repro.mjs",
            import.meta.url,
          ),
        ),
        fileURLToPath(new URL("../dist", import.meta.url)),
        scenario,
        "129",
      ],
      { encoding: "utf8", timeout: 20000, windowsHide: true },
    );
    assert.equal(
      child.status,
      0,
      `${scenario}: ${child.error?.code ?? child.stderr}`,
    );
    const observed = JSON.parse(child.stdout);
    const risky = scenario === "late" || scenario === "rejected";
    assert.equal(observed.secret, risky, scenario);
    assert.equal(observed.passwordOrigin, risky, scenario);
    assert.ok(observed.arguments > 0);
  }
});
test("R123 write exclusions stay with their own spread partition", () => {
  preservesPassword(
    "const {p,...rest}={p:'public'};const o={[$json.body.key]:$json.body.password,...rest};console.log(o.p)",
  );
  const prefix =
    "const a={};a[$json.body.k1]='public';const b={};b[$json.body.k2]=$json.body.password;const {p,...rest}=b;const o={...a,...rest};";
  assert.equal(leaks(prefix + "console.log(o.p)"), false);
  preservesPassword(prefix + "console.log(o.q)");
  assert.equal(
    leaks(
      "const o={};o[$json.body.key]=$json.body.password;o.p='public';o[$json.body.other]='public';console.log(o.p)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const xs=[];xs[$json.body.index]=$json.body.password;xs[1]='public';const [head,...tail]=xs;console.log(tail[0])",
    ),
    false,
  );
  preservesPassword(
    "const xs=[];xs[$json.body.index]=$json.body.password;xs[1]='public';const [head,...tail]=xs;console.log(tail[1])",
  );
});
test("R124 unresolved call alternatives retain receiver and local argument effects", () => {
  preservesPassword(
    "const o={p:'public',mutate:$json.body.flag?function(){}:external};o.mutate($json.body.password);console.log(o.p)",
  );
  preservesPassword(
    "const o={p:'public'};external(o,$json.body.password);console.log(o.p)",
  );
  assert.equal(
    leaks(
      "const o={p:'public',mutate:$json.body.flag?function(){}:external};const f=o.mutate;f($json.body.password);console.log(o.p)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={p:'public',mutate:function(){}};o.mutate($json.body.password);console.log(o.p)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={p:'public',mutate:external};o.mutate($json.body.password);o.p='public';console.log(o.p)",
    ),
    true,
    "an unresolved method can install a secret non-writable property",
  );
  assert.equal(
    leaks(
      "const o={p:'public',mutate:function(v){this.p=v}};o.mutate($json.body.password);o.p='public';console.log(o.p)",
    ),
    false,
    "a modeled local method leaves the ordinary property writable",
  );
});
test("R125 nullish writes snapshot after RHS and compound reads snapshot before RHS", () => {
  for (const write of [
    "null.x='public'",
    "undefined.x='public'",
    "null.x+=(p='public')",
  ])
    preservesPassword(
      `let p='public';try{p=$json.body.password;${write};p='public'}finally{console.log(p)}`,
    );
  assert.equal(
    leaks(
      "let p='public';try{p=$json.body.password;null.x=(p='public')}finally{console.log(p)}",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={};let p='public';try{p=$json.body.password;o.x='public';p='public'}finally{console.log(p)}",
    ),
    false,
  );
});
test("R126 exceptions pass through nearest handlers, finalizers and invocation scope", () => {
  for (const body of [
    "try{p=$json.body.password;null.x;p='public'}catch(e){p='public'}",
    "try{p=$json.body.password;null.x}finally{p='public'}",
    "try{throw 0}catch(e){p=$json.body.password;null.x}finally{p='public'}",
    "function f(){try{p=$json.body.password;null.x}catch(e){p='public'}}f()",
    "function f(p){p=$json.body.password;null.x}f('public')",
  ])
    assert.equal(
      leaks(`let p='public';try{${body}}finally{console.log(p)}`),
      false,
      body,
    );
  for (const body of [
    "try{p=$json.body.password;null.x}catch(e){throw e}",
    "function f(){p=$json.body.password;null.x;p='public'}f()",
    "try{throw 0}catch(e){p=$json.body.password;null.x}",
  ])
    preservesPassword(`let p='public';try{${body}}finally{console.log(p)}`);
  assert.equal(
    leaks(
      "let p=$json.body.password;try{p='public';" +
        "'public';".repeat(70) +
        "null.x}finally{console.log(p)}",
    ),
    false,
  );
  preservesPassword(
    "let p='public';try{" +
      "'public';".repeat(70) +
      "p=$json.body.password;null.x}finally{console.log(p)}",
  );
});
test("R126 certain failures stop only the failing expression alternative", () => {
  for (const statement of [
    "null.x",
    "undefined.x",
    "const {x}=null",
    "const [x]=null",
    "[...null]",
    "Math.max(...null)",
    "for(const x of null){}",
    "function f(){null.x}f()",
    "function f({x}){}f(null)",
    "const {x=null.p}={}",
    "true&&null.x",
    "false||null.x",
    "null??null.x",
  ])
    assert.equal(
      leaks(`try{${statement};console.log($json.body.password)}catch{}`),
      false,
      statement,
    );
  for (const source of [
    "const v=$json.body.flag?null.x:$json.body.password;console.log(v)",
    "const v=$json.body.flag?$json.body.password:null.x;console.log(v)",
    "const v=$json.body.flag&&null.x;console.log($json.body.password)",
    "const v=$json.body.flag||null.x;console.log($json.body.password)",
    "const v=$json.body.flag??null.x;console.log($json.body.password)",
    "const {x=null.p}=$json;console.log($json.body.password)",
    "function f(x=null.p){console.log($json.body.password)}f($json.body.flag)",
    "const f=$json.body.flag?function(){null.x}:function(){return $json.body.password};console.log(f())",
    "const o=$json.body.flag?{get p(){null.x}}:{get p(){return $json.body.password}};console.log(o.p)",
    "let p='public';const o=$json.body.flag?{set x(v){null.x}}:{set x(v){p=$json.body.password}};o.x='public';console.log(p)",
    "const o=$json.body.flag?{toJSON(){null.x}}:{toJSON(){return $json.body.password}};console.log(JSON.stringify(o))",
    "external(()=>{null.x});console.log($json.body.password)",
  ])
    preservesPassword(source);
  assert.equal(leaks("null?.[console.log($json.body.password)].x"), false);
  assert.equal(leaks("null?.(console.log($json.body.password))"), false);
  preservesPassword(
    "true?$json.body.password:null.x;console.log($json.body.password)",
  );
  preservesPassword("false&&null.x;console.log($json.body.password)");
});
test("R119 deferred inputs retain finalized callee-local allocations", () => {
  preservesPassword(
    "function* g(x){yield x}function f(){const o={p:'public'};o.p=$json.body.password;return g(o)}const [v]=f();console.log(v)",
  );
  preservesPassword(
    "function* g(x){yield x}function f(){const o={child:{p:'public'}};o.child.p=$json.body.password;return g(o)}const [v]=f();console.log(v)",
  );
  preservesPassword(
    "function* g(x){yield x}function f(){const o={p:'public'};const value=g(o);o.p=$json.body.password;return value}const [v]=f();console.log(v)",
  );
  assert.equal(
    leaks(
      "function* g(x){yield x}function f(){const o={p:$json.body.password};o.p='public';return g(o)}const [v]=f();console.log(v)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "function* g(x){yield x}function f(){const o={p:$json.body.password};const value=g(o);o.p='public';return value}const [v]=f();console.log(v)",
    ),
    false,
  );
});
test("R120 unknown member calls update the receiver allocation through indirect aliases", () => {
  for (const receiver of ["o", "a.n", "a['n']"]) {
    preservesPassword(
      `const o={p:'public',mutate:external};const a={n:o};${receiver}.mutate($json.body.password);console.log(o.p)`,
    );
    assert.equal(
      leaks(
        `const o={p:'public',mutate:external};const a={n:o};${receiver}.mutate($json.body.password);o.p='public';console.log(o.p)`,
      ),
      true,
      "an unresolved method may change descriptors through the same alias",
    );
    assert.equal(
      leaks(
        `const o={p:'public',mutate:function(v){this.p=v}};const a={n:o};${receiver}.mutate($json.body.password);o.p='public';console.log(o.p)`,
      ),
      false,
      "modeled local mutation keeps the ordinary overwrite definite",
    );
  }
});
test("R121 property-read exceptions retain preceding state through handlerless finally", () => {
  for (const read of [
    "null.x",
    "undefined.x",
    "$json.body.maybe.p",
    "const {x}=null",
    "const [x]=null",
    "[...null]",
    "Math.max(...null)",
    "for(const x of null){}",
  ]) {
    preservesPassword(
      `let p='public';try{p=$json.body.password;${read};p='public'}finally{console.log(p)}`,
    );
  }
  for (const read of [
    "o.x",
    "null?.x",
    "undefined?.x",
    "'public'.length",
    "const {x}=o",
    "const {length}='public'",
    "const [x]=['public']",
    "[...['public']]",
  ]) {
    assert.equal(
      leaks(
        `const o={x:'public'};let p='public';try{p=$json.body.password;${read};p='public'}finally{console.log(p)}`,
      ),
      false,
      read,
    );
  }
});
test("R122 object rest excludes explicitly removed keys from unknown writes", () => {
  const prefix =
    "const o={};o[$json.body.key]=$json.body.password;const {p,...rest}=o;";
  assert.equal(leaks(prefix + "console.log(rest.p)"), false);
  preservesPassword(prefix + "console.log(rest.q)");
  preservesPassword(prefix + "console.log(rest)");
});
test("R118 deferred generator graphs retain live heaps without exceeding the 256 MiB heap", () => {
  for (const scenario of ["late", "known", "public", "overwrite"]) {
    const child = spawnSync(
      process.execPath,
      [
        "--max-old-space-size=256",
        fileURLToPath(
          new URL(
            "../scripts/security-evaluation-20261202/review-r118-repro.mjs",
            import.meta.url,
          ),
        ),
        fileURLToPath(new URL("../dist", import.meta.url)),
        scenario,
        "129",
      ],
      { encoding: "utf8", timeout: 20000, windowsHide: true },
    );
    assert.equal(
      child.status,
      0,
      `${scenario}: ${child.error?.code ?? child.stderr}`,
    );
    const observed = JSON.parse(child.stdout);
    const risky = scenario === "late" || scenario === "known";
    assert.equal(observed.secret, risky, scenario);
    assert.equal(observed.passwordOrigin, risky, scenario);
    assert.ok(observed.arguments > 0);
    assert.ok(
      observed.diagnostics.includes("code_log_generator_resumption_unresolved"),
    );
  }
});
test("R117 empty forks remain idempotent under the existing 256 MiB runtime heap", () => {
  for (const scenario of [
    "public",
    "scalar",
    "mutable",
    "overwrite",
    "generator",
    "deferred",
  ]) {
    const child = spawnSync(
      process.execPath,
      [
        "--max-old-space-size=256",
        fileURLToPath(
          new URL(
            "../scripts/security-evaluation-20261202/review-r117-repro.mjs",
            import.meta.url,
          ),
        ),
        fileURLToPath(new URL("../dist", import.meta.url)),
        "24",
        scenario,
      ],
      { encoding: "utf8", timeout: 20000, windowsHide: true },
    );
    assert.equal(
      child.status,
      0,
      `${scenario}: ${child.error?.code ?? child.stderr}`,
    );
    const observed = JSON.parse(child.stdout);
    const risky = !["public", "overwrite"].includes(scenario);
    assert.equal(observed.secret, risky, scenario);
    if (risky) assert.equal(observed.passwordOrigin, true, scenario);
    assert.ok(observed.arguments > 0);
  }
});
test("R117 bounded alternatives retain late sources and branch-specific writes", () => {
  for (const count of [127, 128, 129])
    preservesPassword(
      `let value={};${Array.from({ length: count }, (_, i) => `if($json.body.flag)value='public-${i}';`).join("")}if($json.body.flag)value=$json.body.password;console.log(value)`,
    );
  preservesPassword(
    "let value=$json.body.flag?{}:'public';if($json.body.flag){value.p=$json.body.password}else{value.p='public'}" +
      "if($json.body.flag){}".repeat(24) +
      "console.log(value)",
  );
  preservesPassword(
    "const value=$json.body.flag?{f(){console.log($json.body.password)}}:{f(){console.log('public')}};" +
      "if($json.body.flag){}".repeat(24) +
      "value.f()",
  );
  const mixed = code(
    "const value=$json.body.flag?{p:$json.body.password}:{p:$json.body.email};" +
      "if($json.body.flag){}".repeat(24) +
      "console.log(value.p)",
  );
  assert.ok(mixed.arguments.some((v) => secret(v) && passwordOrigin(v)));
  assert.ok(
    mixed.arguments.some(
      (v) =>
        v.sensitivityClasses.includes("pii_candidate") &&
        v.origins.some((o) => o.fieldPath === "/body/email"),
    ),
  );
});
test("R117 completion forks distinguish different heap revisions copied in the same epoch", () => {
  for (const body of [
    "if($json.body.flag){o.p='public';throw o}else{throw o}",
    "if($json.body.flag){throw o}else{o.p='public';throw o}",
  ])
    preservesPassword(
      `const o={p:$json.body.password};try{${body}}catch(e){console.log(e.p)}`,
    );
  assert.equal(
    leaks(
      "const o={p:$json.body.password};try{if($json.body.flag){o.p='public';throw o}else{o.p='public';throw o}}catch(e){console.log(e.p)}",
    ),
    false,
  );
});
test("R117 widened generator alternatives keep late heap mutations reachable", () => {
  const prefix = `function* g(...xs){yield xs}const o={p:'public'};let value=$json.body.flag?g(${publics(129)},o):{};`;
  preservesPassword(
    prefix + "o.p=$json.body.password;const [v]=value;console.log(v)",
  );
});
test("R111 property projections preserve replacement values and their aliases", () => {
  for (const read of [
    "console.log(o.p)",
    "const {p:v}=o;console.log(v)",
    "console.log(JSON.stringify(o.p))",
    "const a=[o.p];console.log(a)",
  ])
    preservesPassword(
      `const o={p:{x:'public'}};o[$json.body.key]=$json.body.password;${read}`,
    );
  for (const original of ["{p:{x:'public'}}", "{}"])
    preservesPassword(
      `const o=${original};const child={p:'public'};o[$json.body.key]=child;const v=o.p;child.p=$json.body.password;console.log(v)`,
    );
  preservesPassword(
    "const o={p:{x:'public'}};o[$json.body.key]=function(){console.log($json.body.password)};o.p()",
  );
  assert.equal(
    leaks(
      "const o={p:{x:'public'}};o[$json.body.key]=$json.body.password;o.p={x:'public'};console.log(o.p)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={p:{x:'public'}};o[$json.body.password]='public';console.log(o.p)",
    ),
    false,
  );
  preservesPassword(
    "const o={p:{x:'public'}};o.p='public';o[$json.body.key]=$json.body.password;console.log(o.p)",
  );
  preservesPassword(
    "const o={p:'public',mutate:external};o.mutate($json.body.password);console.log(o.p)",
  );
  preservesPassword(
    "const a={p:'public'},b={p:'public'};a[$json.body.key]=$json.body.password;const ref=$json.body.flag?a:b;ref.p='public';console.log(a.p)",
  );
  for (const copy of ["{...o}", "o"])
    assert.equal(
      leaks(
        `const o={p:{x:'public'}};o[$json.body.key]=$json.body.password;o.p={x:'public'};const copied=${copy};console.log(copied.p)`,
      ),
      false,
    );
});
test("R112 bounded for-of retains element references, repeated bindings and primitive snapshots", () => {
  for (const binding of ["const v", "let v", "var v", "v"])
    preservesPassword(
      `const o={p:'public'};${binding === "var v" ? "var v;" : "let v;"}for(${binding} of [o]){o.p=$json.body.password;console.log(v)}`,
    );
  preservesPassword(
    "const o={p:'public'};for(const {n:v} of [{n:o}]){o.p=$json.body.password;console.log(v)}",
  );
  preservesPassword(
    "const o={p:'public'};for(const v of [o]){v.p=$json.body.password}console.log(o.p)",
  );
  preservesPassword(
    "const o={p:'public'};const a=$json.body.flag?[o]:external;for(const v of a){o.p=$json.body.password;console.log(v)}",
  );
  preservesPassword(
    `const o={p:'public'};for(const v of [${publics(128)},o]){o.p=$json.body.password;console.log(v)}`,
  );
  assert.equal(
    leaks(
      "const o={p:'public'};for(const v of [o.p]){o.p=$json.body.password;console.log(v)}",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={p:'public'};for(let v of [o]){v={p:$json.body.password}}console.log(o.p)",
    ),
    false,
  );
});
test("R113 handlerless finalizers observe actual unresolved-call snapshots", () => {
  for (const body of [
    "p=$json.body.password;external();p='public'",
    "(p=$json.body.password,external(),p='public')",
    "p=$json.body.password;external(p);p='public'",
  ])
    preservesPassword(`let p='public';try{${body}}finally{console.log(p)}`);
  preservesPassword(
    "const o={p:'public'};try{o.p=$json.body.password;external();o.p='public'}finally{console.log(o)}",
  );
  preservesPassword(
    "let p='public';try{try{external()}finally{p=$json.body.password}}finally{console.log(p)}",
  );
  preservesPassword(
    "let p='public';function f(){p=$json.body.password;external();p='public'}try{f()}finally{console.log(p)}",
  );
  const overflow = preservesPassword(
    `let p='public';try{${"external();".repeat(65)}p=$json.body.password;external();p='public'}finally{console.log(p)}`,
  );
  assert.ok(overflow.diagnostics.includes("code_log_exception_state_limit"));
  assert.equal(
    leaks("let p=$json.body.password;try{p='public'}finally{console.log(p)}"),
    false,
  );
  assert.equal(
    leaks(
      "let p='public';try{p=$json.body.password;p='public';external()}finally{console.log(p)}",
    ),
    false,
  );
  assert.equal(
    leaks(
      "let p='public';try{p=$json.body.password;external();p='public'}finally{p='public';console.log(p)}",
    ),
    false,
  );
});
test("R114 escaped finalized objects retain origins alongside reached throw observations", () => {
  for (const source of [
    "const o={p:'public'};try{throw o}finally{o.p=$json.body.password}",
    "const o={n:{p:'public'}};try{throw o}finally{o.n.p=$json.body.password}",
    "function f(){const o={p:'public'};try{throw o}finally{o.p=$json.body.password}}f()",
    "const o={p:'public'};try{try{throw o}finally{o.p=$json.body.password}}catch(e){throw e}",
  ]) {
    const observed = code(source);
    assert.ok(
      observed.throws.some((v) => secret(v) && passwordOrigin(v)),
      source,
    );
    assert.equal(
      code(source.replaceAll("$json.body.password", "'public'")).throws.some(
        secret,
      ),
      false,
    );
    assert.ok(observed.throws.length <= 128);
  }
  assert.equal(
    code(
      "const o={p:'public'};try{throw o.p}finally{o.p=$json.body.password}",
    ).throws.some(secret),
    false,
  );
  assert.equal(
    code(
      "const o={p:'public'};try{try{throw o}finally{o.p=$json.body.password;return 'public'}}finally{}",
    ).throws.some(secret),
    false,
  );
  assert.ok(
    code("try{throw $json.body.password}finally{return 'public'}").throws.some(
      secret,
    ),
    "reached throw observation is intentionally retained",
  );
  const overflow = code(
    `const o={p:'public'};try{${"if($json.body.flag)throw 'public';".repeat(65)}throw o}finally{o.p=$json.body.password}`,
  );
  assert.ok(overflow.throws.some((v) => secret(v) && passwordOrigin(v)));
  assert.ok(overflow.throws.length <= 128);
  assert.ok(overflow.diagnostics.includes("code_throw_value_limit"));
});
test("R114 finalized custom error provenance reaches the assessment payload", async () => {
  for (const risky of [false, true]) {
    const jsCode = `const o={p:'public'};try{throw o}finally{o.p=${risky ? "$json.body.password" : "'public'"}}`;
    const document = {
      nodes: [
        node("Input", "webhook", {}, 2.1),
        node("Code", "code", { jsCode }, 2),
      ],
      connections: { Input: { main: [[edge("Code")]] } },
    };
    const report = await assessBytes(Buffer.from(JSON.stringify(document)), {
      collectTools: tools,
    });
    assert.notEqual(report.status, "error");
    const rule = report.files[0].extensionRules.find(
      (r) => r.ruleId === "N8N_EXECUTION_EFFECT_PATHS",
    );
    assert.ok(rule);
    assert.equal(
      rule.findings.some((f) =>
        f.evidence.some((e) => e.code === "secret_candidate_in_custom_error"),
      ),
      risky,
    );
    if (risky)
      assert.ok(
        rule.diagnostics.some(
          (d) => d.code === "error_catch_and_storage_scope_unverified",
        ),
      );
  }
});
test("R104 catches preserve thrown allocation identity across aliases and finalizers", () => {
  for (const source of [
    "const o={p:'public'};try{throw o}catch(e){e.p=$json.body.password}console.log(o.p)",
    "const o={n:{p:'public'}};try{throw o}catch({n}){n.p=$json.body.password}console.log(o.n.p)",
    "const o={p:'public'};function f(){throw o}try{f()}catch(e){e.p=$json.body.password}console.log(o.p)",
    "const o={p:'public'};try{try{throw o}catch(e){throw e}}catch(e){e.p=$json.body.password}console.log(o.p)",
    "const a={p:'public'},b={p:'public'};try{if($json.body.flag)throw a;throw b}catch(e){e.p=$json.body.password}console.log(a.p,b.p)",
  ])
    preservesPassword(source);
  assert.equal(
    leaks(
      "const o={p:'public'};try{throw o}catch(e){e={p:$json.body.password}}console.log(o.p)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={p:'public'};try{try{throw o}finally{throw {p:'public'}}}catch(e){e.p=$json.body.password}console.log(o.p)",
    ),
    false,
  );
  const result = preservesPassword(
    `const o={p:'public'};try{${Array.from({ length: 65 }, () => "if($json.body.flag)throw 'public';").join("")}throw o}catch(e){e.p=$json.body.password}console.log(o.p)`,
  );
  assert.ok(result.diagnostics.includes("code_log_abrupt_completion_limit"));
});
test("R105 computed destructuring reads current heaps in declarations, assignments and parameters", () => {
  for (const source of [
    "const o={p:'public'};const {[($json.body.flag?(o.p=$json.body.password):0,'p')]:v}=o;console.log(v)",
    "const o={p:'public'};let v;({[($json.body.flag?(o.p=$json.body.password):0,'p')]:v}=o);console.log(v)",
    "const o={p:'public'};function f({[($json.body.flag?(o.p=$json.body.password):0,'p')]:v}){console.log(v)}f(o)",
    "const o={get p(){return $json.body.password}};const {[$json.body.key]:v}=o;console.log(v)",
    "const o={get p(){console.log($json.body.password);return 'public'}};const {[$json.body.key]:v}=o",
    "const o={n:{p:'public'}};const {[($json.body.flag?(o.n.p=$json.body.password):0,'n')]:v,...rest}=o;console.log(v)",
  ])
    preservesPassword(source);
  assert.equal(
    leaks(
      "const o={p:'public'};const before=o.p;const {[($json.body.flag?(o.p=$json.body.password):0,'p')]:v}=o;console.log(before)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={p:$json.body.password};const {[($json.body.flag?(o.p='public'):(o.p='safe'),'p')]:v}=o;console.log(v)",
    ),
    false,
  );
  assert.equal(
    code(
      "const o={p:'public'};function key(){console.log('key');return 'p'}const {[key()]:v}=o;console.log(v)",
    ).arguments.length,
    2,
  );
});
test("R106 computed assignment names survive aggregate copies, branches and scalar key snapshots", () => {
  for (const output of [
    "o",
    "JSON.stringify(o)",
    "JSON.stringify({...o})",
    "JSON.stringify({n:o})",
  ])
    preservesPassword(
      `const o={};o[$json.body.password]='public';console.log(${output})`,
    );
  preservesPassword(
    "const o={};const a=o;if($json.body.flag)a[$json.body.password]='public';console.log(JSON.stringify(o))",
  );
  preservesPassword(
    "const o={};let key=$json.body.password;o[key]=(key='public');console.log(JSON.stringify(o))",
  );
  assert.equal(
    leaks(
      "const o={};let key=$json.body.password;key='public';o[key]='public';console.log(JSON.stringify(o))",
    ),
    false,
  );
  assert.equal(
    leaks("const o={};o['public']='public';console.log(JSON.stringify(o))"),
    false,
  );
  assert.equal(
    leaks(
      "const o={p:'public'};o[$json.body.password]='safe';console.log(o.p)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={p:'public'};if($json.body.flag)o[$json.body.password]='safe';console.log(o.p)",
    ),
    false,
  );
});
test("R107 current child candidates survive materialization depth and cycle cutoffs", () => {
  for (const depth of [31, 32, 33, 40]) {
    const prefix =
      "const leaf={p:'public'};let root=leaf;" + "root={n:root};".repeat(depth);
    const inspected = preservesPassword(
      prefix + "leaf.p=$json.body.password;console.log(root)",
    );
    if (depth === 32)
      assert.ok(inspected.diagnostics.includes("code_log_heap_depth_limit"));
    preservesPassword(
      prefix + "leaf.p=$json.body.password;console.log(JSON.stringify(root))",
    );
    assert.equal(
      leaks(
        prefix + "leaf.p=$json.body.password;leaf.p='public';console.log(root)",
      ),
      false,
    );
    if (depth > 32)
      assert.ok(inspected.diagnostics.includes("code_log_heap_refresh_limit"));
  }
  preservesPassword(
    "const leaf={p:'public'};const root={n:leaf};leaf.parent=root;leaf.p=$json.body.password;console.log(root)",
  );
  const wide =
    "const leaf={p:'public'};let root=leaf;" +
    "root={n:root};".repeat(32) +
    `leaf.p=$json.body.password;console.log({${Array.from({ length: 270 }, (_, i) => `p${i}:{n:root}`).join(",")}})`;
  const inspected = preservesPassword(wide);
  assert.ok(
    inspected.diagnostics.includes("code_log_candidate_metadata_widened"),
  );
  const prefix =
    "const leaf={p:'public'};let root=leaf;" + "root={n:root};".repeat(40);
  preservesPassword(
    prefix + "const x=$json.body.flag?root:$json.body.password;console.log(x)",
  );
  preservesPassword(
    prefix +
      "const x=$json.body.flag?root:{p:$json.body.password};console.log(x)",
  );
});
test("R104-R107 supported receiver matrix separates value and key provenance", () => {
  const bindings = [
    "const ref=o;",
    "const {n:ref}={n:o};",
    "let ref=o;try{throw o}catch(e){ref=e}",
    "function get(){try{throw o}catch(e){return e}}const ref=get();",
  ];
  const reads = [
    "console.log(o.p)",
    "const {p:v}=o;console.log(v)",
    "const {[('p')]:v}=o;console.log(v)",
    "console.log(JSON.stringify(o))",
  ];
  for (const binding of bindings) {
    for (const write of [
      "ref.p=$json.body.password;",
      "ref[($json.body.flag?'p':'p')]=$json.body.password;",
    ])
      for (const read of reads)
        preservesPassword(`const o={p:'public'};${binding}${write}${read}`);
    preservesPassword(
      `const o={p:'public'};${binding}ref[$json.body.password]='public';console.log(JSON.stringify(o))`,
    );
    for (const read of reads.slice(0, 3))
      assert.equal(
        leaks(
          `const o={p:'public'};${binding}ref[$json.body.password]='public';${read}`,
        ),
        false,
        binding + read,
      );
  }
});
test("R99 catch inputs use finalized throw heaps and exclude consumed throws", () => {
  preservesPassword(
    "const o={p:'public'};try{try{throw o}finally{o.p=$json.body.password}}catch(e){console.log(e.p)}",
  );
  preservesPassword(
    "const o={n:{p:'public'}};try{try{throw o}finally{if($json.body.flag)o.n.p=$json.body.password}}catch({n}){console.log(n)}",
  );
  preservesPassword(
    "function fail(){const o={p:'public'};try{throw o}finally{o.p=$json.body.password}}try{fail()}catch(e){console.log(e.p)}",
  );
  for (const source of [
    "const o={p:$json.body.password};try{try{throw o}finally{o.p='public'}}catch(e){console.log(e.p)}",
    "try{try{throw $json.body.password}catch(e){}throw 'public'}catch(e){console.log(e)}",
    "try{try{throw $json.body.password}finally{throw 'public'}}catch(e){console.log(e)}",
  ])
    assert.equal(leaks(source), false, source);
});
test("R99 catch summaries retain the last source at the existing throw cap", () => {
  for (const count of [63, 64, 65]) {
    const source = `const o={p:'public'};try{try{${Array.from({ length: count }, () => "if($json.body.flag)throw 'public';").join("")}throw o}finally{o.p=$json.body.password}}catch(e){console.log(e.p)}`;
    const inspected = preservesPassword(source);
    if (count >= 64)
      assert.ok(
        inspected.diagnostics.includes("code_log_abrupt_completion_limit"),
      );
  }
});
test("R100 computed reads refresh retained receivers after key effects", () => {
  for (const source of [
    "const o={p:'public'};const v=o[($json.body.flag?(o.p=$json.body.password):0,'p')];console.log(v)",
    "const o={n:{p:'public'}};const v=o.n[($json.body.flag?(o.n.p=$json.body.password):0,'p')];console.log(v)",
    "const o={p:'public'};const k={get p(){if($json.body.flag)o.p=$json.body.password;return 'p'}};console.log(o[k.p])",
  ])
    preservesPassword(source);
  assert.equal(
    leaks(
      "const o={p:'public'};const before=o.p;o[($json.body.flag?(o.p=$json.body.password):0,'p')];console.log(before)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={p:$json.body.password};console.log(o[($json.body.flag?(o.p='public'):(o.p='safe'),'p')])",
    ),
    false,
  );
  const once = code(
    "const o={p:'public'};function key(){console.log('key');return 'p'}console.log(o[key()])",
  );
  assert.equal(
    once.arguments.length,
    2,
    "computed key effects execute once in the static transfer",
  );
});
test("R101 unknown spread can replace getters and setters with data", () => {
  for (const descriptor of [
    "get p(){return 'public'}",
    "set p(v){}",
    "get p(){return 'public'},set p(v){}",
  ])
    preservesPassword(
      `const o={${descriptor},...{[$json.body.key]:$json.body.password}};console.log(o.p)`,
    );
  preservesPassword(
    "const o={get p(){return 'public'},...$json.body.password};console.log(o.p)",
  );
  for (const source of [
    "const o={...{[$json.body.key]:$json.body.password},get p(){return 'public'}};console.log(o.p)",
    "const o={get p(){return $json.body.password},...{p:'public'}};console.log(o.p)",
    "const o={get p(){return 'public'},...{q:$json.body.password}};console.log(o.p)",
  ])
    assert.equal(leaks(source), false, source);
});
test("R102 container collapse retains deferred generator inputs without running bodies", () => {
  for (const pattern of ["[v]", "[...v]"])
    for (const input of [
      "g($json.body.password)",
      "{nested:g($json.body.password)}",
    ]) {
      const inspected = preservesPassword(
        `function* g(x){yield x}for(const it of [${input}]){const ${pattern}=it;console.log(v)}`,
      );
      assert.ok(
        inspected.diagnostics.includes(
          "code_log_generator_resumption_unresolved",
        ),
      );
    }
  preservesPassword(
    "function* g(x){yield x}const o={p:'public'};const a=[g(o)];if($json.body.flag)o.p=$json.body.password;for(const it of a){const [v]=it;console.log(v)}",
  );
  assert.equal(
    code(
      "function* g(x){console.log($json.body.password);yield x}const a=[g('public')];",
    ).arguments.length,
    0,
  );
});
test("R102 generator candidates survive the unchanged summary frontier limit", () => {
  for (const suffix of [511, 512, 513]) {
    const inspected = preservesPassword(
      `function* g(x){yield x}console.log(${publics(128)},[g($json.body.password)],${publics(suffix)})`,
    );
    assert.ok(
      inspected.diagnostics.includes("code_log_candidate_metadata_widened"),
    );
  }
  const inspected = preservesPassword(
    `function* g(x){yield x}const it=g($json.body.password);const a={${Array.from({ length: 270 }, (_, i) => `k${i}:{n:{it}}`).join(",")}};for(const v of [a])console.log(v)`,
  );
  assert.ok(inspected.diagnostics.includes("code_log_heap_refresh_limit"));
});
test("R92 finally observes explicit throwing branch heaps", () => {
  preservesPassword(
    "let p='public';try{if($json.body.flag){p=$json.body.password;throw 'stop'}p='public'}finally{console.log(p)}",
  );
  assert.equal(
    leaks(
      "let p='public';try{if($json.body.flag){p=$json.body.password;throw 'stop'}p='public'}catch(e){p='public'}finally{console.log(p)}",
    ),
    false,
  );
});
test("R93 assignment receivers observe RHS heap joins", () => {
  preservesPassword(
    "const o={p:'public'};o.q=($json.body.flag?(o.p=$json.body.password):0,'public');console.log(o)",
  );
});
test("R94 computed object keys preserve prior and dynamic allocation references", () => {
  preservesPassword(
    "const o={p:'public'};const a={n:o,[$json.body.key]:0};o.p=$json.body.password;console.log(a)",
  );
  preservesPassword(
    "const o={p:'public'};const a={[$json.body.key]:o};o.p=$json.body.password;console.log(a)",
  );
});
test("R95 array element and rest patterns preserve unresolved generator candidates", () => {
  for (const pattern of ["[v]", "[...v]"]) {
    const inspected = preservesPassword(
      `function* g(x){yield x}const ${pattern}=g($json.body.password);console.log(v)`,
    );
    assert.ok(
      inspected.diagnostics.includes(
        "code_log_generator_resumption_unresolved",
      ),
    );
  }
});
test("R96 generator alternatives do not suppress ordinary method effects", () => {
  preservesPassword(
    "function* g(){}const o=$json.body.flag?g():{next(){console.log($json.body.password)}};o.next()",
  );
});
test("R92 abrupt completion kinds retain finally effects, catch clearing and overrides", () => {
  preservesPassword(
    "let p='public';function fail(){p=$json.body.password;throw 'stop'}try{fail();p='public'}finally{console.log(p)}",
  );
  assert.equal(
    leaks(
      "let p='public';function fail(){p=$json.body.password;throw 'stop'}try{fail();p='public'}catch(e){p='public'}finally{console.log(p)}",
    ),
    false,
  );
  for (const kind of ["break", "continue"])
    preservesPassword(
      `for(const x of ['public']){let p='public';try{if($json.body.flag){p=$json.body.password;${kind}}p='public'}finally{console.log(p)}}`,
    );
  preservesPassword(
    "let p='public';try{try{if($json.body.flag){p=$json.body.password;throw 'stop'}p='public'}finally{console.log(p)}}finally{console.log('public')}",
  );
  assert.equal(
    leaks(
      "let p='public';try{try{if($json.body.flag){p=$json.body.password;throw 'stop'}p='public'}finally{p='public'}}finally{console.log(p)}",
    ),
    false,
  );
  assert.equal(
    leaks(
      "function f(){try{if($json.body.flag)throw $json.body.password;return 'public'}finally{return 'public'}}console.log(f())",
    ),
    false,
  );
  preservesPassword(
    "try{if($json.body.flag)throw {p:$json.body.password}}catch(e){console.log(e.p)}finally{console.log('public')}",
  );
});
test("R92 throw completion overflow retains the last known source", () => {
  for (const count of [63, 64, 65]) {
    const source = `let p='public';try{${Array.from({ length: count }, () => "if($json.body.flag)throw 'public';").join("")}p=$json.body.password;throw 'stop'}finally{console.log(p)}`;
    const result = preservesPassword(source);
    if (count >= 64)
      assert.ok(
        result.diagnostics.includes("code_log_abrupt_completion_limit"),
      );
  }
});
test("R93 RHS/key effects refresh receiver aliases without changing primitive read snapshots", () => {
  preservesPassword(
    "const o={n:{p:'public'}};const a=o.n;a.q=($json.body.flag?(o.n.p=$json.body.password):0,'public');console.log(o)",
  );
  preservesPassword(
    "const o={p:'public',q:'public'};o.q+=($json.body.flag?(o.p=$json.body.password):0,'public');console.log(o)",
  );
  preservesPassword(
    "const o={p:'public'};o[($json.body.flag?(o.p=$json.body.password):0,'q')]='public';console.log(o)",
  );
  assert.equal(
    leaks(
      "const o={p:$json.body.password};o.q=($json.body.flag?(o.p='public'):(o.p='safe'),'public');console.log(o)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={p:'public'};const before=o.p;o.q=($json.body.flag?(o.p=$json.body.password):0,'public');console.log(before)",
    ),
    false,
  );
});
test("R94 computed-key and spread containers retain references and public overwrite precision", () => {
  preservesPassword(
    "const o={get p(){return 'public'},[$json.body.key]:$json.body.password};console.log(o.p)",
  );
  assert.equal(
    leaks(
      "const o={[$json.body.key]:$json.body.password,get p(){return 'public'}};console.log(o.p)",
    ),
    false,
  );
  preservesPassword("const a={[$json.body.password]:'public'};console.log(a)");
  preservesPassword(
    "const o={p:'public'};const a={...{[$json.body.key]:o}};o.p=$json.body.password;console.log(a)",
  );
  const source =
    "const o={p:'public'};const a={n:o,[$json.body.key]:0};a.self=a;o.p=$json.body.password;console.log(a)";
  const result = preservesPassword(source);
  assert.ok(
    result.diagnostics.includes("code_log_dynamic_literal_key_unresolved"),
  );
  assert.equal(
    leaks(
      "const o={p:$json.body.password};const a={n:o,[$json.body.key]:0};o.p='public';console.log(a)",
    ),
    false,
  );
});
test("R95/R96 iterator consumers keep generator and ordinary alternatives separate", () => {
  preservesPassword(
    "function* g(x){yield x}let v;[v]=g($json.body.password);console.log(v)",
  );
  preservesPassword(
    "function* g(x){yield x}function f([v]){console.log(v)}f(g($json.body.password))",
  );
  preservesPassword(
    "function* g(){}const [v]=$json.body.flag?g():[$json.body.password];console.log(v)",
  );
  for (const method of ["next", "return", "throw"])
    preservesPassword(
      `function* g(){}const o=$json.body.flag?g():{${method}(){console.log($json.body.password)}};const call=o.${method};call()`,
    );
  assert.equal(
    leaks(
      "function* g(){console.log($json.body.password)}const o=$json.body.flag?g():{next(){return 'public'}};o.next();console.log('public')",
    ),
    false,
  );
});
test("R84 temporary containers refresh descendant allocations", () => {
  preservesPassword(
    "let o={p:'public'};console.log({n:o},$json.body.flag?(o.p=$json.body.password,o=null):(o=null))",
  );
  preservesPassword(
    "function f(){const o={p:'public'};try{return {n:o}}finally{o.p=$json.body.password}}console.log(f())",
  );
});
test("R85 completed branch returns retain their own heaps", () => {
  preservesPassword(
    "function f(){const o={p:$json.body.password};if($json.body.flag)return o;o.p='public';return o}console.log(f())",
  );
  assert.equal(
    leaks(
      "function f(){const o={p:$json.body.password};try{if($json.body.flag)return o;o.p='public';return o}finally{o.p='safe'}}console.log(f())",
    ),
    false,
  );
});
test("R86 setter-only and absent alternatives preserve feasible ordinary writes", () => {
  preservesPassword(
    "const o=$json.body.flag?{set p(v){}}:{};o[$json.body.key]=$json.body.password;console.log(o.p)",
  );
  assert.equal(
    leaks(
      "const o={set p(v){}};o[$json.body.key]=$json.body.password;console.log(o.p)",
    ),
    false,
  );
});
test("R90 generator creation defers its body and reports unsupported resumption", () => {
  const dormant = code(
    "function* f(){console.log($json.body.password)}f();console.log('public')",
  );
  assert.equal(dormant.arguments.some(secret), false);
  preservesPassword("function f(){console.log($json.body.password)}f()");
  const resumed = preservesPassword(
    "function* f(x){yield x}const iterator=f($json.body.password);console.log(iterator.next().value)",
  );
  assert.ok(
    resumed.diagnostics.includes("code_log_generator_resumption_unresolved"),
  );
});
test("R84 nested wrappers, aliases, cycles and refresh bounds preserve known facts", () => {
  for (const wrapper of ["{a:{b:o}}", "[{n:o}]", "{x:o,y:o}"])
    preservesPassword(
      `let o={p:'public'};console.log(${wrapper},$json.body.flag?(o.p=$json.body.password,o=null):(o=null))`,
    );
  preservesPassword(
    "let o={p:'public'};const wrapper={n:o};wrapper.self=wrapper;console.log(wrapper,$json.body.flag?(o.p=$json.body.password,o=null):(o=null))",
  );
  assert.equal(
    leaks(
      "let o={p:$json.body.password};console.log({n:o},$json.body.flag?(o.p='public',o=null):(o.p='safe',o=null))",
    ),
    false,
  );
  const large = `let o={p:'public'};console.log({${Array.from({ length: 270 }, (_, i) => `k${i}:{a:{b:o}}`).join(",")}},$json.body.flag?(o.p=$json.body.password,o=null):(o=null))`;
  const result = preservesPassword(large);
  assert.ok(result.diagnostics.includes("code_log_heap_refresh_limit"));
});
test("R85 completion snapshots retain bounded overflow and isolate continuing paths", () => {
  for (const count of [63, 64, 65]) {
    const source = `function f(){${Array.from({ length: count }, () => "if($json.body.flag)return {p:'public'};").join("")}return {p:$json.body.password}}console.log(f())`;
    const result = preservesPassword(source);
    if (count >= 64)
      assert.ok(
        result.diagnostics.includes("code_log_return_completion_limit"),
      );
  }
  preservesPassword(
    "function f(){const o={p:$json.body.password};try{if($json.body.flag)return {n:o};o.p='public';return {n:o}}finally{if($json.body.flag)o.p='safe'}}console.log(f())",
  );
  assert.equal(
    leaks(
      "function f(){const o={p:'public'};if($json.body.flag)return o;throw 'public'}console.log(f())",
    ),
    false,
  );
  assert.equal(
    leaks(
      "function f(){const o={p:$json.body.password};try{if($json.body.flag)return o;o.p='public';return o}finally{throw 'public'}}console.log(f())",
    ),
    false,
  );
  preservesPassword(
    "function f(){const o={p:'public'};try{if($json.body.flag)return o;return o}finally{if($json.body.flag)o.p=$json.body.password;else throw 'public'}}console.log(f())",
  );
});
test("R85 finalizers use enclosing lexical scope rather than exited return-block locals", () => {
  assert.equal(
    leaks(
      "function f(){const x='public';try{const x=$json.body.password;return 'done'}finally{console.log(x)}}f()",
    ),
    false,
  );
  preservesPassword(
    "function f(){const x=$json.body.password;try{const x='public';return 'done'}finally{console.log(x)}}f()",
  );
});
test("R90 parameter defaults execute at creation, while deferred bodies and resumption remain distinct", () => {
  preservesPassword(
    "function* f(x=console.log($json.body.password)){console.log('body')}f()",
  );
  assert.equal(
    leaks(
      "function* f(x='public'){console.log($json.body.password)}f();console.log('public')",
    ),
    false,
  );
  preservesPassword(
    "const captured=$json.body.password;function* f(){yield captured}console.log(f().next().value)",
  );
  preservesPassword(
    "function* f(x){yield x}console.log(...f($json.body.password))",
  );
  preservesPassword(
    "function* f(x){yield x}for(const value of f($json.body.password)){console.log(value)}",
  );
  preservesPassword(
    "function* f(x=$json.body.password){yield x}console.log(f().next().value)",
  );
  preservesPassword(
    "function* f(x){yield x}const xs=[...f($json.body.password)];console.log(xs[0])",
  );
  preservesPassword(
    "let captured='public';function* f(){yield captured}const it=f();captured=$json.body.password;console.log(...it)",
  );
  preservesPassword(
    "let captured='public';function* f(){yield captured}const it=f();captured=$json.body.password;for(const x of it)console.log(x)",
  );
});
test("R75 allocation joins retain unchanged branch state and exact overwrite controls", () => {
  preservesPassword(
    "const o={p:$json.body.password};if($json.body.flag)o.p='public';console.log(o)",
  );
  preservesPassword(
    "const o={n:{p:$json.body.password}};if($json.body.flag)o.n.p='public';console.log(o.n)",
  );
  assert.equal(
    leaks(
      "const o={p:$json.body.password};if($json.body.flag)o.p='public';else o.p='safe';console.log(o)",
    ),
    false,
  );
});
test("R76 original allocation references refresh before argument suffix collapse", () => {
  for (const n of [127, 128, 129])
    preservesPassword(
      `let o={p:'public'};console.log(${publics(n)},o,$json.body.flag?(o.p=$json.body.password,o=null):(o=null))`,
    );
  assert.equal(
    leaks(
      `let o={p:$json.body.password};console.log(${publics(128)},o,$json.body.flag?(o.p='public',o=null):(o.p='safe',o=null))`,
    ),
    false,
  );
});
test("R77 getter/data alternatives include only feasible ordinary unknown writes", () => {
  preservesPassword(
    "const o=$json.body.flag?{get p(){return 'public'}}:{p:'public'};o[$json.body.key]=$json.body.password;console.log(o.p)",
  );
  preservesPassword(
    "const o=$json.body.flag?{get p(){return 'public'}}:{p:'public'};o[$json.body.key]=undefined;const{p=$json.body.password}=o;console.log(p)",
  );
  assert.equal(
    leaks(
      "const o={get p(){return 'public'}};o[$json.body.key]=$json.body.password;console.log(o.p)",
    ),
    false,
  );
});
test("R78 returned object identities observe finalizer writes while primitive snapshots do not", () => {
  preservesPassword(
    "function f(){const o={p:'public'};try{return o}finally{o.p=$json.body.password}}console.log(f())",
  );
  assert.equal(
    leaks(
      "function f(){const o={p:'public'};try{return o.p}finally{o.p=$json.body.password}}console.log(f())",
    ),
    false,
  );
  assert.equal(
    leaks(
      "function f(){const o={p:$json.body.password};try{return o}finally{o.p='public'}}console.log(f())",
    ),
    false,
  );
});
test("R79 abrupt finally completions replace pending return values", () => {
  assert.equal(
    leaks(
      "function f(){try{return $json.body.password}finally{return 'public'}}console.log(f())",
    ),
    false,
  );
  assert.equal(
    leaks(
      "function f(){try{return $json.body.password}finally{throw 'public'}}console.log(f())",
    ),
    false,
  );
  preservesPassword(
    "function f(){try{return 'public'}finally{return $json.body.password}}console.log(f())",
  );
  preservesPassword(
    "function f(){try{return $json.body.password}finally{if($json.body.flag)return 'public'}}console.log(f())",
  );
});
test("R75/R76 fork-state and suffix invariants cover aliases, uncertain spread and overwrite", () => {
  preservesPassword(
    "let o={p:$json.body.password};const alias=o;if($json.body.flag){o.p='public';o=null}else{o=null}console.log(alias)",
  );
  for (const n of [0, 127, 128, 129]) {
    const prefix = n ? publics(n) + "," : "";
    preservesPassword(
      `let o={p:'public'};const xs=$json.body.flag?[o]:[];console.log(${prefix}...xs,$json.body.flag?(o.p=$json.body.password,o=null):(o=null))`,
    );
  }
  assert.equal(
    leaks(
      "let o={p:$json.body.password};const alias=o;if($json.body.flag){o.p='public';o=null}else{o.p='safe';o=null}console.log(alias)",
    ),
    false,
  );
});
test("R77 descriptor alternatives retain absent/data writes without inventing getter-only writes", () => {
  preservesPassword(
    "const o=$json.body.flag?{get p(){return 'public'}}:{};o[$json.body.key]=$json.body.password;console.log(o.p)",
  );
  preservesPassword(
    "const o=$json.body.flag?{get p(){return 'public'}}:{set p(v){console.log(v)}};o[$json.body.key]=$json.body.password;console.log(o.p)",
  );
  assert.equal(
    leaks(
      "const o={get p(){return 'public'}};o[$json.body.key]=undefined;const{p=$json.body.password}=o;console.log(p)",
    ),
    false,
  );
});
test("R78/R79 nested finally respects object identity and completion replacement", () => {
  preservesPassword(
    "function f(){const o={n:{p:'public'}};try{return o}finally{o.n.p=$json.body.password}}console.log(f())",
  );
  preservesPassword(
    "function f(){const o={p:'public'};try{return o}finally{if($json.body.flag)o.p=$json.body.password}}console.log(f())",
  );
  assert.equal(
    leaks(
      "function f(){try{try{return $json.body.password}finally{return 'first'}}finally{return 'last'}}console.log(f())",
    ),
    false,
  );
  assert.equal(
    leaks(
      "function f(){try{return $json.body.password}finally{if($json.body.flag)return 'public';else throw 'public'}}console.log(f())",
    ),
    false,
  );
  preservesPassword(
    "function f(){if($json.body.flag)return $json.body.password;try{return 'public'}finally{return 'safe'}}console.log(f())",
  );
});
test("R69 uncertain tail preserves preexisting overflow positions", () => {
  for (const n of [127, 128, 129])
    preservesPassword(
      `const a=$json.body.flag?[]:['public'];console.log(${publics(n)},$json.body.password,...a)`,
    );
});
test("R70 pending references refresh from allocation state after all bindings disappear", () => {
  preservesPassword(
    "let o={p:'public'};console.log(o,$json.body.flag?(o.p=$json.body.password,o=null):(o=null))",
  );
  assert.equal(
    leaks(
      "let o={p:'public'};console.log(o,$json.body.flag?(o.p=$json.body.password,o.p='public',o=null):(o=null))",
    ),
    false,
  );
});
test("R71 reachable implicit return participates in defaults", () => {
  preservesPassword(
    "function f(){if($json.body.flag)return 'public'}const[x=$json.body.password]=[f()];console.log(x)",
  );
  assert.equal(
    leaks(
      "function f(){if($json.body.flag)return 'public';else return 'safe'}const[x=$json.body.password]=[f()];console.log(x)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "function f(){if($json.body.flag)return 'public';else throw 'public'}const[x=$json.body.password]=[f()];console.log(x)",
    ),
    false,
  );
});
test("R72 setter-only descriptor reads undefined independently of descriptor absence", () => {
  preservesPassword(
    "const o=$json.body.flag?{get p(){return 'public'}}:{set p(v){}};const {p=$json.body.password}=o;console.log(p)",
  );
  preservesPassword(
    "const o={set p(v){}};const {p=$json.body.password}=o;console.log(p)",
  );
  assert.equal(
    leaks(
      "const o=$json.body.flag?{get p(){return 'public'}}:{get p(){return 'safe'},set p(v){}};const {p=$json.body.password}=o;console.log(p)",
    ),
    false,
  );
});
test("R73 unknown writes widen selected-property definedness", () => {
  preservesPassword(
    "const a=['public'];a[$json.body.index]=undefined;const [x=$json.body.password]=a;console.log(x)",
  );
  preservesPassword(
    "const a={p:'public'};a[$json.body.key]=undefined;const {p=$json.body.password}=a;console.log(p)",
  );
  assert.equal(
    leaks(
      "const a=['public'];a[$json.body.index]='safe';const[x=$json.body.password]=a;console.log(x)",
    ),
    false,
  );
});
test("R74 accessor alternatives retain effects beyond eight under the common work budget", () => {
  for (const n of [8, 9, 12]) {
    const choices = Array.from(
      { length: n },
      (_, i) =>
        `{get p(){${i === n - 1 ? "console.log($json.body.password);" : ""}return 'public'}}`,
    ).join(" : $json.body.flag ? ");
    preservesPassword(
      `const o=$json.body.flag?${choices}:{get p(){return 'public'}};o.p`,
    );
    const setters = Array.from(
      { length: n },
      (_, i) => `{set p(v){${i === n - 1 ? "console.log(v);" : ""}}}`,
    ).join(" : $json.body.flag ? ");
    preservesPassword(
      `const o=$json.body.flag?${setters}:{set p(v){}};o.p=$json.body.password`,
    );
  }
});
test("R56 uncertain spread reaches fixed parameters beyond the tracked prefix", () => {
  for (const n of [129, 130])
    preservesPassword(
      `const a=[];a[128]=$json.body.password;function emit(${params(n)}){console.log(p${n - 1})}emit(...a)`,
    );
});
test("R57 rest forwards uncertain suffix cardinality through nested calls", () => {
  preservesPassword(
    `function emit(x){console.log(x)}function outer(${params(128)},...xs){emit(...xs,$json.body.password)}outer(${publics(128)},...($json.body.flag?[]:['public']))`,
  );
});
test("R58 candidate summaries retain all seeds at the heap traversal limit", () => {
  const widened = preservesPassword(
    `const value={n:{p:'public'}};value.n.p=$json.body.password;console.log(${publics(128)},value,${publics(512)})`,
  );
  assert.equal(
    widened.diagnostics.includes("code_log_candidate_metadata_widened"),
    true,
  );
  const precise = code(
    "const unused=$json.body.password;console.log('public')",
  );
  assert.equal(precise.arguments.some(secret), false);
  assert.equal(
    precise.diagnostics.includes("code_log_candidate_metadata_widened"),
    false,
  );
  for (const suffix of [511, 512, 513])
    preservesPassword(
      `console.log(${publics(128)},$json.body.password,${publics(suffix)})`,
    );
});
test("R59 allocation writeback survives final parameter rebinding", () => {
  for (const body of [
    "x.p=$json.body.password;x.p='public';x=null",
    "if($json.body.flag){x.p=$json.body.password}x.p='public';x=null",
    "x.n.p=$json.body.password;x.n.p='public';x=null",
  ]) {
    const nested = body.includes("x.n.");
    assert.equal(
      leaks(
        `function change(x){${body}}{const o=${nested ? "{n:{p:'public'}}" : "{p:'public'}"};change(o);console.log(o.${nested ? "n." : ""}p)}`,
      ),
      false,
      body,
    );
  }
  preservesPassword(
    "function change(x){if($json.body.flag){x.p=$json.body.password;x=null}else{x.p='public';x=null}}{const o={p:'public'};change(o);console.log(o.p)}",
  );
  for (const body of [
    "if($json.body.flag){x.p=$json.body.password}x=null",
    "if($json.body.flag){x.n.p=$json.body.password}x=null",
  ]) {
    const nested = body.includes("x.n.");
    preservesPassword(
      `function change(x){${body}}{const o=${nested ? "{n:{p:'public'}}" : "{p:'public'}"};change(o);console.log(o.${nested ? "n." : ""}p)}`,
    );
  }
});
test("R60 literals retain refreshed references and primitive snapshots", () => {
  for (const pair of [
    ["[o,change()]", "a[0].p"],
    ["{first:o,second:change()}", "a.first.p"],
  ])
    preservesPassword(
      `const o={p:'public'};function change(){o.p=$json.body.password}const a=${pair[0]};console.log(${pair[1]})`,
    );
  assert.equal(
    leaks(
      "const o={p:'public'};function change(){o.p=$json.body.password}const a=[o.p,change()];console.log(a[0])",
    ),
    false,
  );
});
test("R61 accessor absence preserves ordinary serialization alternatives", () => {
  preservesPassword(
    "const o=$json.body.flag?{get toJSON(){return function(){return 'public'}}}:{p:$json.body.password};console.log(JSON.stringify(o))",
  );
});
test("R62 truncated function alternatives preserve unresolved argument dependencies", () => {
  const alternatives =
    Array.from(
      { length: 8 },
      () => "$json.body.flag?function(x){return 'public'}:",
    ).join("") + "function(x){return x}";
  preservesPassword(
    `const f=${alternatives};console.log(f($json.body.password))`,
  );
});
test("R63 throw overflow retains known origins within bounded results", () => {
  const source =
    "try{throw 'public'}catch{};".repeat(128) + "throw $json.body.password";
  const result = code(source);
  assert.equal(
    result.throws.some((v) => secret(v) && passwordOrigin(v)),
    true,
  );
  assert.ok(result.throws.length <= 128);
  assert.equal(result.diagnostics.includes("code_throw_value_limit"), true);
  assert.equal(
    code(source.replaceAll("$json.body.password", "'safe'")).throws.some(
      secret,
    ),
    false,
  );
});
test("R64 defaults run only for possible undefined values", () => {
  for (const value of ["'public'", "null", "false", "0", "{}", "[]"]) {
    assert.equal(
      leaks(`let x;[x=$json.body.password]=[${value}];console.log(x)`),
      false,
      value,
    );
    assert.equal(
      leaks(`let x;[x=console.log($json.body.password)]=[${value}]`),
      false,
      value,
    );
  }
  preservesPassword("let x;[x=$json.body.password]=[undefined];console.log(x)");
  preservesPassword(
    "let x;[x=$json.body.password]=[$json.body.optional];console.log(x)",
  );
});
test("R65 destructuring member targets use normal heap write semantics", () => {
  for (const source of [
    "const o={p:'public'};[o.p]=[$json.body.password];console.log(o.p)",
    "const o={p:'public'};({x:o.p}={x:$json.body.password});console.log(o.p)",
    "const o={set p(v){console.log(v)}};[o.p]=[$json.body.password]",
  ])
    preservesPassword(source);
  assert.equal(
    leaks(
      "const o={get p(){return 'public'}};[o.p]=[$json.body.password];console.log(o.p)",
    ),
    false,
  );
});
test("R50 differing branch lengths preserve trailing argument positions", () => {
  preservesPassword(
    "const a=$json.body.flag?[]:['public'];function emit(x){console.log(x)}emit(...a,$json.body.password)",
  );
  for (const count of [0, 1, 127, 128, 129]) {
    preservesPassword(
      `const a=$json.body.flag?[]:[${publics(count)}];function emit(x){console.log(x)}emit(...a,$json.body.password)`,
    );
  }
  assert.equal(
    leaks(
      "const a=$json.body.flag?['public']:['safe'];function emit(x){console.log(x)}emit(...a,$json.body.password)",
    ),
    false,
  );
});
test("R51 helper writes propagate to reachable argument allocations", () => {
  for (const source of [
    "function change(x){if($json.body.flag){x.n.p=$json.body.password}}{const o={n:{p:'public'}};change(o);console.log(o.n.p)}",
    "function inner(x){x.p=$json.body.password}function change(x){inner(x.n)}{const o={n:{p:'public'}};change(o);console.log(o.n.p)}",
    "function change(x){x.n.p=$json.body.password}{const o={n:{p:'public'}};change(o);console.log(o.n.p)}",
    "function change(x){x.p=$json.body.password}{const o={p:'public'};change(o);console.log(o.p)}",
    "function change(x){const n=x.n;n.p=$json.body.password}{const o={n:{p:'public'}};const alias=o.n;change(o);console.log(alias.p)}",
    "function change(x){x.n[0]=$json.body.password}{const o={n:['public']};change(o);console.log(o.n[0])}",
    "function change(x){x.n[$json.body.key]=$json.body.password}{const o={n:{}};change(o);console.log(o.n)}",
  ])
    preservesPassword(source);
});
test("R52 destructuring assignment defaults see preceding assigned bindings", () => {
  preservesPassword(
    "let a='public',b;[a,b=a]=[$json.body.password,undefined];console.log(b)",
  );
  preservesPassword(
    "let a='public',b;({a,b=a}={a:$json.body.password});console.log(b)",
  );
  preservesPassword(
    "let a='public',b;[[a],b=a]=[[$json.body.password],undefined];console.log(b)",
  );
  assert.equal(
    leaks(
      "let a=$json.body.password,b;[a,b=a]=['public',undefined];console.log(b)",
    ),
    false,
  );
});
test("R53 unknown spread tails survive full tracked prefixes and rest binding", () => {
  for (const count of [0, 1, 127, 128, 129]) {
    const prefix = publics(count),
      before = prefix ? prefix + "," : "";
    for (const call of [`console.log(${before}...a)`, `emit(${before}...a)`])
      preservesPassword(
        `const a=[];a[128]=$json.body.password;function emit(...xs){console.log(xs)};${call}`,
      );
  }
});
test("R54 log overflow aggregates known origins within the result bound", () => {
  for (const count of [0, 1, 127, 128, 129]) {
    const prefix = publics(count),
      before = prefix ? prefix + "," : "";
    const same = preservesPassword(`console.log(${before}$json.body.password)`);
    const prior = preservesPassword(
      "console.log('public');".repeat(count) +
        "console.log($json.body.password)",
    );
    if (count >= 128)
      for (const result of [same, prior])
        assert.equal(result.diagnostics.includes("log_argument_limit"), true);
  }
});
test("R55 unresolved callable alternatives retain argument and receiver dependencies", () => {
  preservesPassword(
    "const f=$json.body.flag?function(x){return 'public'}:String;console.log(f($json.body.password))",
  );
  preservesPassword(
    "const f=$json.body.flag?function(x){return 'public'}:external;console.log(f($json.body.password))",
  );
  preservesPassword(
    "const o={p:$json.body.password,f:$json.body.flag?function(){return 'public'}:external};console.log(o.f())",
  );
  assert.equal(
    leaks(
      "const f=$json.body.flag?function(x){return 'public'}:function(x){return 'safe'};console.log(f($json.body.password))",
    ),
    false,
  );
});
test("R39 R41 sibling array consumers preserve bounded sparse and rest origins", () => {
  for (const source of [
    "const a=[];a[127]=$json.body.password;console.log(...a)",
    "const a=[];a[127]=$json.body.password;const [...xs]=a;console.log(JSON.stringify(xs))",
    "const a=[];a[128]=$json.body.password;const xs=[...a];console.log(xs)",
    "const a=[];a[128]=$json.body.password;const xs=[...a];console.log(...xs)",
    "const a=[];a[128]=$json.body.password;let xs;[...xs]=a;console.log(xs)",
  ]) {
    assert.equal(leaks(source), true, source);
    assert.equal(
      leaks(source.replaceAll("$json.body.password", "'safe'")),
      false,
    );
  }
});
test("R41 R42 object rest performs ordered getter reads with exact exclusions", () => {
  for (const source of [
    "const o={public:'safe',get p(){return $json.body.password}};const {public:omit,...rest}=o;console.log(rest.p)",
    "const o={get p(){console.log($json.body.password);return 'public'}};const {...rest}=o",
    "const o={get a(){return this.b},get 0(){this.b=$json.body.password;return 'public'},b:'public'};const {...rest}=o;console.log(rest.a)",
    "const o={get a(){this.b=$json.body.password;return 'public'},b:'public'};const {a,...rest}=o;console.log(rest.b)",
  ])
    assert.equal(leaks(source), true, source);
  assert.equal(
    leaks(
      "const o={p:$json.body.password,public:'safe'};const {p,...rest}=o;console.log(rest)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={get p(){return $json.body.password},public:'safe'};const {p,...rest}=o;console.log(rest)",
    ),
    false,
  );
});
test("R39 call spread retains overflow and uncertain element sources", () => {
  for (const source of [
    "const a=[];a[128]=$json.body.password;console.log(...a)",
    "const a=['public'];a[$json.body.index]=$json.body.password;console.log(...a)",
    "const a=[];a[128]=$json.body.password;function emit(...xs){console.log(xs)};emit(...a)",
  ]) {
    const inspected = code(source);
    assert.equal(inspected.arguments.some(secret), true, source);
    assert.equal(
      inspected.diagnostics.includes("code_log_spread_arity_unresolved"),
      true,
      source,
    );
    assert.equal(
      leaks(source.replaceAll("$json.body.password", "'safe'")),
      false,
    );
  }
  assert.equal(
    leaks("const a=[];a.extra=$json.body.password;console.log(...a)"),
    false,
  );
});
test("R40 pending receivers and object arguments follow post-argument heap joins", () => {
  for (const call of [
    "o.emit(change())",
    "console.log(o,change())",
    "consume(o,change())",
    "consume(...[o],change())",
  ]) {
    const source =
      "const o={p:'public',emit(){console.log(this.p)}};function change(){o.p=$json.body.password};function consume(x){console.log(x.p)};" +
      call;
    assert.equal(leaks(source), true, call);
    assert.equal(
      leaks(source.replaceAll("$json.body.password", "'safe'")),
      false,
      call,
    );
  }
  assert.equal(
    leaks(
      "const o={p:'public'};function change(){o.p=$json.body.password};console.log(o.p,change())",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={p:'public'};function emit(x){o.p=$json.body.password;console.log(x.p)};emit(o)",
    ),
    true,
  );
});
test("R41 array destructuring rest retains suffix shape and overflow", () => {
  for (const source of [
    "const [...xs]=['public',$json.body.password];console.log(xs[1])",
    "const [head,...xs]=['public',$json.body.password];console.log(xs[0])",
    "const a=[];a[128]=$json.body.password;const [...xs]=a;console.log(xs)",
    "const a=[];a[128]=$json.body.password;const [...xs]=a;console.log(xs[128])",
    "function emit([,...xs]){console.log(xs)};emit(['public',$json.body.password])",
  ]) {
    assert.equal(leaks(source), true, source);
    assert.equal(
      leaks(source.replaceAll("$json.body.password", "'safe'")),
      false,
    );
  }
  assert.equal(
    leaks("const [head,...xs]=[$json.body.password,'public'];console.log(xs)"),
    false,
  );
});
test("R42 object spread visits integer keys before string getters", () => {
  const source =
    "const o={get a(){return this.b},get 0(){this.b=$json.body.password;return 'public'},b:'public'};const copy={...o};console.log(copy.a)";
  assert.equal(leaks(source), true);
  assert.equal(
    leaks(source.replaceAll("$json.body.password", "'safe'")),
    false,
  );
  assert.equal(
    leaks(
      "const o={get a(){return this.b},get '01'(){this.b=$json.body.password;return 'public'},b:'public'};const copy={...o};console.log(copy.a)",
    ),
    false,
  );
});
test("R43 getter-only writes cannot create data properties", () => {
  for (const source of [
    "const o={get p(){return 'public'}};o.p=$json.body.password;console.log(o.p)",
    "'use strict';const o={get p(){return 'public'}};try{o.p=$json.body.password}catch{};console.log(o.p)",
    "const o={get p(){return 'public'}};o.p+=$json.body.password;console.log(o.p)",
    "const o=$json.body.flag?{get p(){return 'public'}}:{get p(){return 'safe'}};o.p=$json.body.password;console.log(o.p)",
  ])
    assert.equal(leaks(source), false, source);
  for (const source of [
    "const o=$json.body.flag?{get p(){return 'public'}}:{p:'public'};o.p=$json.body.password;console.log(o.p)",
    "const o=$json.body.flag?{get p(){return 'public'}}:{};o.p=$json.body.password;console.log(o.p)",
    "const o=$json.body.flag?{set p(v){}}:{};o.p=$json.body.password;console.log(o.p)",
    "const o={get p(){return 'public'},set p(v){console.log(v)}};o.p=$json.body.password",
  ])
    assert.equal(leaks(source), true, source);
});
test("R28 R30 R32 descriptor ordering and effects controls", () => {
  assert.equal(
    leaks("const o={set p(v){}};o.p=$json.body.password;console.log(o.p)"),
    false,
  );
  assert.equal(
    leaks(
      "const o={b:'public',get a(){this.b=$json.body.password;return 'public'}};console.log(JSON.stringify(o))",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={get p(){console.log($json.body.password);return 'public'}};const copy={...o}",
    ),
    true,
  );
  assert.equal(
    leaks(
      "const o={get p(){console.log($json.body.password);return 'public'}};console.log('public')",
    ),
    false,
  );
});
for (const [id, source] of [
  [
    26,
    "const a=['public'];a[0]=$json.body.password;const [x]=a;console.log(x)",
  ],
  [
    27,
    "const a=['public'];function change(){a[0]=$json.body.password;return ''}console.log(a.join(change()))",
  ],
  [
    28,
    "const o=$json.body.flag?{set p(v){}}:{p:'public'};o.p=$json.body.password;console.log(o.p)",
  ],
  [
    29,
    "const o={toJSON:$json.body.flag?function(){return 'public'}:{},get p(){return $json.body.password}};console.log(JSON.stringify(o))",
  ],
  [
    30,
    "const o={get a(){this.b=$json.body.password;return 'public'},b:'public'};console.log(JSON.stringify(o))",
  ],
  [31, "const a=[];a[128]=$json.body.password;console.log(JSON.stringify(a))"],
  [32, "const o={get p(){return $json.body.password}};console.log({...o})"],
])
  test(`R${id} current heap and descriptor semantics retain known sources`, () => {
    assert.equal(leaks(source), true);
    assert.equal(
      leaks(source.replaceAll("$json.body.password", "'safe'")),
      false,
    );
    if (id === 31)
      assert.equal(
        code(source).diagnostics.includes("code_log_array_element_limit"),
        true,
      );
  });
test("R17 joined unknown writes retain mutable object aliases", () => {
  const dynamic = code(
    "const v={p:'public'},o={};o[$json.body.key]=v;if($json.body.flag){};v[$json.body.other]=$json.body.password;console.log(o)",
  );
  assert.equal(dynamic.arguments.some(secret), true);
  assert.equal(
    dynamic.diagnostics.includes("code_log_dynamic_accessor_unresolved"),
    true,
  );
  assert.equal(
    leaks(
      "const v={p:'public'},o={};o[$json.body.key]=v;if($json.body.flag){};v.p=$json.body.password;console.log(o)",
    ),
    true,
  );
  assert.equal(
    leaks(
      "const v={p:'public'},o={};o[$json.body.key]=v;if($json.body.flag){};v.p='safe';console.log(o)",
    ),
    false,
  );
});
test("R18 builtin receiver observes argument evaluation mutations", () => {
  assert.equal(
    leaks(
      "const a=['public'];console.log(a.join((a[0]=$json.body.password,'')))",
    ),
    true,
  );
  assert.equal(
    leaks(
      "const a=[$json.body.password];console.log(a.join((a[0]='public','')))",
    ),
    false,
  );
});
test("R19 method this and captured receiver share the same cloned heap", () => {
  assert.equal(
    leaks(
      "const o={p:'public',emit(){o[$json.body.key]=$json.body.password;console.log(this)}};o.emit()",
    ),
    true,
  );
  assert.equal(
    leaks(
      "const o={p:'public',emit(){o[$json.body.key]='safe';console.log(this)}};o.emit()",
    ),
    false,
  );
});
test("R20 toJSON is applied once before serializing returned contents", () => {
  assert.equal(
    leaks(
      "const o={toJSON(){return this},get p(){return $json.body.password}};console.log(JSON.stringify(o))",
    ),
    true,
  );
  assert.equal(
    leaks(
      "const o={toJSON(){return {toJSON(){return 'public'},get p(){return $json.body.password}}}};console.log(JSON.stringify(o))",
    ),
    true,
  );
  assert.equal(
    leaks(
      "const o={toJSON(){return {toJSON(){return $json.body.password},p:'public'}}};console.log(JSON.stringify(o))",
    ),
    false,
  );
  const cyclic = code(
    "const o={toJSON(){return this},p:$json.body.password};o.self=o;console.log(JSON.stringify(o))",
  );
  assert.equal(cyclic.arguments.some(secret), true);
  assert.equal(
    cyclic.diagnostics.some((x) => x.includes("cycle") || x.includes("limit")),
    true,
  );
});
test("R21 possible toJSON preserves ordinary getter alternatives", () => {
  assert.equal(
    leaks(
      "const o=$json.body.flag?{toJSON(){return 'public'}}:{get p(){return $json.body.password}};console.log(JSON.stringify(o))",
    ),
    true,
  );
  assert.equal(
    leaks(
      "const o=$json.body.flag?{toJSON(){return 'public'}}:{get p(){return 'safe'}};console.log(JSON.stringify(o))",
    ),
    false,
  );
});
test("R22 array serialization ignores arbitrary properties but reads elements", () => {
  assert.equal(
    leaks(
      "const a=[];a.extra={get p(){console.log($json.body.password)}};if($json.body.flag){};JSON.stringify(a)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const a=[];a.extra={get p(){console.log($json.body.password)}};JSON.stringify(a)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const a=[];a[0]={get p(){return $json.body.password}};console.log(JSON.stringify(a))",
    ),
    true,
  );
  assert.equal(
    leaks(
      "const a=[];a.toJSON=function(){return $json.body.password};console.log(JSON.stringify(a))",
    ),
    true,
  );
});
test("R02 unknown heap writes survive branch joins and subsequent aggregate reads", () => {
  assert.equal(
    leaks(
      "const o={};o[$json.body.key]=$json.body.password;if($json.body.flag){};console.log(o)",
    ),
    true,
  );
  assert.equal(
    leaks(
      "const o={};o[$json.body.key]='public';if($json.body.flag){};console.log(o)",
    ),
    false,
  );
});
test("R03 built-in receiver summaries include mutations through aliases", () => {
  assert.equal(
    leaks(
      "const a=['public'];const alias=a;a[0]=$json.body.password;console.log(alias.join(''))",
    ),
    true,
  );
  assert.equal(
    leaks(
      "const a=[$json.body.password];a[0]='public';console.log(a.join(''))",
    ),
    false,
  );
});
test("R04 property reads join getter and ordinary-data alternatives", () => {
  assert.equal(
    leaks(
      "const o=$json.body.flag?{get p(){return 'public'}}:{p:$json.body.password};console.log(o.p)",
    ),
    true,
  );
  assert.equal(
    leaks(
      "const o=$json.body.flag?{get p(){return 'public'}}:{p:'public'};console.log(o.p)",
    ),
    false,
  );
});
test("R05 member calls bind this while detached aliases do not inherit a receiver", () => {
  assert.equal(
    leaks(
      "const o={p:$json.body.password,emit(){console.log(this.p)}};o.emit()",
    ),
    true,
  );
  assert.equal(
    leaks(
      "const o={p:$json.body.password,emit(){console.log(this.p)}};const f=o.emit;f()",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={p:'public',set(){this.p=$json.body.password}};const a=o;o.set();console.log(a.p)",
    ),
    true,
  );
});
test("R06 nested serialization invokes reachable accessors and remains bounded", () => {
  assert.equal(
    leaks(
      "console.log(JSON.stringify({nested:{get p(){return $json.body.password}}}))",
    ),
    true,
  );
  assert.equal(
    leaks(
      "const o={nested:{get p(){console.log($json.body.password);return 'public'}}};JSON.stringify(o)",
    ),
    true,
  );
  assert.equal(
    leaks(
      "const o={nested:{get p(){console.log($json.body.password)}}};console.log('public')",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={get p(){console.log($json.body.password)},toJSON(){return 'public'}};JSON.stringify(o)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "console.log(JSON.stringify({nested:{toJSON(){return $json.body.password}}}))",
    ),
    true,
  );
  const recursive = code(
    "const o={get self(){return o},p:$json.body.password};console.log(JSON.stringify(o));",
  );
  assert.ok(recursive.arguments.some(secret));
  assert.ok(
    recursive.diagnostics.some((code) => /cycle|limit|unresolved/.test(code)),
  );
});
test("R07 later object-literal descriptors replace earlier getter/data descriptors", () => {
  assert.equal(
    leaks("const o={get p(){console.log($json.body.password)},p:'public'};o.p"),
    false,
  );
  assert.equal(
    leaks(
      "const o={p:$json.body.password,get p(){return 'public'}};console.log(o.p)",
    ),
    false,
  );
  assert.equal(
    leaks(
      "const o={get p(){return 'public'},get p(){return $json.body.password}};console.log(o.p)",
    ),
    true,
  );
});
function basic() {
  const c = context([node("Input", "webhook", {}, 2.1), node("Sink", "noOp")], {
    Input: { main: [[edge("Sink")]] },
  });
  return { c, flow: buildValueFlow(c), key: c.nodeByName.get("Sink").key };
}
test("R08 decoded SQL holes are resolved as JavaScript once", () => {
  const { flow, key } = basic();
  const constant = sqlQueryFacts("=SELECT '{{ \"\\}}\" }}'", key, flow);
  assert.equal(constant.constantQuery, true);
  assert.equal(constant.query, "SELECT '}}'");
  const dependent = sqlQueryFacts(
    "=SELECT '{{ \"\\}}\" + $json.body.password }}'",
    key,
    flow,
  );
  assert.ok(
    dependent.templates[0].value.origins.some(
      (origin) => origin.fieldPath === "/body/password",
    ),
  );
  assert.equal(secret(dependent.templates[0].value), true);
});
test("R09 sole escaped-closer holes retain object fields and public sibling precision", () => {
  const { flow, key } = basic();
  const value = flow.resolve(
    key,
    "={{ ({p:$json.body.password,public:'\\}}'}) }}",
  );
  assert.ok(value.fields);
  assert.equal(secret(value.fields["/p"]), true);
  assert.equal(secret(value.fields["/public"]), false);
  assert.equal(value.fields["/public"].constant, "}}");
});
const filter = (name, operation, right) =>
  node(
    name,
    "if",
    {
      conditions: {
        combinator: "and",
        options: { version: 2, typeValidation: "strict", caseSensitive: true },
        conditions: [
          {
            leftValue: "={{ $json.body.id }}",
            rightValue: right,
            operator: { type: "number", operation },
          },
        ],
      },
    },
    2.2,
  );
test("R10 inherited numeric guard remains valid only on supported narrower paths", () => {
  const nodes = [
    node("Input", "webhook", {}, 2.1),
    filter("First", "equals", 7),
    filter("Second", "notEquals", 8),
    node("Sink", "noOp"),
  ];
  const edges = {
    Input: { main: [[edge("First")]] },
    First: { main: [[edge("Second")]] },
    Second: { main: [[edge("Sink")]] },
  };
  let c = context(nodes, edges),
    flow = buildValueFlow(c),
    key = c.nodeByName.get("Sink").key,
    value = flow.resolveExpression(key, "$json.body.id");
  assert.ok(
    value.guards.some(
      (guard) =>
        guard.kind === "number_type" && guardAppliesToIdentity(value, guard),
    ),
  );
  edges.Input.main[0].push(edge("Sink"));
  c = context(nodes, edges);
  flow = buildValueFlow(c);
  value = flow.resolveExpression(c.nodeByName.get("Sink").key, "$json.body.id");
  assert.equal(
    value.guards.some(
      (guard) =>
        guard.kind === "number_type" && guardAppliesToIdentity(value, guard),
    ),
    false,
  );
});
function childDocument(collide = false, command = false) {
  const trigger = node(
    collide ? "Input" : "Trigger",
    "executeWorkflowTrigger",
    { inputSource: "passthrough" },
    1.1,
  );
  const body = command
    ? node("Command", "executeCommand", { command: "echo synthetic" })
    : node(
        "Body",
        "code",
        {
          jsCode:
            "console.log($json.body.password);console.log($json.body.label);return [{json:$json}];",
        },
        2,
      );
  return {
    nodes: [trigger, body],
    connections: { [trigger.name]: { main: [[edge(body.name)]] } },
  };
}
function parentDocument(child) {
  return {
    nodes: [
      node("Input", "webhook", {}, 2.1),
      node(
        "Call",
        "executeWorkflow",
        {
          source: "parameter",
          workflowJson: JSON.stringify(child),
          mode: "each",
          options: { waitForSubWorkflow: true },
        },
        1.4,
      ),
    ],
    connections: { Input: { main: [[edge("Call")]] } },
  };
}
test("R01 child passthrough projection retains parent origins and public siblings even with colliding IDs", () => {
  for (const collide of [false, true]) {
    const plan = planSubworkflows(
      Buffer.from(JSON.stringify(parentDocument(childDocument(collide)))),
    );
    const parent = plan.inputs[0],
      child = plan.inputs[1],
      parentKey = parent.context.nodeByName.get("Input").key;
    const graph = buildSubworkflowFlows(plan.inputs, plan.links, (input) =>
      input.depth === 0
        ? [
            {
              nodeKey: parentKey,
              fieldPath: "/body/label",
              sensitivity: "public_literal",
              provenance: "schema",
            },
          ]
        : [],
    );
    const body = child.context.nodeByName.get("Body"),
      logs = graph
        .getFlow(child)
        .inspectCodeLogs(body.key, body.parameters.jsCode);
    assert.equal(
      secret(logs.arguments[0]),
      true,
      JSON.stringify(logs.arguments[0]),
    );
    assert.ok(
      logs.arguments[0].origins.some(
        (origin) =>
          origin.nodeKey === parentKey && origin.fieldPath === "/body/password",
      ),
    );
    assert.equal(secret(logs.arguments[1]), false);
    assert.ok(logs.arguments[1].sensitivityClasses.includes("public_literal"));
    assert.deepEqual(logs.arguments[0].guards, []);
  }
});
test("R01 parent projections resolve exact child-created return origins without importing guards", () => {
  const child = childDocument();
  child.nodes[1].parameters.jsCode =
    "return [{json:{nested:$credentials,public:'ok'}}];";
  const document = parentDocument(child);
  document.nodes.push(node("Body", "noOp"));
  document.connections.Call = { main: [[edge("Body")]] };
  const plan = planSubworkflows(Buffer.from(JSON.stringify(document))),
    graph = buildSubworkflowFlows(plan.inputs, plan.links, () => []),
    parent = plan.inputs[0];
  const flow = graph.getFlow(parent),
    key = parent.context.nodeByName.get("Body").key;
  const value = flow.resolveExpression(key, "$json.nested.apiKey");
  assert.equal(secret(value), true);
  assert.ok(
    value.origins.some(
      (origin) =>
        origin.contextId === plan.inputs[1].analysisKey &&
        origin.fieldPath === "/credentials/apiKey",
    ),
    JSON.stringify(value),
  );
  assert.deepEqual(value.guards, []);
  assert.equal(secret(flow.resolveExpression(key, "$json.public")), false);
});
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
test("R14 child command findings are included in public effect count", async () => {
  const report = await assessBytes(
    Buffer.from(JSON.stringify(parentDocument(childDocument(false, true)))),
    { collectTools: tools },
  );
  assert.notEqual(report.status, "error");
  const child = report.files[1];
  const effects = [
    ...(child.base.status === "error" ? [] : child.base.rules),
    ...child.extensionRules,
  ]
    .flatMap((rule) => rule.findings)
    .filter((finding) =>
      ["output", "egress", "code_execution", "sql"].includes(finding.category),
    );
  assert.ok(effects.some((finding) => finding.category === "code_execution"));
  assert.equal(
    report.subworkflows[0].callSummary.effectFindingCount,
    effects.length,
  );
});
