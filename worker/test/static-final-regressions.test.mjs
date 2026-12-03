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

test("PR71: delete updates direct, nested and function-captured aliases", () => {
  for (const source of [
    "const o={p:$json.body.password};delete o.p;console.log(o)",
    "const o={p:$json.body.password};const a=o;delete a.p;console.log(o)",
    "const o={p:$json.body.password};const box={o};delete box.o.p;console.log(o)",
    "const o={p:$json.body.password};function clear(x){delete x.p}clear(o);console.log(o)",
    "const o={p:$json.body.password};delete o['p'];console.log(o.p)",
    "const o={p:$json.body.password};if($json.flag){delete o.p}else{delete o.p}console.log(o)",
  ])
    check(source, false);
});

test("PR71: delete evaluates computed references once without reading getters", () => {
  const computed =
    "let i=0;const o={p:$json.body.password};delete o[(i++,'p')];console.log(i,o)";
  check(computed, false);
  assert.equal(inspect(computed).arguments[0].constant, 1);
  check(
    "const o={get p(){console.log($json.body.password);return 'public'}};delete o.p;console.log(o)",
    false,
  );
  const returned =
    "const o={p:$json.body.password};const ok=delete o.p;console.log(ok,o)";
  check(returned, false);
  assert.equal(inspect(returned).arguments[0].constant, true);
  check(
    "const o={p:'public'};delete o[(console.log($json.body.password),'p')];console.log(o)",
    true,
  );
});

test("PR71: delete retains snapshots, other fields and uncertain targets", () => {
  for (const source of [
    "const o={p:$json.body.password};const p=o.p;delete o.p;console.log(p)",
    "const o={p:$json.body.password};console.log(o);delete o.p",
    "const o={p:'public',q:$json.body.password};delete o.p;console.log(o)",
    "const o={p:$json.body.password};if($json.flag)delete o.p;console.log(o)",
    "const o={p:$json.body.password};delete o[$json.key];console.log(o)",
    "const o={p:$json.body.password};const x={p:'public'};const a=$json.flag?o:x;delete a.p;console.log(o)",
  ])
    check(source, true);
});

test("PR71: deleting an array element creates a hole without shifting other entries", () => {
  check(
    "const a=[$json.body.password];delete a[0];console.log(JSON.stringify(a))",
    false,
  );
  check(
    "const a=['public',$json.body.password];delete a[0];console.log(a[1])",
    true,
  );
  check("const a=[$json.body.password];delete a.length;console.log(a)", true);
});

test("PR71: exact numeric array lengths truncate aliases and later serialization", () => {
  for (const source of [
    "const a=[$json.body.password];a.length=0;console.log(JSON.stringify(a))",
    "const a=[$json.body.password];const b=a;b.length=0;console.log(a)",
    "const a=['public',$json.body.password];a.length=1;console.log(a)",
    "const a=[$json.body.password];function clear(b){b.length=0}clear(a);console.log({a})",
    "const a=[$json.body.password];a.length=0;a.length=2;console.log([...a])",
    "const a=[$json.body.password];a.length=0;console.log(a[0])",
  ])
    check(source, false);
});

test("PR71: array truncation keeps named fields, snapshots and possible unmodified targets", () => {
  for (const source of [
    "const a=[$json.body.password];a.length=1;console.log(a)",
    "const a=[$json.body.password];const p=a[0];a.length=0;console.log(p)",
    "const a=[];a.extra=$json.body.password;a.length=0;console.log(a)",
    "const a=[];a['01']=$json.body.password;a.length=0;console.log(a)",
    "const a=[$json.body.password];if($json.flag)a.length=0;console.log(a)",
    "const a=[$json.body.password];const b=[];const c=$json.flag?a:b;c.length=0;console.log(a)",
  ])
    check(source, true);
});

test("PR71: uncertain and invalid array lengths cannot erase sensitive candidates", () => {
  for (const length of ["$json.length", "-1", "0.5", "4294967296"]) {
    check(
      `const a=[$json.body.password];try{a.length=${length}}catch(e){console.log(a)}console.log(a)`,
      true,
    );
  }
});

test("PR71: switch selection carries unmatched test effects", () => {
  check(
    "let x='public';switch(2){case (x=$json.body.password,1):break;case 2:console.log(x)}",
    true,
  );
  check(
    "let x=$json.body.password;switch(2){case (x='public',1):break;case 2:console.log(x)}",
    false,
  );
  check(
    "let x='public';switch(3){case (x=$json.body.password,1):break}console.log(x)",
    true,
  );
});

test("PR71: switch fallthrough never reevaluates case selectors", () => {
  check(
    "let x=$json.body.password;switch(1){case 1:case (x='public',2):console.log(x)}",
    true,
  );
  check(
    "let x='public';switch(1){case 1:case (x=$json.body.password,2):console.log(x)}",
    false,
  );
  check(
    "switch(1){case 1:break;case (console.log($json.body.password),2):break}",
    false,
  );
});

test("PR71: switch default waits for later selectors and retains their effects", () => {
  check(
    "let x='public';switch(3){default:console.log(x);break;case (x=$json.body.password,2):break}",
    true,
  );
  check(
    "switch(2){default:console.log($json.body.password);break;case 2:break}",
    false,
  );
  check(
    "let x=$json.body.password;switch(1){case 1:default:case (x='public',2):console.log(x)}",
    true,
  );
});

test("PR71: switch abrupt completions do not resume after switch", () => {
  check(
    "function f(){switch(1){case 1:return 'public'}console.log($json.body.password)}f()",
    false,
  );
  check(
    "try{switch(1){case 1:throw 'public'}console.log($json.body.password)}catch(e){}",
    false,
  );
  check(
    "for(let i=0;i<1;i++){switch(1){case 1:continue}console.log($json.body.password)}",
    false,
  );
  check("switch(1){case 1:break}console.log($json.body.password)", true);
  check(
    "try{switch(1){case (()=>{throw 'public'})():break}console.log($json.body.password)}catch(e){}",
    false,
  );
});

test("PR71: unknown switch selection retains both match and nonmatch paths", () => {
  check(
    "let x=$json.body.password;switch($json.kind){case 1:x='public';break;case 2:break}console.log(x)",
    true,
  );
  check(
    "let x='public';switch($json.kind){case (x=$json.body.password,1):break;case 2:console.log(x)}",
    true,
  );
  check(
    "switch('1'){case 1:console.log($json.body.password);break;default:break}",
    false,
  );
});

test("PR71: optional delete removes references without reading final getters", () => {
  check(
    "const o={get p(){throw 0}};delete o?.p;console.log($json.body.password)",
    true,
  );
  check(
    "const o={get p(){console.log($json.body.password)}};delete o?.p",
    false,
  );
  check("const o={p:$json.body.password};delete o?.p;console.log(o)", false);
  check(
    "const o={box:{get p(){throw 0}}};delete o?.box.p;console.log($json.body.password)",
    true,
  );
  check(
    "const o={get box(){console.log($json.body.password);return {p:0}}};delete o?.box.p",
    true,
  );
});

test("PR71: optional delete short circuits keys and preserves later statements", () => {
  check(
    "const o=null;delete o?.[console.log($json.body.password)];console.log('public')",
    false,
  );
  check("const o=null;delete o?.box.p;console.log($json.body.password)", true);
  check(
    "const o={box:null};delete o.box?.[console.log($json.body.password)]",
    false,
  );
  check(
    "const o={p:0};delete o?.[(console.log($json.body.password),'p')]",
    true,
  );
  check(
    "let x=$json.body.password;const o=$json.maybe;delete o?.[(x='public','p')];console.log(x)",
    true,
  );
  check(
    "const o=null;try{delete (o?.box).p;console.log($json.body.password)}catch(e){}",
    false,
  );
  check(
    "const o={p:0};switch(1){case 1:delete o?.p;case 2:console.log($json.body.password)}",
    true,
  );
});

test("PR71: array length tracks initialization, index growth, holes and aliases", () => {
  for (const source of [
    "const a=[];a.length=0;a[0]=$json.body.password;console.log(a.length?a[0]:'public')",
    "const a=[$json.body.password];console.log(a.length?a[0]:'public')",
    "const a=[];const b=a;b[0]=$json.body.password;console.log(a.length?a[0]:'public')",
    "const a=[];a[1000]=$json.body.password;console.log(a.length?a[1000]:'public')",
    "const a=[$json.body.password];delete a[0];console.log(a.length?$json.body.password:'public')",
    "const a=[];if($json.flag)a[0]=$json.body.password;console.log(a.length?a[0]:'public')",
  ])
    check(source, true);
  check(
    "const a=[];a.extra=$json.body.password;console.log(a.length?a.extra:'public')",
    false,
  );
});

test("PR71: array length converts known primitives but assignment returns RHS", () => {
  for (const rhs of ["'0'", "''", "false", "null"])
    check(
      `const a=[$json.body.password];a.length=${rhs};console.log(a)`,
      false,
    );
  check(
    "const a=[];a.length='0';console.log(a.length?'public':$json.body.password)",
    true,
  );
  check(
    "const a=[];console.log((a.length='0')?$json.body.password:'public')",
    true,
  );
  check(
    "const a=[];a.length=true;console.log(a.length?$json.body.password:'public')",
    true,
  );
  for (const rhs of ["undefined", "'invalid'", "'1.5'", "'4294967296'"])
    check(
      `const a=[$json.body.password];try{a.length=${rhs}}catch(e){console.log(a)}`,
      true,
    );
  check(
    "const a=[$json.body.password];a.length={valueOf(){return 0}};console.log(a)",
    true,
  );
});

test("PR71: optional chains retain skipped normal paths when evaluated paths throw", () => {
  check(
    "const o=$json.maybe;o?.[(()=>{throw 'public'})()];console.log($json.body.password)",
    true,
  );
  check(
    "const f=$json.maybe;f?.((()=>{throw 'public'})());console.log($json.body.password)",
    true,
  );
  check(
    "const o={};o?.[(()=>{throw 'public'})()];console.log($json.body.password)",
    false,
  );
  check(
    "const f=()=>0;f?.((()=>{throw 'public'})());console.log($json.body.password)",
    false,
  );
  check("const o=null;o?.[console.log($json.body.password)]", false);
  check(
    "let x=$json.body.password;const o=$json.maybe;o?.[(x='public')];console.log(x)",
    true,
  );
  check(
    "const o={p:$json.body.password,f(){console.log(this.p)}};o?.f()",
    true,
  );
  check(
    "const o={get p(){console.log($json.body.password);return 0}};o?.p",
    true,
  );
});

test("PR71 closure: unresolved descriptor changes retain failed deletion alternatives", () => {
  for (const change of [
    "Object.freeze(o)",
    "Object.seal(o)",
    "Object.defineProperty(o,'p',{configurable:false})",
  ]) {
    check(
      `const o={p:$json.body.password};${change};try{delete o.p}finally{console.log(o.p)}`,
      true,
    );
    check(
      `const o={p:$json.body.password};const a=o;${change};delete a.p;console.log(o.p)`,
      true,
    );
  }
  check(
    "const o={p:$json.body.password};if($json.flag)Object.freeze(o);delete o.p;console.log(o.p)",
    true,
  );
  check("const o={p:$json.body.password};delete o.p;console.log(o)", false);
  check(
    "const o={p:$json.body.password};const other={};Object.freeze(other);delete o.p;console.log(o)",
    false,
  );
});

test("PR71 closure: unresolved array mutations invalidate exact lengths and retain elements", () => {
  for (const method of ["pop", "shift", "splice"]) {
    check(
      `const a=['public'];a.${method}();switch(a.length){case 0:console.log($json.body.password)}`,
      true,
    );
    check(
      `const a=['public'];const b=a;b.${method}();switch(a.length){case 0:console.log($json.body.password)}`,
      true,
    );
  }
  check(
    "const a=['public',$json.body.password];a.shift();console.log(a[0])",
    true,
  );
  check("const a=['public'];a.pop();console.log(a)", false);
  check(
    "const a=['public'];switch(a.length){case 0:console.log($json.body.password)}",
    false,
  );
});

test("PR71 R7: uncertain array descriptors cannot reestablish a strong length proof", () => {
  check(
    "const a=['public'];Object.freeze(a);try{a.length=0}finally{switch(a.length){case 1:console.log($json.body.password)}}",
    true,
  );
  check(
    "const a=[];Object.freeze(a);try{a[0]='public'}finally{switch(a.length){case 0:console.log($json.body.password)}}",
    true,
  );
  check(
    "const a=['public'];const b=a;Object.freeze(a);try{b.length=0}finally{switch(a.length){case 1:console.log($json.body.password)}}",
    true,
  );
  check(
    "const a=['public'];a.length=0;switch(a.length){case 1:console.log($json.body.password)}",
    false,
  );
});

test("PR71 R7: unresolved calls propagate descriptor uncertainty through reachable containers", () => {
  check(
    "const o={p:$json.body.password};Reflect.apply(Object.freeze,null,[o]);try{delete o.p}finally{console.log(o.p)}",
    true,
  );
  check(
    "const o={p:$json.body.password};const box={o};unknown(box);delete o.p;console.log(o.p)",
    true,
  );
  check(
    "const o={p:$json.body.password};const box={o};box.self=box;unknown(box);delete o.p;console.log(o.p)",
    true,
  );
  check(
    "const o={p:$json.body.password};const other={p:'public'};unknown({other});delete o.p;console.log(o.p)",
    false,
  );
});

test("PR71 R8: descendant descriptor propagation does not amplify cyclic root arguments", () => {
  const source =
    "const o={p:'public'};const box={o};box.self=box;Object.freeze(box);console.log(o.p);console.log($json.body.password)";
  check(source, true);
  assert.ok(!inspect(source).diagnostics.includes("code_log_transfer_limit"));
});

test("PR71 R8: truncated reachable heaps retain descriptor uncertainty", () => {
  const source =
    "const o={p:$json.body.password};let args=[Object.freeze,null,[o]];" +
    "args=[Reflect.apply,null,args];".repeat(32) +
    "Reflect.apply(Reflect.apply,null,args);try{delete o.p}finally{console.log(o.p)}";
  check(source, true);
  assert.ok(
    inspect(source).diagnostics.includes("code_log_heap_refresh_limit"),
  );
});

test("PR71 R8b: nested array mutations widen length and shifted elements without graph copies", () => {
  check(
    "const a=['public'];unknown({a});switch(a.length){case 0:console.log($json.body.password)}",
    true,
  );
  check(
    "const a=['public',$json.body.password];unknown({a});console.log(a[0])",
    true,
  );
  check("const a=['public'];unknown({a});console.log(a[0])", false);
  const source =
    "const a=['public'];const box={a};box.self=box;a[1]=box;unknown(box);console.log(a[0]);console.log($json.body.password)";
  check(source, true);
  assert.ok(!inspect(source).diagnostics.includes("code_log_transfer_limit"));
});

test("PR71 R8c: indirect writes retain flat argument provenance without graph expansion", () => {
  for (const source of [
    "const o={p:'public'};Reflect.apply(Object.assign,null,[o,{p:$json.body.password}]);console.log(o.p)",
    "const a=[];Reflect.apply(Reflect.apply,null,[Array.prototype.push,a,[$json.body.password]]);console.log(a[0])",
    "const o={p:'public'};Reflect.apply(Reflect.set,null,[o,'p',$json.body.password]);console.log(o.p)",
  ])
    check(source, true);
});

test("PR71 R9: moved object elements retain live allocation identity", () => {
  for (const source of [
    "const o={p:'public'};const a=['public',o];Reflect.apply(Reflect.apply,null,[Array.prototype.shift,a,[]]);o.p=$json.body.password;console.log(a[0])",
    "const o={p:'public'};const a=[o];Reflect.apply(Reflect.apply,null,[Array.prototype.unshift,a,['public']]);o.p=$json.body.password;console.log(a[1])",
    "const o={p:'public'};const a=[o];Reflect.apply(Reflect.apply,null,[Array.prototype.push,a,[o]]);o.p=$json.body.password;console.log(a[1])",
    "const a=[];a[1000]=$json.body.password;Reflect.apply(Reflect.apply,null,[Array.prototype.reverse,a,[]]);console.log(a[0])",
  ])
    check(source, true);
});

test("PR71 R14: definite high-index truncation drops only indexed candidates", () => {
  check(
    "const a=[];a[1000]=$json.body.password;a.length=0;console.log(a)",
    false,
  );
  check(
    "const a=[];a[1000]=$json.body.password;a[2000]='public';a.length=0;console.log(a)",
    false,
  );
  check(
    "const a=[];const b=a;b[1000]=$json.body.password;a.length=0;console.log(b)",
    false,
  );
  check(
    "const a=[];a[1000]=$json.body.password;a.length=1001;console.log(a)",
    true,
  );
  check(
    "const a=[];a[1000]=$json.body.password;a.length=$json.n;console.log(a)",
    true,
  );
  check(
    "const a=[];a.named=$json.body.password;a.length=0;console.log(a)",
    true,
  );
  check(
    "const a=[];a[$json.key]=$json.body.password;a.length=0;console.log(a)",
    true,
  );
  check(
    "const a=[];a[1000]=$json.body.password;Object.freeze(a);try{a.length=0}finally{console.log(a)}",
    true,
  );
});

test("PR71 R14: unresolved descriptors preserve failed ordinary property writes", () => {
  check(
    "const o={p:$json.body.password};Object.freeze(o);try{o.p='public'}finally{console.log(o.p)}",
    true,
  );
  check(
    "const o={p:$json.body.password};const alias=o;Object.freeze(o);try{alias.p='public'}finally{console.log(o.p)}",
    true,
  );
  check(
    "const o={p:$json.body.password};Object.defineProperty(o,'p',{writable:false});try{o.p='public'}finally{console.log(o.p)}",
    true,
  );
  check("const o={p:$json.body.password};o.p='public';console.log(o.p)", false);
  check(
    "const o={p:$json.body.password};const alias=o;alias.p='public';console.log(o.p)",
    false,
  );
});
