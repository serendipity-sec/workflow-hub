import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import test from "node:test";

// Trusted process fixture: malformed NLP output must not erase valid Python evidence.
const nativeUrl = new URL(
  "../../dist/runtime/native-inspection.js",
  import.meta.url,
).href;
const contextUrl = new URL(
  "../../dist/workflow/static-context.js",
  import.meta.url,
).href;
test("PR71: missing v2 NLP metadata fails only that mode; v1 decoding is preserved", () => {
  const source = `
    import childProcess from 'node:child_process';
    import {syncBuiltinESMExports} from 'node:module';
    import {EventEmitter} from 'node:events';
    import {PassThrough} from 'node:stream';
    childProcess.spawn = (_exe,args) => {
      const mode=args.at(-1), child=new EventEmitter();
      child.stdout=new PassThrough();child.stderr=new PassThrough();child.stdin=new PassThrough();
      child.kill=()=>true;
      child.stdin.end=raw=>{
        const request=JSON.parse(raw),field=request.fields[0];
        const result={mode,status:'completed',findings:[mode==='nlp'?
          {fieldIndex:field.index,code:'nlp_person_candidate',start:0,end:1,line:null}:
          {fieldIndex:field.index,code:'python_log_call',start:null,end:null,line:1}],diagnostics:[],versions:{
            python:'3.12.10',presidio:mode==='nlp'?'2.2.366':null,
            spacy:mode==='nlp'?'3.8.18':null,model:mode==='nlp'?'en_core_web_sm@3.8.0':null}};
        queueMicrotask(()=>{child.stdout.write(JSON.stringify(result));child.emit('close',0);});
        return child.stdin;
      };
      return child;
    };
    syncBuiltinESMExports();
    const {runNativeInspection,nativeInspectionResultSchema}=await import(${JSON.stringify(nativeUrl)});
    const {createContext}=await import(${JSON.stringify(contextUrl)});
    const context=createContext(Buffer.from(JSON.stringify({nodes:[{id:'p',name:'Python',type:'n8n-nodes-base.code',typeVersion:2,parameters:{language:'pythonNative',pythonCode:'print(_items)'}}],connections:{}})));
    const scan=await runNativeInspection(context,{pythonExecutable:process.execPath,modes:['python','nlp']});
    const legacy={tool:'native_inspection',version:'1.0.0',modes:[{mode:'nlp',status:'completed',findings:[{fieldIndex:0,code:'nlp_person_candidate',start:0,end:1,line:null}],diagnostics:[],versions:{python:'3.12.10',presidio:'2.2.366',spacy:'3.8.18',model:'en_core_web_sm@3.8.0'}}]};
    console.log(JSON.stringify({scan,valid:nativeInspectionResultSchema.safeParse(scan).success,legacyValid:nativeInspectionResultSchema.safeParse(legacy).success}));
  `;
  const actual = JSON.parse(
    execFileSync(process.execPath, ["--input-type=module", "-e", source], {
      encoding: "utf8",
      timeout: 10000,
      windowsHide: true,
    }),
  );
  assert.equal(actual.valid, true);
  assert.equal(actual.legacyValid, true);
  assert.equal(actual.scan.modes[0].status, "completed");
  assert.equal(actual.scan.modes[0].findings[0].code, "python_log_call");
  assert.equal(actual.scan.modes[1].status, "error");
  assert.deepEqual(actual.scan.modes[1].findings, []);
  assert.ok(
    actual.scan.modes[1].diagnostics.some(
      (d) => d.code === "native_invalid_report",
    ),
  );
});
