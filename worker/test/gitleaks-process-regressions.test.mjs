import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import test from "node:test";

// Mock process scheduling, not Gitleaks detection accuracy. The independent
// fixed-image probe separately exercises the actual pinned binary.
const moduleUrl = new URL("../dist/runtime/gitleaks.js", import.meta.url).href;
const scheduledTool = `
import childProcess from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
const behavior = process.argv[1];
childProcess.spawn = (_executable, args, options) => {
  const child = new EventEmitter();
  const version = args[0] === 'version';
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.stdin = options.stdio[0] === 'pipe' ? new PassThrough() : null;
  if (child.stdin) child.stdin.end = () => {
    if (version || behavior === 'scan_broken_pipe') queueMicrotask(() => {
      const error = new Error('Synthetic closed input');
      error.code = 'EPIPE';
      child.stdin.emit('error', error);
    });
    return child.stdin;
  };
  child.kill = () => true;
  queueMicrotask(() => {
    child.stdout.write(version ? '8.30.1\\n' : '[]');
    setImmediate(() => child.emit('close', version && behavior === 'version_failure' ? 1 : 0));
  });
  return child;
};
syncBuiltinESMExports();
const { runGitleaks } = await import(${JSON.stringify(moduleUrl)});
const result = await runGitleaks([{index: 0, value: 'synthetic public value'}], {
  executable: process.execPath,
  timeoutMs: 1000,
});
console.log(JSON.stringify(result));
`;

function observe(behavior) {
  return JSON.parse(
    execFileSync(
      process.execPath,
      ["--input-type=module", "-e", scheduledTool, behavior],
      { encoding: "utf8", timeout: 10000, maxBuffer: 16384, windowsHide: true },
    ),
  );
}

test("R110 a successful fast-exit version probe does not become a scanner failure", () => {
  const result = observe("fast_version");
  assert.equal(result.status, "completed");
  assert.deepEqual(result.findings, []);
  assert.equal(result.reason, undefined);
});

test("R110 an actual scan input pipe error remains a tool failure", () => {
  const result = observe("scan_broken_pipe");
  assert.equal(result.status, "error");
  assert.equal(result.reason, "tool_failed");
  assert.deepEqual(result.findings, []);
});

test("R110 a nonzero version command remains a tool failure", () => {
  const result = observe("version_failure");
  assert.equal(result.status, "error");
  assert.equal(result.reason, "tool_failed");
});
