import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import test from "node:test";
import { verifyContainerIsolation } from "../dist/runtime/assessment-runner.js";

const hash = (value) => createHash("sha256").update(value).digest("hex");
const IMAGE = `sha256:${hash("pinned-assessment-image")}`;
const VALID_CONTAINER_ID = "a".repeat(64);
const runnerModuleUrl = new URL(
  "../dist/runtime/assessment-runner.js",
  import.meta.url,
).href;

function makeInspect(overrides = {}) {
  const base = {
    Image: IMAGE,
    Mounts: [],
    Config: {
      User: "65532:65532",
      ...(overrides.Config ?? {}),
    },
    HostConfig: {
      NetworkMode: "none",
      ReadonlyRootfs: true,
      Memory: 1024 * 1024 * 1024,
      MemorySwap: 1024 * 1024 * 1024,
      PidsLimit: 96,
      NanoCpus: 1_000_000_000,
      CapDrop: ["ALL"],
      CapAdd: null,
      Binds: null,
      Tmpfs: { "/tmp": "rw,noexec,nosuid,size=64m" },
      PidMode: "",
      IpcMode: "private",
      UTSMode: "",
      Privileged: false,
      SecurityOpt: ["no-new-privileges"],
      ...(overrides.HostConfig ?? {}),
    },
  };
  if ("Image" in overrides) base.Image = overrides.Image;
  if ("Mounts" in overrides) base.Mounts = overrides.Mounts;
  return JSON.stringify([base]);
}

function runWithMockDocker(behavior) {
  const harness = `
import childProcess from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';

const behavior = JSON.parse(process.argv[1]);
const calls = [];
childProcess.spawn = (_executable, args) => {
  const sub = args[0] ?? '';
  calls.push(args);
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.stdin = new PassThrough();
  child.kill = () => true;
  queueMicrotask(() => {
    if (sub === 'create') {
      if (behavior.createStderr) child.stderr.write(behavior.createStderr);
      child.stdout.write(behavior.createStdout ?? ${JSON.stringify(VALID_CONTAINER_ID + "\n")});
      setImmediate(() => child.emit('close', behavior.createCode ?? 0));
    } else if (sub === 'inspect') {
      child.stdout.write(behavior.inspectStdout ?? '[]');
      setImmediate(() => child.emit('close', behavior.inspectCode ?? 0));
    } else if (sub === 'rm') {
      setImmediate(() => child.emit('close', behavior.rmCode ?? 0));
    } else if (sub === 'start') {
      if (behavior.startStdout) child.stdout.write(behavior.startStdout);
      setImmediate(() => child.emit('close', behavior.startCode ?? 0));
    } else {
      setImmediate(() => child.emit('close', 1));
    }
  });
  return child;
};
syncBuiltinESMExports();
const { runAssessment } = await import(${JSON.stringify(runnerModuleUrl)});
const input = Buffer.from(JSON.stringify({ nodes: [], connections: {} }), 'utf8');
const report = await runAssessment(input, undefined, {
  dockerExecutable: process.execPath,
  image: ${JSON.stringify(IMAGE)},
});
process.stdout.write(JSON.stringify({ report, calls }));
`;
  return JSON.parse(
    execFileSync(
      process.execPath,
      ["--input-type=module", "-e", harness, JSON.stringify(behavior)],
      { encoding: "utf8", timeout: 10000, maxBuffer: 65536, windowsHide: true },
    ),
  );
}

test("F9: verifyContainerIsolation accepts matching HostConfig and Config", () => {
  assert.equal(verifyContainerIsolation(makeInspect(), IMAGE), true);
  assert.equal(
    verifyContainerIsolation(
      makeInspect({
        HostConfig: {
          CapAdd: [],
          Binds: [],
          IpcMode: "shareable",
          SecurityOpt: ["no-new-privileges:true"],
        },
      }),
      IMAGE,
    ),
    true,
  );
});

test("F9: verifyContainerIsolation rejects every mismatched isolation field", () => {
  const badCases = [
    ["wrong image", makeInspect({ Image: `sha256:${hash("other")}` }), IMAGE],
    ["invalid expectedImage", makeInspect({ Image: "" }), ""],
    ["wrong user", makeInspect({ Config: { User: "0:0" } }), IMAGE],
    ["missing user", makeInspect({ Config: { User: "" } }), IMAGE],
    [
      "network bridge",
      makeInspect({ HostConfig: { NetworkMode: "bridge" } }),
      IMAGE,
    ],
    [
      "writable root",
      makeInspect({ HostConfig: { ReadonlyRootfs: false } }),
      IMAGE,
    ],
    ["memory ignored (0)", makeInspect({ HostConfig: { Memory: 0 } }), IMAGE],
    [
      "memory swap mismatch",
      makeInspect({ HostConfig: { MemorySwap: -1 } }),
      IMAGE,
    ],
    [
      "pids limit ignored",
      makeInspect({ HostConfig: { PidsLimit: 0 } }),
      IMAGE,
    ],
    [
      "pids limit too high",
      makeInspect({ HostConfig: { PidsLimit: 128 } }),
      IMAGE,
    ],
    [
      "cpus mismatch",
      makeInspect({ HostConfig: { NanoCpus: 2_000_000_000 } }),
      IMAGE,
    ],
    ["cap drop missing", makeInspect({ HostConfig: { CapDrop: null } }), IMAGE],
    [
      "cap drop partial",
      makeInspect({ HostConfig: { CapDrop: ["NET_RAW"] } }),
      IMAGE,
    ],
    [
      "cap add present",
      makeInspect({ HostConfig: { CapAdd: ["NET_ADMIN"] } }),
      IMAGE,
    ],
    [
      "privileged true",
      makeInspect({ HostConfig: { Privileged: true } }),
      IMAGE,
    ],
    [
      "privileged omitted",
      makeInspect({ HostConfig: { Privileged: undefined } }),
      IMAGE,
    ],
    [
      "binds present",
      makeInspect({ HostConfig: { Binds: ["/:/host:ro"] } }),
      IMAGE,
    ],
    [
      "mounts non-empty",
      makeInspect({ Mounts: [{ Type: "bind", Source: "/" }] }),
      IMAGE,
    ],
    [
      "tmpfs missing noexec",
      makeInspect({ HostConfig: { Tmpfs: { "/tmp": "rw,nosuid,size=64m" } } }),
      IMAGE,
    ],
    [
      "tmpfs extra mount",
      makeInspect({
        HostConfig: {
          Tmpfs: {
            "/tmp": "rw,noexec,nosuid,size=64m",
            "/run": "rw,noexec,nosuid,size=64m",
          },
        },
      }),
      IMAGE,
    ],
    ["pid mode host", makeInspect({ HostConfig: { PidMode: "host" } }), IMAGE],
    ["ipc mode host", makeInspect({ HostConfig: { IpcMode: "host" } }), IMAGE],
    ["uts mode host", makeInspect({ HostConfig: { UTSMode: "host" } }), IMAGE],
    [
      "security opt missing",
      makeInspect({ HostConfig: { SecurityOpt: null } }),
      IMAGE,
    ],
    [
      "security opt false",
      makeInspect({ HostConfig: { SecurityOpt: ["no-new-privileges:false"] } }),
      IMAGE,
    ],
    [
      "security opt contradictory",
      makeInspect({
        HostConfig: {
          SecurityOpt: ["no-new-privileges", "no-new-privileges:false"],
        },
      }),
      IMAGE,
    ],
    [
      "security opt seccomp unconfined",
      makeInspect({
        HostConfig: {
          SecurityOpt: ["no-new-privileges", "seccomp=unconfined"],
        },
      }),
      IMAGE,
    ],
    [
      "security opt apparmor unconfined",
      makeInspect({
        HostConfig: {
          SecurityOpt: ["no-new-privileges", "apparmor=unconfined"],
        },
      }),
      IMAGE,
    ],
    ["malformed json", "{not-json", IMAGE],
    ["empty array", "[]", IMAGE],
  ];
  for (const [label, payload, expected] of badCases) {
    assert.equal(
      verifyContainerIsolation(payload, expected),
      false,
      `Expected rejection for: ${label}`,
    );
  }
});

test("F9: runAssessment rejects mismatched docker inspect without starting container", () => {
  const { report, calls } = runWithMockDocker({
    inspectStdout: makeInspect({ HostConfig: { PidsLimit: 0 } }),
  });
  assert.equal(report.status, "error");
  assert.equal(report.code, "sandbox_unavailable");
  assert.equal(report.boundary.isolationVerified, false);
  const name = calls[0][calls[0].indexOf("--name") + 1];
  assert.deepEqual(
    calls.map((args) => args[0]),
    ["create", "inspect", "rm"],
  );
  assert.deepEqual(calls[1], ["inspect", "--type=container", name]);
  assert.deepEqual(calls[2], ["rm", "--force", name]);
});

test("F9: runAssessment returns sandbox_cleanup_failed when rm fails after inspect mismatch", () => {
  const { report, calls } = runWithMockDocker({
    inspectStdout: makeInspect({ HostConfig: { NetworkMode: "bridge" } }),
    rmCode: 1,
  });
  assert.equal(report.status, "error");
  assert.equal(report.code, "sandbox_cleanup_failed");
  assert.equal(report.boundary.isolationVerified, false);
  assert.deepEqual(
    calls.map((args) => args[0]),
    ["create", "inspect", "rm"],
  );
});

test("F9: runAssessment proceeds to start only when docker inspect matches", () => {
  const { report, calls } = runWithMockDocker({
    inspectStdout: makeInspect(),
    startCode: 1,
  });
  assert.equal(report.status, "error");
  assert.equal(report.code, "sandbox_failed");
  const name = calls[0][calls[0].indexOf("--name") + 1];
  assert.deepEqual(
    calls.map((args) => args[0]),
    ["create", "inspect", "start", "rm"],
  );
  assert.deepEqual(calls[1], ["inspect", "--type=container", name]);
});

test("F9: runAssessment rejects non-zero docker inspect without starting container", () => {
  const { report, calls } = runWithMockDocker({
    inspectCode: 1,
    inspectStdout: makeInspect(),
  });
  assert.equal(report.status, "error");
  assert.equal(report.code, "sandbox_unavailable");
  assert.equal(report.boundary.isolationVerified, false);
  assert.deepEqual(
    calls.map((args) => args[0]),
    ["create", "inspect", "rm"],
  );
});

test("F9: runAssessment rejects docker create stderr warnings and cleans up container", () => {
  const { report, calls } = runWithMockDocker({
    createStderr:
      "WARNING: Your kernel does not support memory limit capabilities.\n",
    inspectStdout: makeInspect(),
  });
  assert.equal(report.status, "error");
  assert.equal(report.code, "sandbox_unavailable");
  assert.equal(report.boundary.isolationVerified, false);
  const name = calls[0][calls[0].indexOf("--name") + 1];
  assert.deepEqual(
    calls.map((args) => args[0]),
    ["create", "rm"],
  );
  assert.deepEqual(calls[1], ["rm", "--force", name]);
});
