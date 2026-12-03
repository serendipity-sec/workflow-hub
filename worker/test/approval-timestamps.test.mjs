import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { compareDeclaredApproval } from "../dist/workflow/approval-binding.js";
import {
  compareEvidenceTimestamps,
  declaredApprovalBindingSchema,
  parseEvidence,
} from "../dist/assessment/assessment-evidence.js";
const hash = "a".repeat(64);
test("fraction normalization remains bounded for admitted long zero runs", () => {
  const module = new URL(
    "../dist/assessment/assessment-evidence.js",
    import.meta.url,
  ).href;
  const script = `import assert from 'node:assert/strict';
    import {compareEvidenceTimestamps as compare} from ${JSON.stringify(module)};
    const prefix='2026-12-03T00:00:00', zeros='0'.repeat(256*1024);
    assert.equal(compare(prefix+'.'+zeros+'1Z',prefix+'.'+zeros+'2Z'),-1);
    assert.equal(compare(prefix+'.'+zeros+'1Z',prefix+'.0Z'),1);
    assert.equal(compare(prefix+'.1'+zeros+'Z',prefix+'.1000Z'),0);
    assert.equal(compare(prefix+'.'+zeros+'Z',prefix+'Z'),0);`;
  execFileSync(process.execPath, ["--input-type=module", "-e", script], {
    timeout: 5000,
    maxBuffer: 4096,
  });
});
const scope = {
  inputSha256: hash,
  agentNodeKey: "b".repeat(64),
  toolNodeKey: "c".repeat(64),
  operation: "POST",
  callContextRef: "call",
  logicalOperationRef: "logical",
  argumentRef: "args",
  subjectRef: "subject",
  policyRef: "policy",
};
const binding = {
  ...scope,
  id: "approval",
  sourceId: "source",
  decision: "approved",
  issuedAt: "2026-12-03T00:00:00.0001Z",
  expiresAt: "2026-12-03T00:00:00.0003Z",
  maxUses: 2,
  retryApproval: "same_arguments",
};
const attempt = {
  ...scope,
  id: "attempt1",
  sourceId: "source",
  bindingId: "approval",
  attemptedAt: "2026-12-03T00:00:00.0002Z",
  useIndex: 1,
};
const actual = {
  inputSha256: hash,
  agentNodeKey: scope.agentNodeKey,
  toolNodeKey: scope.toolNodeKey,
  operation: scope.operation,
  callContextRef: scope.callContextRef,
};
test("approval intervals preserve admitted submillisecond precision without strengthening evidence", () => {
  assert.equal(declaredApprovalBindingSchema.safeParse(binding).success, true);
  const result = compareDeclaredApproval(binding, attempt, actual);
  assert.equal(result.status, "matches");
  assert.equal(result.evidenceLevel, "declared");
  assert.ok(
    result.limitations.includes(
      "approval_subject_and_runtime_enforcement_unverified",
    ),
  );
  assert.equal(
    declaredApprovalBindingSchema.safeParse({
      ...binding,
      expiresAt: binding.issuedAt,
    }).success,
    false,
  );
  assert.equal(
    declaredApprovalBindingSchema.safeParse({
      ...binding,
      expiresAt: "2026-12-03T00:00:00.00009Z",
    }).success,
    false,
  );
});
test("approval not-yet-valid and exclusive expiry compare every fractional digit", () => {
  for (const [attemptedAt, reason] of [
    ["2026-12-03T00:00:00.00009Z", "declared_approval_not_yet_valid"],
    ["2026-12-03T00:00:00.000300Z", "declared_approval_expired"],
  ]) {
    const result = compareDeclaredApproval(
      binding,
      { ...attempt, attemptedAt },
      actual,
    );
    assert.equal(result.status, "mismatch");
    assert.ok(result.reasonCodes.includes(reason));
  }
  assert.equal(
    compareEvidenceTimestamps(
      "2026-12-03T00:00:00.1Z",
      "2026-12-03T00:00:00.1000000Z",
    ),
    0,
  );
  assert.equal(
    compareEvidenceTimestamps("2026-12-03T00:00Z", "2026-12-03T00:00:00.000Z"),
    0,
  );
  assert.ok(
    compareEvidenceTimestamps(
      "2026-12-02T23:59:59.999999999Z",
      "2026-12-03T00:00:00Z",
    ) < 0,
  );
  assert.equal(
    declaredApprovalBindingSchema.safeParse({ ...binding, issuedAt: "invalid" })
      .success,
    false,
  );
});
test("evidence attempt use ordering detects submillisecond time reversal", () => {
  const evidence = {
    schemaVersion: "1.2.0",
    inputSha256: hash,
    sources: [
      {
        id: "source",
        kind: "declaration",
        method: "user_declaration",
        recordedAt: "2026-12-03T00:00:00Z",
      },
    ],
    declaredApprovalBindings: [binding],
    declaredApprovalAttempts: [
      attempt,
      {
        ...attempt,
        id: "attempt2",
        useIndex: 2,
        attemptedAt: "2026-12-03T00:00:00.00015Z",
      },
    ],
  };
  assert.throws(
    () => parseEvidence(evidence, hash),
    (e) => e.code === "invalid_evidence",
  );
  evidence.declaredApprovalAttempts[1].attemptedAt =
    "2026-12-03T00:00:00.00025Z";
  assert.equal(
    parseEvidence(evidence, hash).declaredApprovalAttempts.length,
    2,
  );
});
