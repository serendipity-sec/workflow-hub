import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createSqsHandler } from "../dist/lambda/adapter.js";
const id = "11111111-2222-4333-8444-555555555555";
const bytes = Buffer.from('{ "nodes": [], "connections": {} }\n');
const hash = createHash("sha256").update(bytes).digest("hex");
const message = {
  contractVersion: "1.0.0",
  taskKind: "security_scan",
  taskId: id,
  attemptId: id,
  scanRunId: id,
  workflowVersionId: id,
  inputSha256: hash,
  sizeBytes: bytes.length,
  attemptNumber: 1,
  maxAttempts: 3,
  enqueuedAt: "2026-12-03T00:00:00Z",
};
const event = (m = message) => ({
  Records: [{ messageId: "record-1", body: JSON.stringify(m) }],
});
const context = { getRemainingTimeInMillis: () => 30000 };
const file = () =>
  new Response(bytes, {
    headers: {
      "X-Input-Sha256": hash,
      "X-Lease-Expires-At": new Date(Date.now() + 60000).toISOString(),
    },
  });
const options = {
  baseUrl: "https://worker.example.test",
  token: "synthetic-token",
  analyze: async () => ({ inspection: {}, versions: {} }),
};
test("exact downloaded bytes and identical result retry bytes are bound to SHA256", async () => {
  const calls = [];
  let puts = 0;
  const handler = createSqsHandler({
    ...options,
    analyze: async (input) => {
      assert.deepEqual(Buffer.from(input.bytes), bytes);
      return { inspection: {}, versions: {} };
    },
    fetch: async (url, init) => {
      calls.push({ url, ...init });
      if (url.endsWith("/file")) return file();
      if (++puts === 1) throw Error("ambiguous timeout");
      return new Response("{}", { status: 201 });
    },
  });
  assert.deepEqual(await handler(event(), context), { batchItemFailures: [] });
  assert.equal(calls.length, 3);
  assert.equal(calls[1].body, calls[2].body);
  assert.equal(
    calls[1].headers["Idempotency-Key"],
    createHash("sha256").update(calls[1].body).digest("hex"),
  );
  assert.equal(calls[0].redirect, "error");
  assert.equal(calls[0].headers.Authorization, "Bearer synthetic-token");
});
test("tampered bytes submit hash mismatch without running analyzer", async () => {
  let analyzed = false;
  let result;
  const handler = createSqsHandler({
    ...options,
    analyze: async () => {
      analyzed = true;
      throw Error();
    },
    fetch: async (url, init) => {
      if (url.endsWith("/file"))
        return new Response("{}", {
          headers: {
            "X-Input-Sha256": hash,
            "X-Lease-Expires-At": new Date(Date.now() + 60000).toISOString(),
          },
        });
      result = JSON.parse(init.body);
      return new Response("{}", { status: 201 });
    },
  });
  assert.deepEqual(await handler(event(), context), { batchItemFailures: [] });
  assert.equal(analyzed, false);
  assert.equal(result.error.code, "hash_mismatch");
});
test("malformed messages retry independently; event URLs are rejected", async () => {
  let requests = 0;
  const handler = createSqsHandler({
    ...options,
    fetch: async () => {
      requests++;
      return new Response(JSON.stringify({ code: "ATTEMPT_EXPIRED" }), {
        status: 410,
      });
    },
  });
  const result = await handler(
    {
      Records: [
        ...event({ ...message, url: "https://evil.test" }).Records,
        { messageId: "expired", body: JSON.stringify(message) },
      ],
    },
    context,
  );
  assert.deepEqual(result, {
    batchItemFailures: [{ itemIdentifier: "record-1" }],
  });
  assert.equal(requests, 1);
});
test("heartbeat cancellation aborts analyzer and does not submit stale result", async () => {
  let aborted = false;
  let puts = 0;
  const handler = createSqsHandler({
    ...options,
    heartbeatMs: 5,
    analyze: async (_input, signal) =>
      new Promise((_resolve, reject) =>
        signal.addEventListener(
          "abort",
          () => {
            aborted = true;
            reject(signal.reason);
          },
          { once: true },
        ),
      ),
    fetch: async (url) => {
      if (url.endsWith("/file")) return file();
      if (url.endsWith("/heartbeat"))
        return new Response(JSON.stringify({ code: "TASK_CANCELLED" }), {
          status: 409,
        });
      puts++;
      throw Error();
    },
  });
  assert.deepEqual(await handler(event(), context), { batchItemFailures: [] });
  assert.equal(aborted, true);
  assert.equal(puts, 0);
});
test("authentication failure is retained for queue retry", async () => {
  const handler = createSqsHandler({
    ...options,
    fetch: async () => new Response(null, { status: 401 }),
  });
  assert.deepEqual(await handler(event(), context), {
    batchItemFailures: [{ itemIdentifier: "record-1" }],
  });
});
test("analysis timeout submits timed_out while lease remains active", async () => {
  let result;
  const handler = createSqsHandler({
    ...options,
    analysisTimeoutMs: 5,
    analyze: async (_input, signal) =>
      new Promise((_resolve, reject) =>
        signal.addEventListener("abort", () => reject(signal.reason), {
          once: true,
        }),
      ),
    fetch: async (url, init) => {
      if (url.endsWith("/file")) return file();
      result = JSON.parse(init.body);
      return new Response("{}", { status: 201 });
    },
  });
  assert.deepEqual(await handler(event(), context), { batchItemFailures: [] });
  assert.equal(result.outcome, "timed_out");
  assert.equal(result.error.code, "assessment_timeout");
});
test("unsafe configured backend origin is rejected before any request", () => {
  for (const baseUrl of [
    "http://worker.test",
    "https://u:p@worker.test",
    "https://worker.test/path",
    "https://worker.test/?q=x",
  ])
    assert.throws(() => createSqsHandler({ ...options, baseUrl }));
});
test("comparison queue dispatch verifies both assessment identities", async () => {
  const comparisonMessage = {
    contractVersion: "1.0.0",
    taskKind: "assessment_comparison",
    taskId: id,
    attemptId: id,
    baseScanRunId: id,
    targetScanRunId: id,
    baseInputSha256: hash,
    targetInputSha256: hash,
    attemptNumber: 1,
    maxAttempts: 3,
    enqueuedAt: message.enqueuedAt,
  };
  let submitted;
  const handler = createSqsHandler({
    ...options,
    analyze: async (input) => {
      assert.equal(input.kind, "assessment_comparison");
      assert.equal(input.before.inputSha256, hash);
      return { comparison: { status: "inconclusive" } };
    },
    fetch: async (url, init) => {
      if (url.includes("/assessments/"))
        return new Response(JSON.stringify({ inputSha256: hash }), {
          headers: {
            "X-Input-Sha256": hash,
            "X-Scan-Run-Id": id,
            "X-Lease-Expires-At": new Date(Date.now() + 60000).toISOString(),
          },
        });
      submitted = JSON.parse(init.body);
      return new Response("{}", { status: 201 });
    },
  });
  assert.deepEqual(await handler(event(comparisonMessage), context), {
    batchItemFailures: [],
  });
  assert.equal(submitted.taskKind, "assessment_comparison");
  assert.equal(submitted.outcome, "completed");
  assert.equal("versions" in submitted, false);
});
test("assessment error is submitted as failed instead of invalid completed inspection", async () => {
  let submitted;
  const handler = createSqsHandler({
    ...options,
    analyze: async () => ({
      inspection: {
        assessment: {
          status: "error",
          code: "invalid_input",
          inputDiagnosis: { code: "duplicate_key" },
        },
      },
      versions: {},
    }),
    fetch: async (url, init) => {
      if (url.endsWith("/file")) return file();
      submitted = JSON.parse(init.body);
      return new Response("{}", { status: 201 });
    },
  });
  assert.deepEqual(await handler(event(), context), { batchItemFailures: [] });
  assert.equal(submitted.outcome, "failed");
  assert.equal(submitted.error.code, "duplicate_key");
  assert.equal("inspection" in submitted, false);
});
test("unknown API route rejection remains in partial batch failures", async () => {
  const handler = createSqsHandler({
    ...options,
    fetch: async () =>
      new Response(JSON.stringify({ code: "NOT_FOUND" }), { status: 404 }),
  });
  assert.deepEqual(await handler(event(), context), {
    batchItemFailures: [{ itemIdentifier: "record-1" }],
  });
});
test("stream size limit stops analyzer even without content-length", async () => {
  let submitted;
  let analyzed = false;
  const handler = createSqsHandler({
    ...options,
    maxFileBytes: 8,
    analyze: async () => {
      analyzed = true;
      throw Error();
    },
    fetch: async (url, init) => {
      if (url.endsWith("/file")) return file();
      submitted = JSON.parse(init.body);
      return new Response("{}", { status: 201 });
    },
  });
  assert.deepEqual(await handler(event(), context), { batchItemFailures: [] });
  assert.equal(analyzed, false);
  assert.equal(submitted.error.code, "file_too_large");
});
test("private HTTP requires explicit opt-in and private IPv4 literal", () => {
  assert.doesNotThrow(() =>
    createSqsHandler({
      ...options,
      baseUrl: "http://10.0.1.2:8080",
      allowPrivateHttp: true,
    }),
  );
  assert.throws(() =>
    createSqsHandler({
      ...options,
      baseUrl: "http://example.test",
      allowPrivateHttp: true,
    }),
  );
  assert.throws(() =>
    createSqsHandler({
      ...options,
      baseUrl: "http://8.8.8.8",
      allowPrivateHttp: true,
    }),
  );
});
test("production entry rejects wrong queue and non-SQS invocations before HTTP", async () => {
  const { handler } = await import("../dist/lambda/handler.js");
  const old = process.env.WORKER_SQS_QUEUE_ARN;
  process.env.WORKER_SQS_QUEUE_ARN =
    "arn:aws:sqs:ap-northeast-2:123456789012:synthetic-queue";
  try {
    await assert.rejects(
      handler(event(), context),
      /Unexpected Lambda event source/,
    );
    await assert.rejects(
      handler(
        {
          Records: [
            {
              ...event().Records[0],
              eventSource: "aws:sqs",
              eventSourceARN:
                "arn:aws:sqs:ap-northeast-2:123456789012:wrong-queue",
            },
          ],
        },
        context,
      ),
      /Unexpected Lambda event source/,
    );
  } finally {
    if (old === undefined) delete process.env.WORKER_SQS_QUEUE_ARN;
    else process.env.WORKER_SQS_QUEUE_ARN = old;
  }
});

test("private HTTP rejects DNS names that begin with RFC1918 prefixes", () => {
  for (const host of [
    "10.attacker.example",
    "192.168.attacker.example",
    "172.16.attacker.example",
  ]) {
    assert.throws(() =>
      createSqsHandler({
        ...options,
        baseUrl: `http://${host}`,
        allowPrivateHttp: true,
      }),
    );
  }
});
