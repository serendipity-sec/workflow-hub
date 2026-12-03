import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createSqsHandler } from "../dist/lambda/adapter.js";
import { runIsolatedAnalysis } from "../dist/lambda/subprocess.js";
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
test("a throttled result retries the same bytes unless Retry-After exceeds the invocation", async () => {
  for (const [retryAfter, expected] of [
    ["0", 2],
    ["45", 1],
  ]) {
    const puts = [];
    let analyses = 0;
    const handler = createSqsHandler({
      ...options,
      analyze: async (input) => {
        analyses++;
        return options.analyze(input);
      },
      fetch: async (url, init) => {
        if (url.endsWith("/file")) return file();
        puts.push([init.body, init.headers["Idempotency-Key"]]);
        return puts.length === 1
          ? new Response("{}", {
              status: 429,
              headers: { "Retry-After": retryAfter },
            })
          : new Response("{}", { status: 201 });
      },
    });
    const result = await handler(event(), context);
    assert.equal(analyses, 1);
    assert.equal(puts.length, expected);
    if (expected === 2) assert.deepEqual(puts[0], puts[1]);
    assert.deepEqual(
      result.batchItemFailures,
      expected === 2 ? [] : [{ itemIdentifier: "record-1" }],
    );
  }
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
            reject(new Error("analysis_cancelled"));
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

test("PR71: actual analysis subprocess preserves terminal heartbeat errors and retries auth failures", async () => {
  for (const [status, code, expected] of [
    [409, "TASK_CANCELLED", []],
    [410, "ATTEMPT_EXPIRED", []],
    [401, "UNAUTHORIZED", [{ itemIdentifier: "record-1" }]],
    [409, "UNKNOWN_CONFLICT", [{ itemIdentifier: "record-1" }]],
  ]) {
    let analyzed = false;
    let stopped = false;
    const calls = [];
    const handler = createSqsHandler({
      ...options,
      heartbeatMs: 1,
      analyze: async (input, signal) => {
        analyzed = true;
        try {
          return await runIsolatedAnalysis(input, signal);
        } finally {
          stopped = true;
        }
      },
      fetch: async (url, init) => {
        calls.push(init.method + " " + url.split("/").at(-1));
        if (url.endsWith("/file")) return file();
        assert.ok(url.endsWith("/heartbeat"));
        return new Response(JSON.stringify({ code }), { status });
      },
    });
    assert.deepEqual(await handler(event(), context), {
      batchItemFailures: expected,
    });
    assert.equal(analyzed, true);
    assert.equal(stopped, true);
    assert.deepEqual(calls, ["GET file", "POST heartbeat"]);
  }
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
test("lost claim response keeps an in-progress scan message retryable", async () => {
  let claims = 0;
  let analyses = 0;
  const handler = createSqsHandler({
    ...options,
    analyze: async () => {
      analyses++;
      return options.analyze();
    },
    fetch: async () => {
      claims++;
      if (claims === 1) throw new Error("response lost after server claim");
      return Response.json({ code: "TASK_IN_PROGRESS" }, { status: 409 });
    },
  });
  const failure = { batchItemFailures: [{ itemIdentifier: "record-1" }] };
  assert.deepEqual(await handler(event(), context), failure);
  assert.deepEqual(await handler(event(), context), failure);
  assert.equal(analyses, 0);
});
test("lost comparison claim response keeps the message retryable", async () => {
  const comparison = {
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
    enqueuedAt: "2026-12-03T00:00:00Z",
  };
  let claims = 0;
  const handler = createSqsHandler({
    ...options,
    fetch: async () => {
      claims++;
      if (claims === 1) throw new Error("response lost after server claim");
      return Response.json({ code: "TASK_IN_PROGRESS" }, { status: 409 });
    },
  });
  const failure = { batchItemFailures: [{ itemIdentifier: "record-1" }] };
  assert.deepEqual(await handler(event(comparison), context), failure);
  assert.deepEqual(await handler(event(comparison), context), failure);
});
test("a completed duplicate scan message is acknowledged", async () => {
  const handler = createSqsHandler({
    ...options,
    fetch: async () =>
      Response.json(
        { code: "TASK_NOT_RUNNABLE" },
        { status: 409, headers: { "X-Attempt-Terminal": "true" } },
      ),
  });
  assert.deepEqual(await handler(event(), context), { batchItemFailures: [] });
});
test("a legacy backend's ambiguous non-runnable response stays retryable", async () => {
  const handler = createSqsHandler({
    ...options,
    fetch: async () =>
      Response.json({ code: "TASK_NOT_RUNNABLE" }, { status: 409 }),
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

test("comparison download transport failures remain queue failures before analysis", async () => {
  const comparison = {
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
  for (const failure of ["fetch", "stream", "503"]) {
    let submitted = false,
      analyzed = false;
    const handler = createSqsHandler({
      ...options,
      analyze: async () => {
        analyzed = true;
        return { comparison: {} };
      },
      fetch: async (url) => {
        if (url.endsWith("/result")) {
          submitted = true;
          return new Response("{}", { status: 201 });
        }
        if (url.endsWith("/after") && failure === "fetch")
          throw new TypeError("network");
        if (url.endsWith("/after") && failure === "503")
          return new Response("{}", { status: 503 });
        const body =
          url.endsWith("/after") && failure === "stream"
            ? new ReadableStream({
                start(controller) {
                  controller.error(new TypeError("network"));
                },
              })
            : JSON.stringify({ inputSha256: hash });
        return new Response(body, {
          headers: {
            "X-Input-Sha256": hash,
            "X-Scan-Run-Id": id,
            "X-Lease-Expires-At": new Date(Date.now() + 60000).toISOString(),
          },
        });
      },
    });
    assert.deepEqual(
      await handler(event(comparison), context),
      {
        batchItemFailures: [{ itemIdentifier: "record-1" }],
      },
      failure,
    );
    assert.equal(analyzed, false, failure);
    assert.equal(submitted, false, failure);
  }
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
test("all plaintext backend origins are rejected before a Bearer request", () => {
  for (const baseUrl of [
    "http://10.0.1.2:8080",
    "http://172.16.0.1",
    "http://192.168.1.1",
    "http://example.test",
    "http://8.8.8.8",
  ]) {
    let requests = 0;
    assert.throws(
      () =>
        createSqsHandler({
          ...options,
          baseUrl,
          fetch: async () => {
            requests++;
            throw Error();
          },
        }),
      /HTTPS origin/,
    );
    assert.equal(requests, 0);
  }
});

test("TLS certificate validation failures remain retryable queue failures", async () => {
  let analysis = false;
  const handler = createSqsHandler({
    ...options,
    analyze: async () => {
      analysis = true;
      throw Error();
    },
    fetch: async () => {
      throw new TypeError("fetch failed", {
        cause: Object.assign(new Error("untrusted synthetic CA"), {
          code: "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
        }),
      });
    },
  });
  assert.deepEqual(await handler(event(), context), {
    batchItemFailures: [{ itemIdentifier: "record-1" }],
  });
  assert.equal(analysis, false);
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
test("comparison stale download cannot roll back a newer heartbeat lease", async (t) => {
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const initial = new Date(now + 1000).toISOString(),
    extended = new Date(now + 60000).toISOString();
  const comparison = {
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
  let releaseAfter;
  const afterWait = new Promise((resolve) => {
    releaseAfter = resolve;
  });
  let submitted = false;
  const handler = createSqsHandler({
    ...options,
    heartbeatMs: 1,
    analyze: async () => {
      now += 2000;
      return { comparison: { status: "inconclusive" } };
    },
    fetch: async (url) => {
      if (url.endsWith("/heartbeat")) {
        setImmediate(releaseAfter);
        return new Response(
          JSON.stringify({
            data: { taskId: id, attemptId: id, leaseExpiresAt: extended },
          }),
        );
      }
      if (url.includes("/assessments/")) {
        if (url.endsWith("/after")) await afterWait;
        return new Response(JSON.stringify({ inputSha256: hash }), {
          headers: {
            "X-Input-Sha256": hash,
            "X-Scan-Run-Id": id,
            "X-Lease-Expires-At": initial,
          },
        });
      }
      submitted = true;
      return new Response("{}", { status: 201 });
    },
  });
  assert.deepEqual(await handler(event(comparison), context), {
    batchItemFailures: [],
  });
  assert.equal(submitted, true);
});
test("first finite lease replaces Infinity and still blocks an expired result", async (t) => {
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  let submitted = false;
  const handler = createSqsHandler({
    ...options,
    analyze: async () => {
      now += 2000;
      return { inspection: {}, versions: {} };
    },
    fetch: async (url) => {
      if (url.endsWith("/file"))
        return new Response(bytes, {
          headers: {
            "X-Input-Sha256": hash,
            "X-Lease-Expires-At": new Date(now + 1000).toISOString(),
          },
        });
      submitted = true;
      return new Response("{}", { status: 201 });
    },
  });
  assert.deepEqual(await handler(event(), context), {
    batchItemFailures: [{ itemIdentifier: "record-1" }],
  });
  assert.equal(submitted, false);
});

test("result lease transition settles an in-flight heartbeat before expiry decision", async (t) => {
  for (const outcome of [
    "extended",
    "expired",
    "cancelled",
    "transport_failure",
  ]) {
    let now = Date.now();
    const mocked = t.mock.method(Date, "now", () => now);
    let releaseHeartbeat, heartbeatStarted;
    const started = new Promise((resolve) => {
      heartbeatStarted = resolve;
    });
    const released = new Promise((resolve) => {
      releaseHeartbeat = resolve;
    });
    let resultCalls = 0,
      analysisReturned;
    const returned = new Promise((resolve) => {
      analysisReturned = resolve;
    });
    const handler = createSqsHandler({
      ...options,
      heartbeatMs: 1,
      analyze: async () => {
        await started;
        now += 2000;
        analysisReturned();
        return { inspection: {}, versions: {} };
      },
      fetch: async (url) => {
        if (url.endsWith("/file"))
          return new Response(bytes, {
            headers: {
              "X-Input-Sha256": hash,
              "X-Lease-Expires-At": new Date(now + 1000).toISOString(),
            },
          });
        if (url.endsWith("/heartbeat")) {
          heartbeatStarted();
          await released;
          if (outcome === "cancelled")
            return new Response(JSON.stringify({ code: "TASK_CANCELLED" }), {
              status: 409,
            });
          if (outcome === "transport_failure")
            throw new Error("heartbeat transport failure");
          return new Response(
            JSON.stringify({
              data: {
                taskId: id,
                attemptId: id,
                leaseExpiresAt: new Date(
                  now + (outcome === "extended" ? 60000 : -1),
                ).toISOString(),
              },
            }),
          );
        }
        resultCalls++;
        return new Response("{}", { status: 201 });
      },
    });
    const pending = handler(event(), context);
    await returned;
    await new Promise(setImmediate);
    assert.equal(resultCalls, 0);
    releaseHeartbeat();
    const result = await pending;
    assert.deepEqual(result, {
      batchItemFailures:
        outcome === "extended" || outcome === "cancelled"
          ? []
          : [{ itemIdentifier: "record-1" }],
    });
    assert.equal(resultCalls, outcome === "extended" ? 1 : 0);
    mocked.mock.restore();
  }
});

test("result retry after 502 settles an in-flight heartbeat before expiry decision", async (t) => {
  let now = Date.now();
  const mocked = t.mock.method(Date, "now", () => now);
  let releaseHeartbeat, heartbeatStarted;
  const started = new Promise((resolve) => {
    heartbeatStarted = resolve;
  });
  const released = new Promise((resolve) => {
    releaseHeartbeat = resolve;
  });
  let resultCalls = 0;
  const handler = createSqsHandler({
    ...options,
    heartbeatMs: 1,
    analyze: async () => ({ inspection: {}, versions: {} }),
    fetch: async (url) => {
      if (url.endsWith("/file"))
        return new Response(bytes, {
          headers: {
            "X-Input-Sha256": hash,
            "X-Lease-Expires-At": new Date(now + 1000).toISOString(),
          },
        });
      if (url.endsWith("/heartbeat")) {
        heartbeatStarted();
        await released;
        return new Response(
          JSON.stringify({
            data: {
              taskId: id,
              attemptId: id,
              leaseExpiresAt: new Date(now + 60000).toISOString(),
            },
          }),
        );
      }
      resultCalls++;
      if (resultCalls === 1) {
        await started;
        now += 2000;
        return new Response("bad gateway", { status: 502 });
      }
      return new Response("{}", { status: 201 });
    },
  });
  const pending = handler(event(), context);
  await started;
  await new Promise(setImmediate);
  assert.equal(resultCalls, 1);
  releaseHeartbeat();
  const result = await pending;
  assert.deepEqual(result, { batchItemFailures: [] });
  assert.equal(resultCalls, 2);
  mocked.mock.restore();
});

test("a delayed comparison download can use a pending lease renewal", async (t) => {
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const originalLease = new Date(now + 1000).toISOString();
  const renewedLease = new Date(now + 60000).toISOString();
  const comparison = {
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
  const { promise: renewalStarted, resolve: startRenewal } =
    Promise.withResolvers();
  const { promise: release, resolve: finishRenewal } = Promise.withResolvers();
  let outcome;
  const handler = createSqsHandler({
    ...options,
    heartbeatMs: 1,
    analyze: async () => ({ comparison: { status: "inconclusive" } }),
    fetch: async (url, init) => {
      if (url.endsWith("/heartbeat")) {
        startRenewal();
        await release;
        return Response.json({
          data: { taskId: id, attemptId: id, leaseExpiresAt: renewedLease },
        });
      }
      if (url.includes("/assessments/")) {
        if (url.endsWith("/after")) {
          await renewalStarted;
          now += 2000;
          setImmediate(finishRenewal);
        }
        return Response.json(
          { inputSha256: hash },
          {
            headers: {
              "X-Input-Sha256": hash,
              "X-Scan-Run-Id": id,
              "X-Lease-Expires-At": originalLease,
            },
          },
        );
      }
      outcome = JSON.parse(init.body).outcome;
      return new Response("{}", { status: 201 });
    },
  });
  assert.deepEqual(await handler(event(comparison), context), {
    batchItemFailures: [],
  });
  assert.equal(outcome, "completed");
});

test("cancellation while reading a result error body prevents SQS retry", async () => {
  const { promise: reading, resolve: readError } = Promise.withResolvers();
  let resultCalls = 0;
  const handler = createSqsHandler({
    ...options,
    heartbeatMs: 1,
    analyze: async () => ({ inspection: {}, versions: {} }),
    fetch: async (url, init) => {
      if (url.endsWith("/file"))
        return new Response(bytes, {
          headers: {
            "X-Input-Sha256": hash,
            "X-Lease-Expires-At": new Date(Date.now() + 60000).toISOString(),
          },
        });
      if (url.endsWith("/heartbeat")) {
        await reading;
        return Response.json({ code: "TASK_CANCELLED" }, { status: 409 });
      }
      resultCalls++;
      return new Response(
        new ReadableStream({
          start(stream) {
            init.signal.addEventListener(
              "abort",
              () => stream.error(init.signal.reason),
              { once: true },
            );
            readError();
          },
        }),
        { status: 502 },
      );
    },
  });
  assert.deepEqual(await handler(event(), context), { batchItemFailures: [] });
  assert.equal(resultCalls, 1);
});
