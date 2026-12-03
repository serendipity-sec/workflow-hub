import { createHash } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { z } from "zod";
import { versions } from "../contracts/contract.js";
import { staticVersions } from "../contracts/static-contract.js";

export type AnalysisInput =
  | { kind: "security_scan"; bytes: Uint8Array }
  | { kind: "assessment_comparison"; before: unknown; after: unknown };
export type AnalysisOutput =
  | { inspection: unknown; versions: Record<string, string> }
  | { comparison: unknown };
export const defaultVersions = {
  contractVersion: "1.0.0",
  inspectionVersion: "1.1.0",
  assessmentVersion: "1.1.0",
  engineVersion: "0.11.2",
  rulesVersion: staticVersions.rules,
  adapterVersion: versions.adapter,
};
const common = {
  contractVersion: z.literal("1.0.0"),
  taskId: z.uuid(),
  attemptId: z.uuid(),
  attemptNumber: z.number().int().positive(),
  maxAttempts: z.number().int().positive(),
  enqueuedAt: z.iso.datetime({ offset: true }),
};
const sha = z.string().regex(/^[a-f0-9]{64}$/);
const messageSchema = z
  .discriminatedUnion("taskKind", [
    z.strictObject({
      ...common,
      taskKind: z.literal("security_scan"),
      scanRunId: z.uuid(),
      workflowVersionId: z.uuid(),
      inputSha256: sha,
      sizeBytes: z.number().int().nonnegative(),
    }),
    z.strictObject({
      ...common,
      taskKind: z.literal("assessment_comparison"),
      baseScanRunId: z.uuid(),
      targetScanRunId: z.uuid(),
      baseInputSha256: sha,
      targetInputSha256: sha,
    }),
  ])
  .refine((m) => m.attemptNumber <= m.maxAttempts);
type Message = z.infer<typeof messageSchema>;
export type SqsEvent = { Records: { messageId: string; body: string }[] };
export type LambdaContext = { getRemainingTimeInMillis(): number };
export type AdapterOptions = {
  baseUrl: string;
  token: string;
  analyze(input: AnalysisInput, signal: AbortSignal): Promise<AnalysisOutput>;
  fetch?: typeof fetch;
  versions?: Record<string, string>;
  heartbeatMs?: number;
  requestTimeoutMs?: number;
  analysisTimeoutMs?: number;
  maxFileBytes?: number;
  maxAssessmentBytes?: number;
  maxResultBytes?: number;
};
class HttpFailure extends Error {
  constructor(
    readonly status: number,
    readonly code?: string,
    readonly retryAfterMs = 0,
    readonly attemptTerminal = false,
  ) {
    super("Worker API rejected request");
  }
}
function retryAfterMs(header: string | null): number {
  if (!header) return 0;
  const milliseconds = /^\d+$/.test(header)
    ? Number(header) * 1000
    : Date.parse(header) - Date.now();
  return Number.isNaN(milliseconds) ? 0 : Math.max(0, milliseconds);
}
class WorkFailure extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}
class TransportFailure extends Error {
  constructor(cause: unknown) {
    super("Worker API transport failed", { cause });
  }
}
function terminalAttemptFailure(error: unknown): boolean {
  return (
    error instanceof HttpFailure &&
    [404, 409, 410].includes(error.status) &&
    (error.code !== "TASK_NOT_RUNNABLE" || error.attemptTerminal) &&
    [
      "TASK_ATTEMPT_NOT_FOUND",
      "TASK_CANCELLED",
      "TASK_NOT_RUNNABLE",
      "ATTEMPT_NOT_ACTIVE",
      "ATTEMPT_EXPIRED",
    ].includes(error.code ?? "")
  );
}
const hash = (body: Uint8Array | string) =>
  createHash("sha256").update(body).digest("hex");
async function bounded(
  response: Response,
  limit: number,
  code = "assessment_output_limit",
): Promise<Uint8Array> {
  if (Number(response.headers.get("content-length")) > limit) {
    await response.body?.cancel();
    throw new WorkFailure(code);
  }
  const reader = response.body?.getReader();
  if (!reader) return new Uint8Array();
  const parts: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) break;
      size += next.value.length;
      if (size > limit) throw new WorkFailure(code);
      parts.push(next.value);
    }
  } finally {
    await reader.cancel();
  }
  return Buffer.concat(parts, size);
}
export function createSqsHandler(options: AdapterOptions) {
  const base = new URL(options.baseUrl);
  if (
    base.protocol !== "https:" ||
    base.username ||
    base.password ||
    base.search ||
    base.hash ||
    base.pathname !== "/"
  )
    throw new Error("WORKER_API_BASE_URL must be an HTTPS origin");
  if (!options.token || /[\s\x00-\x1f\x7f]/u.test(options.token))
    throw new Error("Invalid worker token configuration");
  const transport = options.fetch ?? fetch;
  async function processMessage(message: Message, context: LambdaContext) {
    const controller = new AbortController();
    let lease = Infinity;
    let stopped = false;
    const reserve = 5000;
    const duration = context.getRemainingTimeInMillis() - reserve;
    if (duration <= 0) throw new Error("Insufficient invocation time");
    const deadline = setTimeout(
      () => controller.abort(new WorkFailure("assessment_timeout")),
      duration,
    );
    const root = `${base.origin}/internal/worker/v1/${message.taskKind === "security_scan" ? "tasks" : "comparison-tasks"}/${message.taskId}/attempts/${message.attemptId}`;
    async function request(path: string, method = "GET", body?: string) {
      controller.signal.throwIfAborted();
      // An already dispatched heartbeat may have extended the server lease while
      // its response is still in flight. Settle that bounded request before
      // deciding whether another operation may use the latest confirmed lease.
      if (Date.now() >= lease && path !== "/heartbeat") await heartbeatWork;
      controller.signal.throwIfAborted();
      if (Date.now() >= lease) throw new WorkFailure("lease_expired");
      const signal = AbortSignal.any([
        controller.signal,
        AbortSignal.timeout(options.requestTimeoutMs ?? 10000),
      ]);
      const response = await transport(root + path, {
        method,
        redirect: "error",
        signal,
        headers: {
          Authorization: `Bearer ${options.token}`,
          ...(body
            ? {
                "Content-Type": "application/json",
                "Idempotency-Key": hash(body),
              }
            : {}),
        },
        ...(body ? { body } : {}),
      }).catch((error: unknown) => {
        throw new TransportFailure(error);
      });
      if (!response.ok) {
        let code: string | undefined;
        try {
          const error = JSON.parse(
            Buffer.from(await bounded(response, 8192)).toString("utf8"),
          );
          if (typeof error.code === "string") code = error.code;
        } catch {
          /* Unrecognized API failures remain retryable. */
        }
        throw new HttpFailure(
          response.status,
          code,
          retryAfterMs(response.headers.get("Retry-After")),
          response.headers.get("X-Attempt-Terminal") === "true",
        );
      }
      return response;
    }
    function updateLease(value: string | null) {
      const parsed = value ? Date.parse(value) : NaN;
      if (!Number.isFinite(parsed)) throw new WorkFailure("lease_expired");
      // A slow download can arrive after a heartbeat with a newer confirmed lease.
      // Infinity is only the pre-start sentinel, never a server-issued expiration.
      const next = Number.isFinite(lease) ? Math.max(lease, parsed) : parsed;
      if (next <= Date.now()) throw new WorkFailure("lease_expired");
      lease = next;
    }
    let heartbeat: ReturnType<typeof setTimeout> | undefined;
    let heartbeatWork: Promise<void> | undefined;
    function schedule() {
      if (stopped) return;
      heartbeat = setTimeout(
        () => {
          heartbeatWork = (async () => {
            try {
              const r = await request("/heartbeat", "POST");
              const data = JSON.parse(
                Buffer.from(await bounded(r, 16384)).toString("utf8"),
              );
              if (
                data.data.taskId !== message.taskId ||
                data.data.attemptId !== message.attemptId
              )
                throw new WorkFailure("invalid_configuration");
              updateLease(data.data.leaseExpiresAt);
              schedule();
            } catch (error) {
              controller.abort(error);
            }
          })();
        },
        Math.max(
          1,
          Math.min(options.heartbeatMs ?? 25000, lease - Date.now() - 1000),
        ),
      );
    }
    let started = false;
    const envelope: Record<string, unknown> = {
      contractVersion: "1.0.0",
      taskId: message.taskId,
      attemptId: message.attemptId,
      ...(message.taskKind === "security_scan"
        ? {
            scanRunId: message.scanRunId,
            workflowVersionId: message.workflowVersionId,
            inputSha256: message.inputSha256,
            versions: options.versions ?? defaultVersions,
          }
        : {
            taskKind: message.taskKind,
            baseScanRunId: message.baseScanRunId,
            targetScanRunId: message.targetScanRunId,
          }),
    };
    try {
      try {
        let input: AnalysisInput;
        if (message.taskKind === "security_scan") {
          const response = await request("/file");
          started = true;
          updateLease(response.headers.get("X-Lease-Expires-At"));
          schedule();
          const bytes = await bounded(
            response,
            options.maxFileBytes ?? 262144,
            "file_too_large",
          ).catch((error: unknown) => {
            if (error instanceof WorkFailure) throw error;
            throw new TransportFailure(error);
          });
          if (message.sizeBytes > (options.maxFileBytes ?? 262144))
            throw new WorkFailure("file_too_large");
          if (
            response.headers.get("X-Input-Sha256") !== message.inputSha256 ||
            bytes.length !== message.sizeBytes ||
            hash(bytes) !== message.inputSha256
          )
            throw new WorkFailure("hash_mismatch");
          input = { kind: "security_scan", bytes };
        } else {
          const download = async (side: "before" | "after") => {
            const response = await request(`/assessments/${side}`);
            started = true;
            const expiration = response.headers.get("X-Lease-Expires-At");
            const now = Date.now();
            if (
              side === "after" &&
              now >= lease &&
              expiration &&
              Date.parse(expiration) <= now
            )
              await heartbeatWork;
            controller.signal.throwIfAborted();
            updateLease(expiration);
            if (side === "before") schedule();
            const expectedHash =
              side === "before"
                ? message.baseInputSha256
                : message.targetInputSha256;
            const expectedId =
              side === "before"
                ? message.baseScanRunId
                : message.targetScanRunId;
            if (
              response.headers.get("X-Input-Sha256") !== expectedHash ||
              response.headers.get("X-Scan-Run-Id") !== expectedId
            )
              throw new WorkFailure("hash_mismatch");
            const bytes = await bounded(
              response,
              options.maxAssessmentBytes ?? 2097152,
            ).catch((error: unknown) => {
              if (error instanceof WorkFailure) throw error;
              throw new TransportFailure(error);
            });
            const value = JSON.parse(
              new TextDecoder("utf-8", { fatal: true }).decode(bytes),
            );
            if (value.inputSha256 !== expectedHash)
              throw new WorkFailure("hash_mismatch");
            return value as unknown;
          };
          input = {
            kind: "assessment_comparison",
            before: await download("before"),
            after: await download("after"),
          };
        }
        const analysisSignal = AbortSignal.any([
          controller.signal,
          AbortSignal.timeout(options.analysisTimeoutMs ?? 180000),
        ]);
        let output: AnalysisOutput;
        try {
          output = await options.analyze(input, analysisSignal);
        } catch (error) {
          controller.signal.throwIfAborted();
          if (analysisSignal.aborted && !controller.signal.aborted)
            throw new WorkFailure("assessment_timeout");
          throw error;
        }
        controller.signal.throwIfAborted();
        if (message.taskKind === "security_scan" && "inspection" in output) {
          const inspection = output.inspection as {
            assessment?: {
              status?: string;
              code?: string;
              inputDiagnosis?: { code?: string };
            };
          };
          if (inspection.assessment?.status === "error") {
            const code =
              inspection.assessment.inputDiagnosis?.code ??
              inspection.assessment.code ??
              "sandbox_failed";
            Object.assign(envelope, { versions: output.versions });
            throw new WorkFailure(code);
          }
          Object.assign(envelope, {
            outcome: "completed",
            inspection: output.inspection,
            versions: output.versions,
          });
        } else if (
          message.taskKind === "assessment_comparison" &&
          "comparison" in output
        )
          Object.assign(envelope, {
            outcome: "completed",
            comparison: output.comparison,
          });
        else throw new WorkFailure("invalid_configuration");
      } catch (error) {
        if (terminalAttemptFailure(error)) throw error;
        controller.signal.throwIfAborted();
        if (
          error instanceof HttpFailure ||
          error instanceof TransportFailure ||
          !started
        )
          throw error;
        const code =
          error instanceof WorkFailure
            ? error.code
            : error instanceof Error && error.message === "analysis_timeout"
              ? "assessment_timeout"
              : error instanceof Error &&
                  error.message === "analysis_output_limit"
                ? "assessment_output_limit"
                : "sandbox_failed";
        Object.assign(envelope, {
          outcome: code === "assessment_timeout" ? "timed_out" : "failed",
          error: {
            code,
            retryable: [
              "sandbox_failed",
              "sandbox_unavailable",
              "file_access",
            ].includes(code),
          },
        });
      }
      let body = JSON.stringify(envelope);
      const limit =
        options.maxResultBytes ??
        (message.taskKind === "security_scan" ? 6291456 : 3145728);
      if (Buffer.byteLength(body) > limit) {
        delete envelope.inspection;
        delete envelope.comparison;
        Object.assign(envelope, {
          outcome: "failed",
          error: {
            code:
              message.taskKind === "security_scan"
                ? "assessment_output_limit"
                : "comparison_output_limit",
            retryable: false,
          },
        });
        body = JSON.stringify(envelope);
      }
      // Same bytes and key for ambiguous transport retries; never rerun analysis here.
      for (let attempt = 0; ; attempt++) {
        try {
          await (await request("/result", "PUT", body)).body?.cancel();
          break;
        } catch (error) {
          if (terminalAttemptFailure(error)) throw error;
          controller.signal.throwIfAborted();
          if (
            attempt >= 1 ||
            error instanceof WorkFailure ||
            (error instanceof HttpFailure &&
              error.status < 500 &&
              error.status !== 429)
          )
            throw error;
          if (error instanceof HttpFailure && error.retryAfterMs > 0) {
            const wait = error.retryAfterMs;
            if (
              wait >= lease - Date.now() ||
              wait >= context.getRemainingTimeInMillis() - reserve
            )
              throw error;
            try {
              await delay(wait, undefined, { signal: controller.signal });
            } finally {
              controller.signal.throwIfAborted();
            }
          }
        }
      }
    } finally {
      stopped = true;
      if (heartbeat) clearTimeout(heartbeat);
      clearTimeout(deadline);
      controller.abort();
      await heartbeatWork;
    }
  }
  return async (event: SqsEvent, context: LambdaContext) => {
    const batchItemFailures: { itemIdentifier: string }[] = [];
    for (const record of event.Records) {
      try {
        if (Buffer.byteLength(record.body) > 16384)
          throw new Error("Oversized queue message");
        await processMessage(
          messageSchema.parse(JSON.parse(record.body)),
          context,
        );
      } catch (error) {
        if (!terminalAttemptFailure(error))
          batchItemFailures.push({ itemIdentifier: record.messageId });
      }
    }
    return { batchItemFailures };
  };
}
