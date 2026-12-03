import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { assessmentLimits } from "../contracts/assessment-contract.js";
import { limits } from "../contracts/contract.js";
import { staticVersions } from "../contracts/static-contract.js";
import { inspectionSchema } from "../service/inspection.js";
import { assessmentComparisonSchema } from "../assessment/assessment-compare.js";
import type { AnalysisInput, AnalysisOutput } from "./adapter.js";

const inputLimit = 5 * 1024 * 1024;
const outputLimit = 6 * 1024 * 1024;

/** Separate address space and deadline, not a substitute for Lambda IAM/VPC controls. */
export async function runIsolatedAnalysis(
  input: AnalysisInput,
  signal: AbortSignal,
): Promise<AnalysisOutput> {
  if (signal.aborted) throw new Error("analysis_cancelled");
  if (
    input.kind === "security_scan" &&
    input.bytes.byteLength > limits.fileBytes
  )
    throw new Error("input_limit");
  const encoded = JSON.stringify(
    input.kind === "security_scan"
      ? {
          kind: input.kind,
          workflow: Buffer.from(input.bytes).toString("base64"),
        }
      : input,
  );
  if (Buffer.byteLength(encoded) > inputLimit) throw new Error("input_limit");
  const directory = await mkdtemp(join(tmpdir(), "worker-lambda-"));
  try {
    const raw = await new Promise<string>((resolve, reject) => {
      // Deliberate allowlist: the analyzer never receives the backend bearer token,
      // AWS credentials, runtime API address, or optional model configuration.
      const env: NodeJS.ProcessEnv = {
        PATH:
          process.platform === "win32"
            ? process.env.PATH
            : "/usr/local/bin:/usr/bin:/bin",
        TMPDIR: directory,
        TMP: directory,
        TEMP: directory,
        PYTHONDONTWRITEBYTECODE: "1",
        OMP_NUM_THREADS: "1",
        OPENBLAS_NUM_THREADS: "1",
        MKL_NUM_THREADS: "1",
        GOMAXPROCS: "1",
      };
      if (process.platform === "win32") env.SystemRoot = process.env.SystemRoot;
      const child = spawn(
        process.execPath,
        [
          "--max-old-space-size=256",
          fileURLToPath(new URL("./child-entry.js", import.meta.url)),
        ],
        {
          env,
          cwd: directory,
          windowsHide: true,
          detached: process.platform !== "win32",
          stdio: ["pipe", "pipe", "pipe"],
        },
      );
      const chunks: Buffer[] = [];
      let size = 0;
      let stderrSize = 0;
      let failure: string | undefined;
      const terminate = () => {
        if (child.pid && process.platform !== "win32") {
          try {
            process.kill(-child.pid, "SIGKILL");
          } catch {
            /* already reaped */
          }
        } else child.kill("SIGKILL");
      };
      const stop = (code: string) => {
        failure ??= code;
        terminate();
      };
      const abort = () => stop("analysis_cancelled");
      const timer = setTimeout(
        () => stop("analysis_timeout"),
        assessmentLimits.timeoutMs,
      );
      signal.addEventListener("abort", abort, { once: true });
      child.stdout.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > outputLimit) stop("analysis_output_limit");
        else chunks.push(chunk);
      });
      child.stderr.on("data", (chunk: Buffer) => {
        stderrSize += chunk.length;
        if (stderrSize > 8192) stop("analysis_failed");
      });
      child.on("error", () => {
        failure ??= "analysis_failed";
      });
      child.stdin.on("error", () => {
        failure ??= "analysis_failed";
      });
      child.on("close", (code) => {
        clearTimeout(timer);
        signal.removeEventListener("abort", abort);
        // Native grandchildren must not survive completion or a killed analyzer.
        terminate();
        if (failure || code !== 0)
          reject(new Error(failure ?? "analysis_failed"));
        else resolve(Buffer.concat(chunks).toString("utf8"));
      });
      if (signal.aborted) abort();
      else child.stdin.end(encoded);
    });
    const result: unknown = JSON.parse(raw);
    if (!result || typeof result !== "object")
      throw new Error("invalid_analysis_result");
    if (
      input.kind === "security_scan" &&
      "inspection" in result &&
      "versions" in result
    ) {
      const inspection = inspectionSchema.parse(result.inspection);
      return {
        inspection,
        versions: {
          contractVersion: "1.0.0",
          inspectionVersion: inspection.inspectionVersion,
          assessmentVersion: inspection.assessment.assessmentVersion,
          engineVersion: inspection.assessment.engineVersion,
          rulesVersion: staticVersions.rules,
          adapterVersion: staticVersions.adapter,
        },
      };
    }
    if (input.kind === "assessment_comparison" && "comparison" in result)
      return {
        comparison: assessmentComparisonSchema.parse(result.comparison),
      };
    throw new Error("invalid_analysis_result");
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}
