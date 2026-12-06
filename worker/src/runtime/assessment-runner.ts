import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { isAbsolute } from "node:path";
import { limits } from "../contracts/contract.js";
import { readLocalFile, sha256 } from "./worker-io.js";
import {
  assessmentError,
  assessmentLimits,
  assessmentReportSchema,
} from "../contracts/assessment-contract.js";
import type {
  AssessmentBoundary,
  AssessmentFailureCode,
  AssessmentReport,
} from "../contracts/assessment-contract.js";

export interface AssessmentRunOptions {
  dockerExecutable?: string;
  image?: string;
  evidencePath?: string;
  signal?: AbortSignal;
  timeoutMs?: number;
}
export function sandboxArguments(image: string, name: string): string[] {
  if (
    !/^sha256:[a-f0-9]{64}$/.test(image) ||
    !/^worker-assess-[a-f0-9-]{36}$/.test(name)
  )
    throw new Error("invalid_configuration");
  return [
    "run",
    "--rm",
    "--interactive",
    "--pull=never",
    "--name",
    name,
    "--network=none",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--user=65532:65532",
    "--memory=1g",
    "--memory-swap=1g",
    "--pids-limit=96",
    "--cpus=1",
    "--tmpfs=/tmp:rw,noexec,nosuid,size=64m",
    image,
  ];
}
function dockerEnvironment(): NodeJS.ProcessEnv {
  const environment: NodeJS.ProcessEnv = {};
  for (const name of [
    "SystemRoot",
    "SYSTEMROOT",
    "WINDIR",
    "USERPROFILE",
    "HOME",
    "LOCALAPPDATA",
    "APPDATA",
  ])
    if (process.env[name]) environment[name] = process.env[name];
  return environment;
}
const EXPECTED_MEMORY_BYTES = 1024 * 1024 * 1024;
const EXPECTED_PIDS_LIMIT = 96;
const EXPECTED_NANO_CPUS = 1_000_000_000;
const EXPECTED_USER = "65532:65532";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Verifies `docker inspect --type=container` JSON against every required
 * sandbox isolation parameter before starting the container.
 */
export function verifyContainerIsolation(
  rawInspectJson: string,
  expectedImage: string,
): boolean {
  if (!/^sha256:[a-f0-9]{64}$/.test(expectedImage)) return false;
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawInspectJson);
  } catch {
    return false;
  }
  if (!Array.isArray(parsed) || parsed.length !== 1 || !isRecord(parsed[0]))
    return false;
  const container = parsed[0];
  if (container.Image !== expectedImage) return false;
  if (!Array.isArray(container.Mounts) || container.Mounts.length > 0)
    return false;
  if (!isRecord(container.Config) || container.Config.User !== EXPECTED_USER)
    return false;
  if (!isRecord(container.HostConfig)) return false;
  const host = container.HostConfig;
  if (host.NetworkMode !== "none") return false;
  if (host.ReadonlyRootfs !== true) return false;
  if (host.Memory !== EXPECTED_MEMORY_BYTES) return false;
  if (host.MemorySwap !== EXPECTED_MEMORY_BYTES) return false;
  if (host.PidsLimit !== EXPECTED_PIDS_LIMIT) return false;
  if (host.NanoCpus !== EXPECTED_NANO_CPUS) return false;
  if (host.Privileged !== false) return false;
  if (
    !Array.isArray(host.CapDrop) ||
    !host.CapDrop.some(
      (cap) => typeof cap === "string" && cap.toUpperCase() === "ALL",
    )
  )
    return false;
  if (
    host.CapAdd !== null &&
    host.CapAdd !== undefined &&
    (!Array.isArray(host.CapAdd) || host.CapAdd.length > 0)
  )
    return false;
  if (
    host.Binds !== null &&
    host.Binds !== undefined &&
    (!Array.isArray(host.Binds) || host.Binds.length > 0)
  )
    return false;
  if (!isRecord(host.Tmpfs)) return false;
  const tmpfsKeys = Object.keys(host.Tmpfs);
  if (tmpfsKeys.length !== 1 || tmpfsKeys[0] !== "/tmp") return false;
  const tmpfsOpts = host.Tmpfs["/tmp"];
  if (typeof tmpfsOpts !== "string") return false;
  const tmpfsTokens = new Set(tmpfsOpts.split(",").map((part) => part.trim()));
  if (
    !tmpfsTokens.has("noexec") ||
    !tmpfsTokens.has("nosuid") ||
    !tmpfsTokens.has("size=64m")
  )
    return false;
  if (host.PidMode !== undefined && host.PidMode !== "") return false;
  if (host.UTSMode !== undefined && host.UTSMode !== "") return false;
  if (
    host.IpcMode !== undefined &&
    !["", "private", "shareable"].includes(String(host.IpcMode))
  )
    return false;
  if (
    !Array.isArray(host.SecurityOpt) ||
    !host.SecurityOpt.every((opt): opt is string => typeof opt === "string")
  )
    return false;
  const hasNoNewPrivs = host.SecurityOpt.some(
    (opt) => opt === "no-new-privileges" || opt === "no-new-privileges:true",
  );
  const hasWeakenedOpt = host.SecurityOpt.some((opt) => {
    const normalized = opt.toLowerCase();
    return (
      normalized === "no-new-privileges:false" ||
      normalized === "no-new-privileges=false" ||
      normalized.endsWith("=unconfined") ||
      normalized.endsWith(":unconfined")
    );
  });
  if (!hasNoNewPrivs || hasWeakenedOpt) return false;
  return true;
}

async function inspectContainer(
  executable: string,
  name: string,
  expectedImage: string,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<boolean> {
  if (signal?.aborted) return false;
  return new Promise((resolve) => {
    const child = spawn(executable, ["inspect", "--type=container", name], {
      shell: false,
      windowsHide: true,
      env: dockerEnvironment(),
      stdio: ["ignore", "pipe", "pipe"],
    });
    const chunks: Buffer[] = [];
    let size = 0;
    let failed = false;
    const stop = () => {
      failed = true;
      child.kill("SIGKILL");
    };
    const timer = setTimeout(
      stop,
      Math.min(10_000, Math.max(1, Math.ceil(timeoutMs))),
    );
    signal?.addEventListener("abort", stop, { once: true });
    if (signal?.aborted) stop();
    child.stdout.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > 256 * 1024) stop();
      else chunks.push(chunk);
    });
    child.stderr.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > 256 * 1024) stop();
    });
    child.on("error", () => {
      failed = true;
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", stop);
      if (failed || code !== 0) {
        resolve(false);
        return;
      }
      resolve(
        verifyContainerIsolation(
          Buffer.concat(chunks).toString("utf8"),
          expectedImage,
        ),
      );
    });
  });
}

async function createContainer(
  executable: string,
  image: string,
  name: string,
): Promise<"created" | "failed" | "uncertain"> {
  const args = sandboxArguments(image, name);
  args[0] = "create";
  return new Promise((resolve) => {
    const child = spawn(executable, args, {
      shell: false,
      windowsHide: true,
      env: dockerEnvironment(),
      stdio: ["ignore", "pipe", "pipe"],
    });
    const chunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let size = 0;
    let uncertain = false;
    // Let the daemon acknowledge creation before acting on caller cancellation.
    // A killed `docker run` can finish creating a container after an early rm.
    const timer = setTimeout(() => {
      uncertain = true;
      child.kill("SIGKILL");
    }, 10_000);
    child.stdout.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > 8192) {
        uncertain = true;
        child.kill("SIGKILL");
      } else chunks.push(chunk);
    });
    child.stderr.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > 8192) {
        uncertain = true;
        child.kill("SIGKILL");
      } else stderrChunks.push(chunk);
    });
    child.on("error", () => {
      /* close follows; no raw daemon messages escape */
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      const hasStderrWarning =
        Buffer.concat(stderrChunks).toString("utf8").trim().length > 0;
      resolve(
        uncertain
          ? "uncertain"
          : code === 0 &&
              !hasStderrWarning &&
              /^[a-f0-9]{64}$/.test(
                Buffer.concat(chunks).toString("utf8").trim(),
              )
            ? "created"
            : "failed",
      );
    });
  });
}
async function cleanup(executable: string, name: string): Promise<boolean> {
  return new Promise((resolve) => {
    const child = spawn(executable, ["rm", "--force", name], {
      shell: false,
      windowsHide: true,
      env: dockerEnvironment(),
      stdio: ["ignore", "pipe", "pipe"],
    });
    const chunks: Buffer[] = [];
    let size = 0;
    let failed = false;
    const timer = setTimeout(() => {
      failed = true;
      child.kill("SIGKILL");
    }, 10_000);
    const consume = (chunk: Buffer) => {
      size += chunk.length;
      if (size > 8192) {
        failed = true;
        child.kill("SIGKILL");
      } else chunks.push(chunk);
    };
    child.stdout.on("data", consume);
    child.stderr.on("data", consume);
    child.on("error", () => {
      failed = true;
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      const output = Buffer.concat(chunks).toString("utf8").trim();
      resolve(
        !failed &&
          (code === 0 ||
            (code === 1 &&
              output ===
                `Error response from daemon: No such container: ${name}`)),
      );
    });
  });
}

/** Fixed immutable image and fixed Docker flags. No host mounts, workflow URLs or configurable commands. */
export async function runAssessment(
  bytes: Buffer,
  evidence: Buffer | undefined,
  options: AssessmentRunOptions,
): Promise<AssessmentReport> {
  const inputSha256 = sha256(bytes);
  const executable = options.dockerExecutable;
  const image = options.image;
  if (
    !executable ||
    !isAbsolute(executable) ||
    !image ||
    !/^sha256:[a-f0-9]{64}$/.test(image)
  )
    return assessmentError(inputSha256, "invalid_configuration");
  if (bytes.length > limits.fileBytes || (evidence?.length ?? 0) > 1024 * 1024)
    return assessmentError(inputSha256, "invalid_input");
  if (options.signal?.aborted) return assessmentError(inputSha256, "cancelled");
  const timeout = options.timeoutMs ?? assessmentLimits.timeoutMs;
  if (
    !Number.isInteger(timeout) ||
    timeout < 1 ||
    timeout > assessmentLimits.timeoutMs
  )
    return assessmentError(inputSha256, "invalid_configuration");
  const name = `worker-assess-${randomUUID()}`;
  const startedAt = performance.now();
  const created = await createContainer(executable, image, name);
  const remaining = timeout - (performance.now() - startedAt);
  if (created !== "created" || options.signal?.aborted || remaining <= 0) {
    const cleaned = await cleanup(executable, name);
    // A daemon request killed before its acknowledgement may still create a
    // stopped container later. Never claim cleanup succeeded in that case.
    if (!cleaned || created === "uncertain")
      return assessmentError(inputSha256, "sandbox_cleanup_failed");
    return assessmentError(
      inputSha256,
      options.signal?.aborted
        ? "cancelled"
        : remaining <= 0
          ? "assessment_timeout"
          : "sandbox_unavailable",
    );
  }
  const verified = await inspectContainer(
    executable,
    name,
    image,
    remaining,
    options.signal,
  );
  const remainingAfterInspect = timeout - (performance.now() - startedAt);
  if (!verified || options.signal?.aborted || remainingAfterInspect <= 0) {
    const cleaned = await cleanup(executable, name);
    if (!cleaned) return assessmentError(inputSha256, "sandbox_cleanup_failed");
    return assessmentError(
      inputSha256,
      options.signal?.aborted
        ? "cancelled"
        : remainingAfterInspect <= 0
          ? "assessment_timeout"
          : "sandbox_unavailable",
    );
  }
  const boundary: AssessmentBoundary = {
    kind: "docker",
    isolationVerified: true,
    imageSha256: image.slice(7),
    network: "none",
    readOnlyRoot: true,
    uid: 65532,
    memoryMiB: 1024,
    pids: 96,
    cpus: 1,
  };
  const payload = JSON.stringify({
    workflow: bytes.toString("base64"),
    ...(evidence ? { evidence: evidence.toString("base64") } : {}),
  });
  return new Promise((resolve) => {
    const child = spawn(
      executable,
      ["start", "--attach", "--interactive", name],
      {
        env: dockerEnvironment(),
        shell: false,
        windowsHide: true,
        stdio: ["pipe", "pipe", "pipe"],
      },
    );
    let failure: AssessmentFailureCode | undefined;
    let size = 0;
    const chunks: Buffer[] = [];
    function stop(code: AssessmentFailureCode) {
      failure ??= code;
      child.kill("SIGKILL");
    }
    const timer = setTimeout(
      () => stop("assessment_timeout"),
      remainingAfterInspect,
    );
    const abort = () => stop("cancelled");
    options.signal?.addEventListener("abort", abort, { once: true });
    if (options.signal?.aborted) abort();
    const consume = (chunk: Buffer, keep: boolean) => {
      size += chunk.length;
      if (size > assessmentLimits.resultBytes) stop("assessment_output_limit");
      else if (keep && !failure) chunks.push(chunk);
    };
    child.stdout.on("data", (chunk: Buffer) => consume(chunk, true));
    child.stderr.on("data", (chunk: Buffer) => consume(chunk, false));
    child.on("error", () => stop("sandbox_unavailable"));
    child.stdin.on("error", () => stop("sandbox_failed"));
    child.on("close", (code) => {
      clearTimeout(timer);
      options.signal?.removeEventListener("abort", abort);
      void (async () => {
        // Killing a Docker CLI alone does NOT stop its daemon-managed container.
        // Also covers normal exit: --rm must have removed it, or rm removes it now.
        const cleaned = await cleanup(executable, name);
        if (!cleaned) {
          resolve(assessmentError(inputSha256, "sandbox_cleanup_failed"));
          return;
        }
        if (failure || code !== 0) {
          resolve(assessmentError(inputSha256, failure ?? "sandbox_failed"));
          return;
        }
        try {
          const report = assessmentReportSchema.parse(
            JSON.parse(Buffer.concat(chunks).toString("utf8")),
          );
          if (
            report.inputSha256 !== inputSha256 ||
            report.boundary.kind !== "caller_managed"
          )
            throw new Error("invalid_result");
          resolve(assessmentReportSchema.parse({ ...report, boundary }));
        } catch {
          resolve(assessmentError(inputSha256, "invalid_result", boundary));
        }
      })().catch(() =>
        resolve(assessmentError(inputSha256, "sandbox_cleanup_failed")),
      );
    });
    child.stdin.end(payload);
  });
}
export async function runAssessmentFile(
  path: string,
  options: AssessmentRunOptions,
): Promise<AssessmentReport> {
  const bytes = await readLocalFile(path, limits.fileBytes);
  const evidence = options.evidencePath
    ? await readLocalFile(options.evidencePath, 1024 * 1024)
    : undefined;
  return runAssessment(bytes, evidence, options);
}
