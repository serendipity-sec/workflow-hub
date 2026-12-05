import { z } from "zod";
import { limits } from "../contracts/contract.js";
import type { ErrorCode } from "../contracts/contract.js";
import type { GitleaksResult } from "../runtime/gitleaks.js";
import { WorkflowError } from "../workflow/n8n.js";
import { analyzeContent } from "../rules/static-content.js";
import { createContext } from "../workflow/static-context.js";
import { analyzeFlow } from "../rules/static-flow.js";
import { analyzeSettings } from "../rules/static-settings.js";
import {
  reportStatus,
  staticReportSchema,
  staticResultVersions,
  staticLimits,
} from "../contracts/static-contract.js";
import type {
  StaticReport,
  StaticReportSuccess,
} from "../contracts/static-contract.js";
import { sha256 } from "../runtime/worker-io.js";
import { boundStaticEvidence } from "./static-evidence-budget.js";

// Only the trusted controller runs an external scanner. The child receives
// indices and rule identifiers, never scanner excerpts or environment values.
export const scannerResultSchema = z
  .strictObject({
    tool: z.literal("gitleaks"),
    version: z.literal("8.30.1"),
    status: z.enum(["completed", "error"]),
    findings: z
      .array(
        z.strictObject({
          fieldIndex: z.int().min(0).max(limits.fileBytes),
          ruleId: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,127}$/),
        }),
      )
      .max(4096),
    diagnostics: z
      .array(z.enum(["tool_cross_field_match"]))
      .max(16)
      .optional(),
    reason: z
      .enum([
        "tool_unavailable",
        "tool_version_mismatch",
        "tool_failed",
        "tool_timeout",
        "tool_cancelled",
        "tool_output_limit",
        "tool_input_limit",
        "tool_invalid_report",
        "tool_cleanup_failed",
      ])
      .optional(),
  })
  .refine((result) =>
    result.status === "completed"
      ? result.reason === undefined
      : result.reason !== undefined &&
        result.findings.length === 0 &&
        result.diagnostics === undefined,
  );

export function staticError(
  inputSha256: string,
  code: ErrorCode,
): StaticReport {
  return {
    ...staticResultVersions,
    inputSha256,
    execution: "not_run",
    status: "error",
    code,
  };
}

export function analyzeStatic(
  bytes: Buffer,
  scanner: GitleaksResult,
  options?: { extendedAnalyzersActive?: boolean },
): StaticReport {
  const inputSha256 = sha256(bytes);
  try {
    const context = createContext(bytes);
    const tool = scannerResultSchema.parse(scanner);
    if (
      tool.findings.some(
        ({ fieldIndex }) => fieldIndex >= context.fields.length,
      )
    )
      return staticError(inputSha256, "invalid_result");
    const rules = [
      ...analyzeContent(context, tool),
      ...analyzeSettings(context),
      ...analyzeFlow(context, options),
    ];
    const report: StaticReportSuccess = {
      ...staticResultVersions,
      inputSha256,
      execution: "not_run" as const,
      status: reportStatus(rules),
      rules,
    };
    boundStaticEvidence(report);
    if (Buffer.byteLength(JSON.stringify(report)) > staticLimits.resultBytes)
      return staticError(inputSha256, "analyzer_output_limit");
    const validated = staticReportSchema.safeParse(report);
    return validated.success
      ? validated.data
      : staticError(inputSha256, "invalid_result");
  } catch (error) {
    return staticError(
      inputSha256,
      error instanceof WorkflowError ? error.code : "invalid_result",
    );
  }
}
