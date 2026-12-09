import { spawn } from "node:child_process";
import { isAbsolute } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import type { Context, ScalarField } from "../workflow/static-context.js";
import { isObject } from "../workflow/static-context.js";
import type { SourceAnnotation } from "../workflow/value-flow.js";
import {
  setFieldPath,
  setAssignmentOrder,
  pathPrefix,
  fieldPathPointer,
} from "../workflow/set-field-path.js";
import type {
  Finding,
  RuleResult,
  StaticLocation,
} from "../contracts/static-contract.js";
import { stableId } from "../contracts/static-contract.js";
import { serviceDiagnosticDisposition } from "../service/service-scope.js";
import {
  classifyFieldRole,
  fullTextDataReasonCodes,
  programLiteralSegments,
  templateLiteralSegments,
} from "../workflow/field-semantics.js";

const modeSchema = z.enum(["nlp", "python"]);

/** Exact literal Set assignment mappings only. Notes and schema names never
 * become runtime sources; decoded/raw JSON without a precise mapping stays local. */
export function nativeSourceAnnotations(
  context: Context,
  result: NativeInspectionResult,
): SourceAnnotation[] {
  const annotations: SourceAnnotation[] = [];
  for (const mode of result.modes)
    for (const finding of mode.findings) {
      if (
        mode.mode !== "nlp" ||
        mode.status !== "completed" ||
        finding.analysis?.disposition === "technical_context"
      )
        continue;
      const field = context.fields.find((f) => f.index === finding.fieldIndex);
      if (
        !field ||
        field.kind !== "value" ||
        field.value.startsWith("=") ||
        field.location.nodeKey === null
      )
        continue;
      if (
        finding.start === null ||
        finding.end === null ||
        finding.end > Array.from(field.value).length
      )
        continue;
      const node = context.nodeByKey.get(field.location.nodeKey);
      if (
        !node ||
        node.type !== "n8n-nodes-base.set" ||
        ![3.3, 3.4].includes(node.typeVersion) ||
        node.parameters.mode === "raw"
      )
        continue;
      const match =
        /^\/parameters\/assignments\/assignments\/(\d+)\/value$/.exec(
          field.pointer.slice(node.pointer.length),
        );
      const group = node.parameters.assignments;
      if (!match || !isObject(group) || !Array.isArray(group.assignments))
        continue;
      const assignments = group.assignments;
      const assignmentIndex = Number(match[1]);
      const entry = assignments[assignmentIndex];
      if (
        !isObject(entry) ||
        entry.type !== "string" ||
        entry.value !== field.value ||
        typeof entry.name !== "string"
      )
        continue;
      const dotNotation = isObject(node.parameters.options)
        ? node.parameters.options.dotNotation
        : undefined;
      const path = setFieldPath(entry.name, dotNotation);
      if (!path) continue;
      const order = setAssignmentOrder(assignments);
      const position = order?.indexOf(assignmentIndex) ?? -1;
      if (
        !order ||
        position < 0 ||
        order.slice(position + 1).some((index) => {
          const later = assignments[index];
          if (!isObject(later) || typeof later.name !== "string") return true;
          if (
            later.type === "binary" ||
            node.parameters.includeOtherFields === true
          )
            return false;
          const next = setFieldPath(later.name, dotNotation);
          return !next || pathPrefix(path, next) || pathPrefix(next, path);
        })
      )
        continue;
      const fieldPath = fieldPathPointer(path);
      if (
        !annotations.some(
          (a) =>
            a.nodeKey === node.key && a.setAssignmentIndex === assignmentIndex,
        )
      )
        annotations.push({
          nodeKey: node.key,
          fieldPath,
          sensitivity: "pii_candidate",
          provenance: "detector",
          setAssignmentIndex: assignmentIndex,
        });
    }
  return annotations;
}
const findingCode = z.enum([
  "nlp_person_candidate",
  "nlp_location_candidate",
  "nlp_email_candidate",
  "nlp_phone_candidate",
  "nlp_payment_card_candidate",
  "nlp_ip_address_candidate",
  "python_process_execution_call",
  "python_external_input_shell_call",
  "python_external_input_process_argument",
  "python_dynamic_evaluation_call",
  "python_external_input_evaluation",
  "python_outbound_request_call",
  "python_external_input_request_call",
  "python_log_call",
  "python_external_input_log_call",
  "python_file_access_call",
  "python_sql_execution_call",
  "python_dynamic_sql_call",
  "python_external_input_sql_call",
  "python_external_input_reference",
]);
const diagnosticCode = z.enum([
  "native_tool_unavailable",
  "native_failed",
  "native_timeout",
  "native_cancelled",
  "native_output_limit",
  "native_invalid_report",
  "native_invalid_input",
  "native_model_or_dependency_unavailable",
  "native_finding_limit",
  "native_input_scope_limit",
  "native_field_size_limit",
  "native_python_source_missing",
  "nlp_english_model_profile",
  "nlp_language_outside_profile",
  "nlp_field_analysis_failed",
  "nlp_metadata_formats_only",
  "nlp_program_formats_only",
  "nlp_template_literal_text_only",
  "nlp_json_string_values_only",
  "nlp_json_text_unresolved",
  "nlp_technical_entity_filtered",
  "nlp_chunked_text_profile",
  "nlp_field_role_unresolved",
  "nlp_literal_mapping_partial",
  "python_static_profile_limited",
  "python_ast_limit",
  "python_wildcard_import_unresolved",
  "python_relative_import_binding_unresolved",
  "python_call_argument_limit",
  "python_call_effect_unresolved",
  "python_function_flow_unresolved",
  "python_class_flow_unresolved",
  "python_deferred_flow_unresolved",
  "python_control_flow_unresolved",
  "python_alias_value_limit",
  "python_alias_analysis_limit",
  "python_dynamic_import_unresolved",
  "python_parse_unavailable",
  "python_analysis_failed",
]);
export const nativeModeResultSchema = z
  .strictObject({
    mode: modeSchema,
    status: z.enum(["completed", "error"]),
    findings: z
      .array(
        z
          .strictObject({
            fieldIndex: z.int().nonnegative(),
            code: findingCode,
            start: z.int().nonnegative().nullable(),
            end: z.int().nonnegative().nullable(),
            line: z.int().positive().nullable(),
            analysis: z
              .strictObject({
                recognizerId: z.string().regex(/^[A-Za-z0-9_.-]{1,120}$/),
                score: z.number().min(0).max(1),
                role: z.enum([
                  "schema_key",
                  "enum_or_selector",
                  "data_value",
                  "instruction_prose",
                  "program_literal",
                  "template_text",
                  "unknown",
                ]),
                disposition: z.enum(["candidate", "technical_context"]),
                reasonCode: z.enum([
                  "recognizer_candidate",
                  "reviewed_product_setup_context",
                  "reviewed_js_locale_argument",
                ]),
                spanScope: z.enum(["exact", "field"]),
                offsetEncoding: z.literal("unicode_code_points"),
              })
              .optional(),
          })
          .refine(
            (item) =>
              (item.start === null && item.end === null) ||
              (item.start !== null &&
                item.end !== null &&
                item.end > item.start),
          ),
      )
      .max(256),
    diagnostics: z
      .array(
        z.strictObject({
          fieldIndex: z.int().nonnegative().nullable(),
          code: diagnosticCode,
        }),
      )
      .max(256),
    versions: z.strictObject({
      python: z
        .string()
        .regex(/^\d{1,2}\.\d{1,2}\.\d{1,3}$/)
        .nullable(),
      presidio: z.literal("2.2.366").nullable(),
      spacy: z.literal("3.8.18").nullable(),
      model: z.literal("en_core_web_sm@3.8.0").nullable(),
    }),
  })
  .refine((result) =>
    result.status === "error"
      ? result.findings.length === 0 && result.diagnostics.length > 0
      : result.versions.python !== null &&
        (result.mode !== "nlp" ||
          (result.versions.presidio !== null &&
            result.versions.spacy !== null &&
            result.versions.model !== null)),
  )
  .refine((result) =>
    result.findings.every(
      (item) =>
        item.code.startsWith("nlp_") === (result.mode === "nlp") &&
        (result.mode !== "nlp" || (item.start !== null && item.end !== null)),
    ),
  );
export const nativeInspectionResultSchema = z
  .strictObject({
    tool: z.literal("native_inspection"),
    version: z.enum(["1.0.0", "2.0.0"]),
    modes: z.array(nativeModeResultSchema).min(1).max(2),
  })
  .refine(
    (result) =>
      new Set(result.modes.map((mode) => mode.mode)).size ===
        result.modes.length &&
      result.modes.every((mode) =>
        mode.findings.every((item) =>
          result.version === "1.0.0"
            ? item.analysis === undefined
            : mode.mode !== "nlp" || item.analysis !== undefined,
        ),
      ),
  );
export type NativeInspectionResult = z.infer<
  typeof nativeInspectionResultSchema
>;
export type NativeModeResult = z.infer<typeof nativeModeResultSchema>;
export type NativeInspectionOptions = {
  pythonExecutable?: string;
  signal?: AbortSignal;
  modes?: ("nlp" | "python")[];
  timeoutMs?: number;
  maxOutputBytes?: number;
};
const helper = fileURLToPath(
  new URL("../../tools/native-inspection.py", import.meta.url),
);

function failure(
  mode: "nlp" | "python",
  code: z.infer<typeof diagnosticCode>,
): NativeModeResult {
  return {
    mode,
    status: "error",
    findings: [],
    diagnostics: [{ fieldIndex: null, code }],
    versions: { python: null, presidio: null, spacy: null, model: null },
  };
}

function pythonNode(node: Context["nodes"][number]): boolean {
  return (
    (node.type === "n8n-nodes-base.code" &&
      node.typeVersion === 2 &&
      (node.parameters.language === "python" ||
        node.parameters.language === "pythonNative")) ||
    (node.type === "@n8n/n8n-nodes-langchain.toolCode" &&
      [1, 1.1, 1.2, 1.3].includes(node.typeVersion) &&
      node.parameters.language === "python")
  );
}
function fieldsFor(context: Context, mode: "nlp" | "python"): ScalarField[] {
  if (mode === "nlp")
    return context.fields.filter(
      (field) =>
        field.value.trim().length > 0 &&
        (field.kind === "value" || /[@\d:]/.test(field.value)),
    );
  const pointers = new Set(
    context.nodes
      .filter(pythonNode)
      .map((node) => node.pointer + "/parameters/pythonCode"),
  );
  return context.fields.filter(
    (field) => field.kind === "value" && pointers.has(field.pointer),
  );
}

type NamedEntityScope =
  "metadata" | "program" | "prose" | "data" | "template" | "json";

/** Format recognizers still receive every key/value. NER sees data/prose, not schema syntax. */
export function nativeNlpScope(
  field: ScalarField,
  context?: Context,
): NamedEntityScope {
  if (context) {
    const role = classifyFieldRole(context, field);
    if (role.role === "schema_key" || role.role === "enum_or_selector")
      return "metadata";
    if (role.role === "program_literal") return "program";
    if (role.role === "template_text" || field.value.startsWith("="))
      return "template";
    if (role.role === "data_value") {
      if (!fullTextDataReasonCodes.has(role.reasonCode)) {
        try {
          if (
            field.value.trim().startsWith("{") ||
            field.value.trim().startsWith("[")
          ) {
            JSON.parse(field.value);
            return "json";
          }
        } catch {
          /* Data remains data. */
        }
      }
      return "data";
    }
    if (role.role === "instruction_prose") return "prose";
    return "data";
  }
  if (field.kind === "key") return "metadata";
  const path = field.pointer;
  if (/^\/pinData(?:\/|$)/.test(path)) return "data";
  if (
    /^\/(?:id|name|versionId|versionCounter|tags|connections|settings|meta)(?:\/|$)/.test(
      path,
    ) ||
    /^\/nodes\/\d+\/(?:id|name|type|typeVersion|position|credentials|webhookId|retryOnFail|onError)(?:\/|$)/.test(
      path,
    ) ||
    /^\/nodes\/\d+\/parameters\/(?:resource|operation|mode|language|authentication|specifyBody|specifyQuery|specifyHeaders|respondWith|responseMode|contentType|httpMethod|messageType|emailFormat|select|rule)(?:\/|$)/.test(
      path,
    ) ||
    /^\/nodes\/\d+\/parameters\/assignments\/assignments\/\d+\/(?:id|type|name)$/.test(
      path,
    ) ||
    /^\/nodes\/\d+\/parameters\/conditions\/conditions\/\d+\/operator\/(?:type|operation)$/.test(
      path,
    ) ||
    /^\/nodes\/\d+\/parameters\/[^/]+\/(?:cachedResultName|cachedResultUrl)$/.test(
      path,
    )
  )
    return "metadata";
  if (
    /\/(?:jsCode|pythonCode|query|queryReplacement|command)$/.test(path) ||
    /^\/nodes\/\d+\/parameters\/options\/customEmailConfig$/.test(path)
  )
    return "program";
  if (field.value.trimStart().startsWith("=") || field.value.includes("{{"))
    return "template";
  if (/^\s*[\[{]/.test(field.value)) {
    try {
      const decoded: unknown = JSON.parse(field.value);
      if (decoded !== null && typeof decoded === "object") return "json";
    } catch {
      /* Bracketed prose remains prose, not an unparsed JSON blind spot. */
    }
  }
  return "prose";
}

function serializeFields(
  context: Context,
  mode: "nlp" | "python",
): { fields: ScalarField[]; payload: unknown[] } {
  const fields = fieldsFor(context, mode);
  return {
    fields,
    payload: fields.map((field) => ({
      index: field.index,
      value: field.value,
      ...(mode === "nlp"
        ? nlpFieldPayload(context, field)
        : {
            inputProfile: context.nodes.some(
              (node) =>
                node.type === "@n8n/n8n-nodes-langchain.toolCode" &&
                field.pointer === node.pointer + "/parameters/pythonCode",
            )
              ? "model_tool"
              : "code",
          }),
    })),
  };
}

function nlpFieldPayload(context: Context, field: ScalarField) {
  const semantics = classifyFieldRole(context, field);
  const extracted =
    semantics.language === "javascript"
      ? programLiteralSegments(field.value)
      : nativeNlpScope(field, context) === "template"
        ? templateLiteralSegments(field.value)
        : undefined;
  return {
    namedEntities: nativeNlpScope(field, context),
    role: semantics.role,
    literalSegments:
      extracted?.segments.map((segment) => ({
        ...segment,
        start: Array.from(field.value.slice(0, segment.start)).length,
        end: Array.from(field.value.slice(0, segment.end)).length,
      })) ?? null,
    mappingPartial: extracted?.partial ?? semantics.language === "python",
  };
}

/** Native offsets are Python code points; JS consumers use explicit UTF-16 spans. */
export function nativeCandidateTrace(
  context: Context,
  input: NativeInspectionResult,
) {
  const parsed = nativeInspectionResultSchema.parse(input);
  return parsed.modes.flatMap((mode) =>
    mode.findings.flatMap((item) => {
      const field = context.fields.find((f) => f.index === item.fieldIndex);
      if (
        !field ||
        item.start === null ||
        item.end === null ||
        item.end > Array.from(field.value).length
      )
        return [];
      const points = Array.from(field.value);
      return [
        {
          code: item.code,
          location: field.location,
          fieldIndex: field.index,
          spanAnchor: "scalar_field_index" as const,
          startUtf16: points.slice(0, item.start).join("").length,
          endUtf16: points.slice(0, item.end).join("").length,
          analysis: item.analysis ?? null,
        },
      ];
    }),
  );
}

function validateModeResult(
  raw: unknown,
  mode: "nlp" | "python",
  fields: ScalarField[],
): NativeModeResult {
  const result = nativeModeResultSchema.parse(raw);
  const indices = new Map(fields.map((field) => [field.index, field]));
  if (
    result.mode !== mode ||
    result.findings.some(
      (item) =>
        (mode === "nlp" && item.analysis === undefined) ||
        !indices.has(item.fieldIndex) ||
        (item.end !== null &&
          item.end > Array.from(indices.get(item.fieldIndex)!.value).length) ||
        item.code.startsWith("nlp_") !== (mode === "nlp"),
    ) ||
    result.diagnostics.some(
      (item) => item.fieldIndex !== null && !indices.has(item.fieldIndex),
    )
  )
    throw Error("Invalid native mapping");
  return result;
}

function invokePythonHelper(
  executable: string,
  arg: "nlp" | "python",
  input: string,
  timeout: number,
  maximum: number,
  signal?: AbortSignal,
): Promise<{
  reason?: z.infer<typeof diagnosticCode>;
  code: number | null;
  stdout: string;
}> {
  const environment: NodeJS.ProcessEnv = {
    OMP_NUM_THREADS: "1",
    OPENBLAS_NUM_THREADS: "1",
    MKL_NUM_THREADS: "1",
  };
  for (const key of ["SystemRoot", "SYSTEMROOT", "WINDIR", "TEMP", "TMP"])
    if (process.env[key]) environment[key] = process.env[key];
  return new Promise((resolve) => {
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(executable, ["-I", "-B", helper, arg], {
        shell: false,
        windowsHide: true,
        env: environment,
        stdio: ["pipe", "pipe", "pipe"],
      });
    } catch {
      resolve({ reason: "native_failed", code: null, stdout: "" });
      return;
    }
    let reason: z.infer<typeof diagnosticCode> | undefined;
    let total = 0;
    const chunks: Buffer[] = [];
    const stop = (code: z.infer<typeof diagnosticCode>) => {
      reason ??= code;
      child.kill("SIGKILL");
    };
    const cancel = () => stop("native_cancelled");
    const timer = setTimeout(() => stop("native_timeout"), timeout);
    signal?.addEventListener("abort", cancel, { once: true });
    if (signal?.aborted) cancel();
    const consume = (chunk: Buffer, keep: boolean) => {
      total += chunk.length;
      if (total > maximum) stop("native_output_limit");
      else if (keep && !reason) chunks.push(chunk);
    };
    child.stdout!.on("data", (chunk: Buffer) => consume(chunk, true));
    child.stderr!.on("data", (chunk: Buffer) => consume(chunk, false));
    child.stdin!.on("error", () => stop("native_failed"));
    child.on("error", (error: NodeJS.ErrnoException) => {
      reason ??=
        error.code === "ENOENT" ? "native_tool_unavailable" : "native_failed";
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", cancel);
      resolve({
        reason,
        code,
        stdout: reason ? "" : Buffer.concat(chunks).toString("utf8"),
      });
    });
    child.stdin!.end(input);
  });
}

async function runMode(
  context: Context,
  mode: "nlp" | "python",
  options: NativeInspectionOptions,
): Promise<NativeModeResult> {
  const executable = options.pythonExecutable;
  if (!executable || !isAbsolute(executable))
    return failure(mode, "native_tool_unavailable");
  if (options.signal?.aborted) return failure(mode, "native_cancelled");
  const timeout = options.timeoutMs ?? 60000;
  const maximum = options.maxOutputBytes ?? 256 * 1024;
  if (
    !Number.isInteger(timeout) ||
    timeout < 1 ||
    timeout > 120000 ||
    !Number.isInteger(maximum) ||
    maximum < 1 ||
    maximum > 1024 * 1024
  )
    return failure(mode, "native_invalid_input");
  const { fields, payload } = serializeFields(context, mode);
  const input = JSON.stringify({ fields: payload });
  if (Buffer.byteLength(input) > 2 * 1024 * 1024)
    return failure(mode, "native_invalid_input");
  const executed = await invokePythonHelper(
    executable,
    mode,
    input,
    timeout,
    maximum,
    options.signal,
  );
  if (executed.reason || executed.code !== 0)
    return failure(mode, executed.reason ?? "native_failed");
  try {
    return validateModeResult(JSON.parse(executed.stdout), mode, fields);
  } catch {
    return failure(mode, "native_invalid_report");
  }
}

/** Trusted controller only; uploaded Python and n8n expressions never execute. */
export async function runNativeInspection(
  context: Context,
  options: NativeInspectionOptions = {},
): Promise<NativeInspectionResult> {
  const requested = options.modes ?? ["nlp", "python"];
  if (
    !requested.length ||
    requested.some((mode) => mode !== "nlp" && mode !== "python")
  )
    return {
      tool: "native_inspection",
      version: "2.0.0",
      modes: [
        failure("nlp", "native_invalid_input"),
        failure("python", "native_invalid_input"),
      ],
    };
  const uniqueModes = [...new Set(requested)];
  // Separate child processes give each mode its own combined stdout/stderr,
  // time and input budgets, without discarding earlier completed evidence.
  const modes: NativeModeResult[] = [];
  for (const mode of uniqueModes)
    modes.push(await runMode(context, mode, options));
  return { tool: "native_inspection", version: "2.0.0", modes };
}

const root: StaticLocation = { nodeKey: null, pointer: "" };
function rule(ruleId: string, category: RuleResult["category"]): RuleResult {
  return {
    ruleId,
    category,
    profileVersion: category === "pii" ? "1.3.0" : "1.1.0",
    coverage: [],
    findings: [],
    diagnostics: [],
  };
}

export function analyzeNativeInspection(
  context: Context,
  input: NativeInspectionResult,
): RuleResult[] {
  const parsed = nativeInspectionResultSchema.safeParse(input);
  const results: RuleResult[] = [];
  const modes = parsed.success
    ? parsed.data.modes
    : [
        failure("nlp", "native_invalid_report"),
        failure("python", "native_invalid_report"),
      ];
  const fields = new Map(context.fields.map((field) => [field.index, field]));
  for (const mode of modes) {
    const rules =
      mode.mode === "nlp"
        ? [rule("PRESIDIO_PII_CANDIDATES", "pii")]
        : [
            rule("PYTHON_STATIC_CAPABILITIES", "code_execution"),
            rule("PYTHON_STATIC_OUTPUT", "output"),
          ];
    const dispositionRank: Record<
      ReturnType<typeof serviceDiagnosticDisposition>,
      number
    > = {
      analysisGaps: 0,
      environmentChecks: 1,
      scopeNotes: 2,
    };
    const addDiagnostic = (
      target: RuleResult,
      code: string,
      fieldIndex: number | null,
    ) => {
      const location =
        fieldIndex === null ? root : (fields.get(fieldIndex)?.location ?? root);
      const id = stableId(target.ruleId, location, code);
      if (target.diagnostics.some((item) => item.id === id)) return;
      const disposition = serviceDiagnosticDisposition(code);
      if (disposition === "scopeNotes") {
        if (target.diagnostics.length < 120)
          target.diagnostics.push({ id, code, location });
        return;
      }
      if (target.diagnostics.length < 128) {
        target.diagnostics.push({ id, code, location });
        return;
      }
      if (disposition === "analysisGaps") {
        for (let index = target.diagnostics.length - 1; index >= 0; index--) {
          if (
            serviceDiagnosticDisposition(target.diagnostics[index]!.code) ===
            "scopeNotes"
          ) {
            target.diagnostics[index] = { id, code, location };
            return;
          }
        }
        const limitId = stableId(
          target.ruleId,
          root,
          "native_input_scope_limit",
        );
        if (!target.diagnostics.some((item) => item.id === limitId)) {
          target.diagnostics[target.diagnostics.length - 1] = {
            id: limitId,
            code: "native_input_scope_limit",
            location: root,
          };
        }
      }
    };
    for (const item of [...mode.diagnostics].sort(
      (a, b) =>
        dispositionRank[serviceDiagnosticDisposition(a.code)] -
        dispositionRank[serviceDiagnosticDisposition(b.code)],
    ))
      for (const target of rules)
        addDiagnostic(target, item.code, item.fieldIndex);
    const selectedIndices = new Set(
      fieldsFor(context, mode.mode).map((field) => field.index),
    );
    if (
      mode.mode === "python" &&
      context.nodes.some(
        (node) =>
          pythonNode(node) && typeof node.parameters.pythonCode !== "string",
      )
    )
      for (const target of rules)
        addDiagnostic(target, "native_python_source_missing", null);
    // Informational SQL observations must not evict already known risk
    // candidates at the public per-rule cap. Ties keep source order.
    for (const item of [...mode.findings].sort(
      (a, b) =>
        Number(
          [
            "python_sql_execution_call",
            "python_external_input_reference",
          ].includes(a.code),
        ) -
        Number(
          [
            "python_sql_execution_call",
            "python_external_input_reference",
          ].includes(b.code),
        ),
    )) {
      const target =
        mode.mode === "nlp" || !item.code.includes("log_call")
          ? rules[0]!
          : rules[1]!;
      const field = fields.get(item.fieldIndex);
      if (
        !field ||
        !selectedIndices.has(item.fieldIndex) ||
        (item.end !== null && item.end > Array.from(field.value).length) ||
        (item.line !== null &&
          item.line > field.value.split(/\r\n|\r|\n/).length)
      ) {
        addDiagnostic(target, "native_invalid_report", null);
        continue;
      }
      if (
        mode.mode === "nlp" &&
        ["nlp_person_candidate", "nlp_location_candidate"].includes(
          item.code,
        ) &&
        (nativeNlpScope(field, context) === "metadata" ||
          (nativeNlpScope(field, context) === "program" && !item.analysis))
      ) {
        addDiagnostic(
          target,
          nativeNlpScope(field, context) === "metadata"
            ? "nlp_metadata_formats_only"
            : "nlp_program_formats_only",
          field.index,
        );
        continue;
      }
      if (item.analysis?.disposition === "technical_context") {
        const role = classifyFieldRole(context, field).role;
        const validSetupContext =
          role === "instruction_prose" &&
          item.analysis.reasonCode === "reviewed_product_setup_context";
        const validLocaleContext =
          role === "program_literal" &&
          item.analysis.reasonCode === "reviewed_js_locale_argument";
        if (!validSetupContext && !validLocaleContext) {
          addDiagnostic(target, "native_invalid_report", field.index);
        } else {
          addDiagnostic(target, "nlp_technical_entity_filtered", field.index);
          continue;
        }
      }
      const id = stableId(target.ruleId, field.location, item.code);
      if (target.findings.some((finding) => finding.id === id)) continue;
      if (target.findings.length >= 128) {
        addDiagnostic(target, "native_finding_limit", null);
        continue;
      }
      const isInfoConfig = [
        "python_sql_execution_call",
        "python_external_input_reference",
      ].includes(item.code);
      const finding: Finding = {
        id,
        ruleId: target.ruleId,
        category: target.category,
        severity: isInfoConfig
          ? "info"
          : mode.mode === "nlp" || target.category === "output"
            ? "medium"
            : "high",
        claim: isInfoConfig ? "configuration" : "candidate",
        location: field.location,
        evidence: [{ code: item.code, location: field.location }],
        assumptions: [
          "static_definition_only",
          "candidate_not_verified",
          mode.mode === "nlp"
            ? "english_model_only"
            : "bounded_python_ast_only",
          ...(mode.mode === "python" &&
          mode.diagnostics.some(
            (d) =>
              (d.fieldIndex === null &&
                d.code === "native_input_scope_limit") ||
              (d.fieldIndex === item.fieldIndex &&
                [
                  "python_function_flow_unresolved",
                  "python_class_flow_unresolved",
                  "python_deferred_flow_unresolved",
                  "python_control_flow_unresolved",
                  "python_call_effect_unresolved",
                  "python_relative_import_binding_unresolved",
                  "python_alias_value_limit",
                  "python_alias_analysis_limit",
                  "python_call_argument_limit",
                ].includes(d.code)),
          )
            ? ["python_flow_alternatives_uncorrelated"]
            : []),
          ...(field.location.nodeKey !== null &&
          context.nodeByKey.get(field.location.nodeKey)?.disabled
            ? ["node_disabled_in_file"]
            : []),
        ],
        remediation: {
          code:
            mode.mode === "nlp"
              ? "review_and_minimize_personal_data"
              : "review_code_permissions_and_data",
          checks: [
            "review_original_field_privately",
            "preserve_required_behavior",
            "rescan_changed_file",
          ],
        },
      };
      if (mode.mode === "nlp" && nativeNlpScope(field, context) === "program") {
        finding.evidence.push({
          code: ["nlp_person_candidate", "nlp_location_candidate"].includes(
            item.code,
          )
            ? "literal_candidate_in_program_text"
            : "format_candidate_in_program_text",
          location: field.location,
        });
        finding.assumptions.push("program_text_is_not_runtime_output");
      }
      target.findings.push(finding);
    }
    for (const target of rules) {
      const applicable =
        mode.mode === "nlp" ||
        fieldsFor(context, "python").length > 0 ||
        mode.status === "error";
      target.coverage.push({
        location: root,
        status: target.diagnostics.length
          ? "partial"
          : applicable
            ? "checked"
            : "not_applicable",
        findingIds: target.findings.map(({ id }) => id),
        diagnosticIds: target.diagnostics.map(({ id }) => id),
      });
      results.push(target);
    }
  }
  return results;
}
