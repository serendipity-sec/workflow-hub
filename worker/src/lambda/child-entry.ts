import { z } from "zod";
import { assessBytes } from "../assessment/assessment-engine.js";
import { compareAssessment } from "../assessment/assessment-compare.js";
import { limits } from "../contracts/contract.js";
import { staticVersions } from "../contracts/static-contract.js";
import { runGitleaks } from "../runtime/gitleaks.js";
import { runNativeInspection } from "../runtime/native-inspection.js";
import { presentInspection } from "../service/inspection.js";

const schema = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("security_scan"),
    workflow: z
      .string()
      .max(Math.ceil(limits.fileBytes / 3) * 4)
      .regex(
        /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/,
      ),
  }),
  z.strictObject({
    kind: z.literal("assessment_comparison"),
    before: z.unknown(),
    after: z.unknown(),
  }),
]);
try {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    const bytes = Buffer.from(chunk as Buffer);
    size += bytes.length;
    if (size > 5 * 1024 * 1024) throw new Error("input_limit");
    chunks.push(bytes);
  }
  const input = schema.parse(
    JSON.parse(Buffer.concat(chunks).toString("utf8")),
  );
  let output: unknown;
  if (input.kind === "security_scan") {
    const bytes = Buffer.from(input.workflow, "base64");
    if (bytes.length > limits.fileBytes) throw new Error("input_limit");
    const assessment = await assessBytes(bytes, {
      collectTools: async (context) => {
        const gitleaks = await runGitleaks(context.fields, {
          executable: "/usr/local/bin/gitleaks",
        });
        const native = await runNativeInspection(context, {
          pythonExecutable: "/opt/nlp/bin/python",
        });
        return { gitleaks, native };
      },
    });
    const inspection = await presentInspection(assessment, { enabled: false });
    output = {
      inspection,
      versions: {
        contractVersion: "1.0.0",
        inspectionVersion: inspection.inspectionVersion,
        assessmentVersion: assessment.assessmentVersion,
        engineVersion: assessment.engineVersion,
        rulesVersion: staticVersions.rules,
        adapterVersion: staticVersions.adapter,
      },
    };
  } else output = { comparison: compareAssessment(input.before, input.after) };
  const serialized = JSON.stringify(output);
  if (Buffer.byteLength(serialized) > 6 * 1024 * 1024)
    throw new Error("output_limit");
  process.stdout.write(serialized);
} catch {
  // No uploaded content, parser messages, native output or credentials in logs.
  process.stderr.write('{"code":"analysis_failed"}\n');
  process.exitCode = 1;
}
