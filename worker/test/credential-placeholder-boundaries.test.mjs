import assert from "node:assert/strict";
import test from "node:test";
import { analyzeStatic } from "../dist/analysis/static-engine.js";
import { isCredentialPlaceholder } from "../dist/workflow/credential-placeholder.js";

test("brackets alone never downgrade opaque configured passwords", () => {
  for (const value of [
    "<mR8wT2>",
    "[alpha123]",
    "{abCdEf}",
    "<winter>",
    "__OPAQUE__",
    "Bearer <ghp_example123>",
  ]) {
    assert.equal(isCredentialPlaceholder(value), false, value);
    const result = analyzeStatic(
      Buffer.from(
        JSON.stringify({
          nodes: [
            {
              name: "Configuration",
              type: "n8n-nodes-base.set",
              typeVersion: 3.4,
              parameters: {
                assignments: {
                  assignments: [{ name: "password", type: "string", value }],
                },
              },
            },
          ],
          connections: {},
        }),
      ),
      {
        tool: "gitleaks",
        version: "8.30.1",
        status: "completed",
        findings: [],
      },
    );
    const rule = result.rules.find(
      (entry) => entry.ruleId === "CONTENT_SECRET_CANDIDATE",
    );
    assert.ok(
      rule.findings.some(
        (finding) =>
          finding.severity === "high" &&
          finding.evidence[0].code === "literal_credential_field",
      ),
      value,
    );
  }
});

test("wrapped semantic setup markers retain their placeholder classification", () => {
  for (const value of [
    "<YOUR_PASSWORD>",
    "Bearer <YOUR_TOKEN>",
    "[API_KEY]",
    "{token}",
    "__CLIENT_SECRET__",
  ]) {
    assert.equal(isCredentialPlaceholder(value), true, value);
  }
});
