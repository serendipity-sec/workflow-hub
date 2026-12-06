import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
test("Lambda ENI deny targets function-code calls without a circular Function reference", async () => {
  const template = JSON.parse(
    await readFile(
      new URL("../deploy/lambda-stack.json", import.meta.url),
      "utf8",
    ),
  );
  const statements =
    template.Resources.Role.Properties.Policies[0].PolicyDocument.Statement;
  const allow = statements.find(
    (s) =>
      s.Effect === "Allow" &&
      Array.isArray(s.Action) &&
      s.Action.includes("ec2:CreateNetworkInterface"),
  );
  const deny = statements.find(
    (s) => s.Sid === "DenyFunctionCodeEniOperations",
  );
  assert.deepEqual(deny.Action, allow.Action);
  assert.equal(deny.Effect, "Deny");
  assert.equal(deny.Resource, "*");
  assert.equal(
    deny.Condition.ArnEquals["lambda:SourceFunctionArn"]["Fn::Sub"],
    "arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:function:${AWS::StackName}-scanner",
  );
  assert.equal(
    template.Resources.Function.Properties.FunctionName["Fn::Sub"],
    "${AWS::StackName}-scanner",
  );
  assert.equal(
    JSON.stringify(template.Resources.Role).includes('"Function"'),
    false,
  );
  assert.equal(
    template.Resources.Function.Properties.Environment.Variables
      .WORKER_ALLOW_PRIVATE_HTTP,
    undefined,
  );
  assert.equal(
    template.Parameters.BackendOrigin.AllowedPattern,
    "https://[^/]+",
  );
});

test("a coordinated token rotation changes the Lambda dynamic version reference", async () => {
  const template = JSON.parse(
    await readFile(
      new URL("../deploy/lambda-stack.json", import.meta.url),
      "utf8",
    ),
  );
  assert.equal(template.Parameters.WorkerTokenSecretVersionId.Default, "");
  assert.deepEqual(template.Conditions.PinnedWorkerToken, {
    "Fn::Not": [{ "Fn::Equals": [{ Ref: "WorkerTokenSecretVersionId" }, ""] }],
  });
  const [condition, pinned, current] =
    template.Resources.Function.Properties.Environment.Variables
      .WORKER_API_TOKEN["Fn::If"];
  assert.equal(condition, "PinnedWorkerToken");
  assert.ok(
    pinned["Fn::Sub"].endsWith(
      ":SecretString:token::${WorkerTokenSecretVersionId}}}",
    ),
  );
  assert.ok(current["Fn::Sub"].endsWith(":SecretString:token}}"));
});
