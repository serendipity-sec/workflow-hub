import { createSqsHandler } from "./adapter.js";
import { runIsolatedAnalysis } from "./subprocess.js";
import type { SqsEvent, LambdaContext } from "./adapter.js";

export async function handler(event: SqsEvent, context: LambdaContext) {
  const queueArn = process.env.WORKER_SQS_QUEUE_ARN;
  if (
    !queueArn ||
    !/^arn:aws(?:-[a-z]+)?:sqs:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]+(?:\.fifo)?$/.test(
      queueArn,
    )
  )
    throw new Error("WORKER_SQS_QUEUE_ARN is required");
  if (
    !Array.isArray(event.Records) ||
    event.Records.some((record) => {
      const source = record as typeof record & {
        eventSource?: string;
        eventSourceARN?: string;
      };
      return (
        source.eventSource !== "aws:sqs" || source.eventSourceARN !== queueArn
      );
    })
  )
    throw new Error("Unexpected Lambda event source");
  return createSqsHandler({
    baseUrl: process.env.WORKER_API_BASE_URL ?? "",
    token: process.env.WORKER_API_TOKEN ?? "",
    allowPrivateHttp: process.env.WORKER_ALLOW_PRIVATE_HTTP === "true",
    analyze: runIsolatedAnalysis,
  })(event, context);
}
