# Lambda SQS adapter

`dist/lambda/handler.handler` dispatches the shared queue's `security_scan` and
`assessment_comparison` messages against the owning backend's
`docs/SCAN_API_CONTRACT.md` sections 6, 7 and 9. It does not invoke an external LLM
or execute uploaded workflow nodes, Code, expressions or SQL.

## Configuration

- `WORKER_API_BASE_URL`: fixed HTTPS origin, without path, credentials, query or
  fragment. HTTP origins, including private IP addresses, are rejected before any
  authenticated request. No URL is accepted in a queue message. Redirects are rejected.
  TLS certificate-chain and hostname validation stay enabled.
- `WORKER_API_TOKEN`: service Bearer token matching backend `WORKER_API_TOKENS`.
  Authentication is Bearer, not an HMAC protocol. The result `Idempotency-Key`
  is the SHA-256 of the exact submitted JSON bytes.
- `WORKER_SQS_QUEUE_ARN`: required SQS source ARN. Production entry rejects
  messages from another event source or queue.

Configure the Lambda event source mapping with `ReportBatchItemFailures` and
batch size 1. The adapter supports partial batch failures; larger batches execute
sequentially and use the remaining invocation budget. Keep the Lambda timeout
above the 180-second analysis limit plus downloads and result upload, and set SQS
visibility according to Lambda's timeout/retry guidance. Backend lease recovery
owns creation of a new attempt; the worker never invents attempt IDs.

## Runtime boundaries

The parent downloads the original bytes, caps streamed response sizes and checks
recorded size and SHA-256 before analysis. Comparison downloads check both scan
IDs and the workflow input hashes in headers and assessments; their byte hashes
are not workflow hashes. Analysis runs in the separate process maintained by
`subprocess.ts`; that process receives no backend token, AWS environment
credentials or model configuration. A child process is a resource/cancellation
boundary, not an independently verified network sandbox or IAM boundary. Keep
Lambda networking and role permissions restricted in deployment configuration.

The parent extends the server lease at most every 25 seconds (earlier for a short
lease), observes returned expiration times, and aborts analysis on heartbeat
failure, cancellation, expiration or invocation deadline. Analysis timeout while
the lease is still active submits `timed_out`. Every exit cancels timers and waits
for an outstanding heartbeat. Terminal lifecycle responses are acknowledged;
unknown API errors, authentication failures and ambiguous network failures remain
in `batchItemFailures` for delivery retry. Invalid queue messages are retained for
the configured DLQ, never interpreted as URLs.

Results are serialized once, capped at 6 MiB for scans and 3 MiB for comparisons,
and submitted with an exact-byte digest. A transport failure, server error, or
429 can trigger one retry with the same body and key. A retry delay must fit within
the confirmed lease and remaining invocation budget. Redelivery after a previously accepted attempt is safely
rejected by the backend lifecycle contract; the adapter does not recompute a
second result for an accepted attempt. Assessment error reports become failure
envelopes rather than invalid `completed` results.

## Verification boundary

`test/lambda-adapter.test.mjs` uses synthetic messages and an injected HTTP
transport, covering byte identity, result retry identity, tampered input,
malformed message isolation, heartbeat cancellation, authentication failure,
analysis timeout, comparison dispatch, failed assessments, stream limits and
origin restrictions. These are local contract tests. No AWS resource, live queue,
backend token, real workflow or external AI API is used; deployment and an actual
private-network integration test remain separate operator work.

The local RIC harness keeps the local AWS Runtime API on HTTP but sends backend
Bearer requests only over a separate HTTPS mock endpoint. It generates a synthetic
ephemeral CA and fixed-hostname certificate inside the mock tmpfs; only that test
worker trusts its CA via `NODE_EXTRA_CA_CERTS`. It first proves an untrusted CA and
wrong hostname are rejected. No TLS verification bypass is used. On POSIX the mock
alone uses the output-directory owner's uid/gid; the actual worker and analyzer
still run as uid 65532 with read-only root and dropped capabilities. These are local
test credentials and certificates, not a production trust configuration.
