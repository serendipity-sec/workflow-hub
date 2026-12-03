# Worker layout

`src/cli.ts` remains the command entry (`dist/cli.js`). Implementation modules are grouped by responsibility:

| Directory         | Responsibility                                                                          |
| ----------------- | --------------------------------------------------------------------------------------- |
| `src/contracts/`  | Legacy SQL, static inspection and assessment schemas and limits                         |
| `src/workflow/`   | n8n parsing, safe locations, node profiles and bounded value/code/binary provenance     |
| `src/rules/`      | Content, settings, SQL, egress, AI and other static security rules                      |
| `src/analysis/`   | Legacy SQL and static orchestration and comparison                                      |
| `src/assessment/` | Evidence, environment, policy, child definitions, remediation and assessment comparison |
| `src/runtime/`    | Trusted I/O, API client, subprocesses, Docker launcher and native scanner adapters      |
| `src/service/`    | Coverage explanations, Korean service presentation and optional LLM explanation         |
| `src/lambda/`     | SQS handler, backend adapter and isolated analysis child process                        |

TypeScript preserves this structure under `dist/`. The Docker entry is `dist/runtime/assessment-entry.js`; the native Python helper stays in `tools/`. Permission-limited analysis children can read the compiled worker tree and their declared dependencies, without permission to execute workflow code or write files. Artifact verification hashes every compiled module recursively.

`test/` contains domain-named suites. `test/regressions/` groups review-driven regression suites by behavior; the normal `npm test` command discovers both directories. `fixtures/` holds synthetic inputs. [Validation records](../validation/README.md) contain reproducible commands and historical measurements. The [historical index](../validation/history/README.md) groups older results by version while preserving their original paths and hashes; the [script index](../validation/history/entrypoints.md) groups the existing commands by purpose. Fresh runs write to ignored `evidence-local/` or a newly selected output, and do not rewrite historical receipts. See [validation](validation.md) and [assessment validation](assessment-validation.md).

The Lambda adapter follows the [backend worker contract](../../docs/SCAN_API_CONTRACT.md). Team AWS deployment and integration remain to be verified under #18.
