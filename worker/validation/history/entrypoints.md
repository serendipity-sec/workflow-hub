# Validation script index

These scripts retain their existing paths so recorded commands, imports, and CI jobs continue to work. Consult the linked documentation for prerequisites and the scope of each check; some require Docker, downloaded public samples, or external services. A past result is not evidence that the same check has been rerun now.

## Core inputs and helpers

| Script                                                  | Purpose                                         |
| ------------------------------------------------------- | ----------------------------------------------- |
| [corpus.mjs](../corpus.mjs)                             | Load and verify the frozen synthetic corpus     |
| [baselines.mjs](../baselines.mjs)                       | External comparison helpers                     |
| [output-files.mjs](../output-files.mjs)                 | Protect frozen inputs and existing output files |
| [n8n-audit.sh](../n8n-audit.sh)                         | n8n comparison helper                           |
| [postgres-control.sh](../postgres-control.sh)           | PostgreSQL control helper                       |
| [native-bound-control.mjs](../native-bound-control.mjs) | Native SQL behavior comparison                  |

## Worker and static checks

| Script                                                                  | Purpose                                      |
| ----------------------------------------------------------------------- | -------------------------------------------- |
| [verify.mjs](../verify.mjs)                                             | Baseline worker and external comparisons     |
| [verify-legacy-current.mjs](../verify-legacy-current.mjs)               | Current behavior on the legacy corpus        |
| [verify-static-corpus.mjs](../verify-static-corpus.mjs)                 | Synthetic static corpus                      |
| [verify-static-tools.mjs](../verify-static-tools.mjs)                   | Static tool and boundary checks              |
| [verify-assessment-runtime.mjs](../verify-assessment-runtime.mjs)       | Assessment runtime checks                    |
| [verify-native-inspection.mjs](../verify-native-inspection.mjs)         | Native inspection checks                     |
| [verify-native-profile.mjs](../verify-native-profile.mjs)               | Native scanner profile checks                |
| [verify-remediation-behavior.mjs](../verify-remediation-behavior.mjs)   | Synthetic remediation behavior               |
| [verify-remediation-expansion.mjs](../verify-remediation-expansion.mjs) | Expanded synthetic remediation checks        |
| [verify-lambda-runtime.py](../verify-lambda-runtime.py)                 | Local Lambda runtime and mock-backend checks |

## Public sample checks

| Script                                                                | Purpose                                      |
| --------------------------------------------------------------------- | -------------------------------------------- |
| [collect-public-sample.mjs](../collect-public-sample.mjs)             | Collect selected public samples              |
| [audit-public-coverage.mjs](../audit-public-coverage.mjs)             | Compare public-sample coverage               |
| [compare-coverage-causes.mjs](../compare-coverage-causes.mjs)         | Compare coverage causes                      |
| [verify-public-assessment.mjs](../verify-public-assessment.mjs)       | Assess frozen public samples                 |
| [verify-public-regressions.mjs](../verify-public-regressions.mjs)     | Public-sample regression checks              |
| [verify-public-service-paths.mjs](../verify-public-service-paths.mjs) | Public-sample modification and recheck paths |
| [verify-public-static.mjs](../verify-public-static.mjs)               | Public-sample static compatibility           |

## Historical service and LLM checks

| Script                                                  | Purpose                                      |
| ------------------------------------------------------- | -------------------------------------------- |
| [verify-inspection.mjs](../verify-inspection.mjs)       | Service presentation and payload preparation |
| [verify-service-scope.mjs](../verify-service-scope.mjs) | Service scope checks                         |
| [verify-llm-service.mjs](../verify-llm-service.mjs)     | Historical public-sample LLM checks          |
| [verify-llm-synthetic.mjs](../verify-llm-synthetic.mjs) | Historical synthetic LLM checks              |

The LLM scripts are retained for the historical records; they are outside the current PR's static-scan and Lambda validation scope. See [worker validation](../../docs/validation.md) and [assessment validation](../../docs/assessment-validation.md) for commands and limitations.
