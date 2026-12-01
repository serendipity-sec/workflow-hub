# Bounded JavaScript log value flow

`src/workflow/code-log-flow.ts` adds lexical binding and local value tracking to the JavaScript console portion of `N8N_EXTENDED_OUTPUT_DATA`. The output profile is **1.6.0**; the outbound profile remains 1.5.0. Historical output reports keep their original profile and evidence. Comparing different output profiles cannot certify remediation solely from a disappeared finding.

## Supported observations

The effect analyzer reads Acorn ASTs and uses the same `AbstractValue`/`BoundedCodeHost` evaluation, projections, source annotations and sensitivity model as the existing value-flow engine. It does not execute uploaded JavaScript. Its own value-flow budget prevents log analysis from consuming the SQL and outbound rules' transfer budget. It does not upgrade the existing Code return-value profile to complete support for either item mode.

- Local aliases, overwrites and destructured values retain possible origins and sensitivity at console calls.
- Function/block bindings, function parameters, catch parameters and hoisted `var` declarations distinguish local names from the global console. A local object with an empty `log` function is not a global output call.
- Fixed computed console members, console object aliases, method aliases and `globalThis.console` are recognized when their bindings are established.
- Branches preserve alternative values and possible global loggers. Helpers use their defining lexical scope; caller-local shadowing does not replace a helper's free bindings.
- Loops propagate dependencies through a bounded abstract iteration and widen written values conservatively. The zero-iteration alternative and `code_log_loop_summary` remain. Iteration counts, termination and arbitrary loop semantics are not proved.
- JSON serialization of an input alias retains the whole-object transfer observation. Known secret/personal candidates take precedence over the generic whole-object code, as in existing transfer rules.

Findings remain `candidate`, not an observed log event or a verified confidentiality breach. General `code_logging_semantics_partial` remains. Unknown calls, mutation, recursion, unsupported syntax, excessive source/AST/transfer work and scope limits retain specific gaps. Getters, arbitrary module-defined loggers, runtime reassignment and scheduling cannot be certified safe.

Captured writes, object mutations and unproved branch/default alternatives are conservatively joined. This can retain extra candidates after a possible overwrite; the focused pilot does not establish a general false-positive rate. Unresolved callable possibilities survive joins even when another alternative is modeled, so a partial helper result cannot erase the concrete analysis gap.

The log analysis bounds source text at 64 KiB, transfers at 4,096, scope depth at 16, expression depth at 32, helper recursion at six active calls, helper alternatives at eight and recorded arguments at 128. Shared object summaries are memoized at joins. Abstract value shapes are capped at 512 expanded nodes per value and 16,384 shape visits per analysis; widening retains aggregate sensitivity and reports `code_log_value_shape_limit` rather than expanding nested aliases indefinitely.

## Evidence and regression

The Phase 0 development cases are in the local report `output/security-worker-phase0-20261129` outside this checkout. Original public JSON stays in the ignored local runtime directory. The repository tests use synthetic JSON only.

`test/code-log-flow.test.mjs` covers direct/alias/loop secret logs, local console and public constants, overwrite, lexical/block/hoisted bindings, helper parameters and captured scope, conditional loggers, switch fall-through, bounded recursion, whole-input serialization, return/catch behavior, unresolved calls and source budgets. These are limited static predicates; they do not establish general JavaScript analysis completeness.

### 2026-11-29 paired development pilot

The same 31 public originals and 12 controlled derivatives were reassessed in a pinned Docker image. All 129 Gitleaks/NLP/Python AST tool invocations completed. Uploaded workflows, expressions and Code were not executed. The 29 predeclared static predicates and single-analyst labels were unchanged; the 12 reserved holdout definitions were not downloaded or analyzed.

| Fixed predicates                                              |        Before |         After |
| ------------------------------------------------------------- | ------------: | ------------: |
| Controlled log TP / misses / FP / TN (5 cases)                | 1 / 2 / 1 / 1 | 3 / 0 / 0 / 2 |
| All focused TP / misses / FP / TN (29 cases, including six U) | 7 / 4 / 8 / 4 | 9 / 2 / 7 / 5 |
| U retained                                                    |             6 |             6 |
| Existing focused TPs retained                                 |             7 |             7 |

Alias and loop-carried secret logs gained the missing transfer evidence; the local no-op console false positive disappeared. Native tool results and finding signatures outside the output rule were identical across all 43 inputs. All assessments remained partial/inconclusive.

The natural whole-input log case gained personal-data candidate evidence, but the existing precedence over `whole_object_transferred` leaves that frozen detail predicate missed; it was not counted as an additional TP. The query-language miss, Guard/basic-SQL mismatch, metadata NLP and fixed-command false positives remain separate work. These purposive development observations are not general accuracy or exploitability measurements.

The final local evidence is `output/security-worker-code-logs-verified-20261129` outside this checkout, with raw reports kept in its separately hashed local runtime directory. Worker verification passed 649 tests, including 26 scope regressions; the synthetic corpus passed 27 assertions/cases including its expected error and unsupported states. Previous iterations and baseline artifacts were preserved.

The implementation references [ECMAScript environment records](https://tc39.es/ecma262/multipage/executable-code-and-execution-contexts.html#sec-environment-records) for lexical binding and [n8n Code documentation](https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.code/) for modes and console use. These specifications motivate the model; regression and actual worker results establish its tested scope.
