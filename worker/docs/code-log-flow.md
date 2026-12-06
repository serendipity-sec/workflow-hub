# Bounded JavaScript log value flow

`src/workflow/code-log-flow.ts` adds lexical binding and local value tracking to the JavaScript console portion of `N8N_EXTENDED_OUTPUT_DATA`. The current output profile is **1.7.0** and outbound profile is **1.6.0**. Historical output reports keep their original profile and evidence. Comparing different output profiles cannot certify remediation solely from a disappeared finding. The [supported semantics](security-improvement/05-semantic-conformance.md), [S5 evaluation](../validation/security-improvement-20261203/README.md), and [0.11.2 review validation](../validation/security-improvement-20261203/reviews/pr71-review-fixes-20261203.md) describe later work beyond the dated pilot below.

## Supported observations

The effect analyzer reads Acorn ASTs and uses the same `AbstractValue`/`BoundedCodeHost` evaluation, projections, source annotations and sensitivity model as the existing value-flow engine. It does not execute uploaded JavaScript. Its own value-flow budget prevents log analysis from consuming the SQL and outbound rules' transfer budget. It does not upgrade the existing Code return-value profile to complete support for either item mode.

- Local aliases, overwrites and destructured values retain possible origins and sensitivity at console calls.
- Function/block bindings, function parameters, catch parameters and hoisted `var` declarations distinguish local names from the global console. A local object with an empty `log` function is not a global output call.
- Fixed computed console members, console object aliases, method aliases and `globalThis.console` are recognized when their bindings are established.
- Branches preserve alternative values and possible global loggers. Helpers use their defining lexical scope; caller-local shadowing does not replace a helper's free bindings.
- Loops propagate dependencies through a bounded abstract iteration and widen written values conservatively. The zero-iteration alternative and `code_log_loop_summary` remain. Iteration counts, termination and arbitrary loop semantics are not proved.
- JSON serialization of an input alias retains the whole-object transfer observation independently of secret/personal candidates and preserves the first/current/all/index item scope. The service combines the same sink's extent and sensitivity in one card while retaining raw evidence. A fixed null replacer with numeric or whitespace spacing is supported; dynamic replacers and spacing retain dependencies and an explicit gap.

Data-transfer findings remain `candidate`, not an observed log event or a verified confidentiality breach. A generic public console call is an informational configuration observation. General `code_logging_semantics_partial` remains. Supported object-literal getter reads and setter assignments produce concrete static effects; an accessor definition alone does not. Unknown calls, mutation, recursion, unsupported syntax, excessive source/AST/transfer work and scope limits retain specific gaps. Arbitrary prototype/Proxy accessors, module-defined loggers, runtime reassignment and scheduling remain unsupported.

Captured writes, object mutations and unproved branch/default alternatives are conservatively joined. This can retain extra candidates after a possible overwrite; the focused pilot does not establish a general false-positive rate. Unresolved callable possibilities survive joins even when another alternative is modeled, so a partial helper result cannot erase the concrete analysis gap.

The log analysis bounds source text at 64 KiB, transfers at 4,096, scope depth at 16, expression depth at 32, helper recursion at six active calls, helper alternatives at eight and recorded arguments at 128. Shared object summaries are memoized at joins. Abstract value shapes are capped at 512 expanded nodes per value and 16,384 shape visits per analysis; widening retains aggregate sensitivity and reports `code_log_value_shape_limit` rather than expanding nested aliases indefinitely.

## Evidence and regression

The Phase 0 development cases are in the local report `output/security-worker-phase0-20261129` outside this checkout. Original public JSON stays in the ignored local runtime directory. The repository tests use synthetic JSON only.

`test/code-log-flow.test.mjs` covers direct/alias/loop secret logs, local console and public constants, overwrite, lexical/block/hoisted bindings, helper parameters and captured scope, conditional loggers, switch fall-through, bounded recursion, whole-input serialization, return/catch behavior, unresolved calls and source budgets. These are limited static predicates; they do not establish general JavaScript analysis completeness.

### 0.11 follow-up reference and summary boundaries

Effective throw completions bind catch objects to their finalized heap identities. Explicit and uncertain exception alternatives remain separate; a caught object's mutation can reach an existing alias. Computed member reads and destructuring refresh the retained receiver after key effects without evaluating the key twice. Enumerable computed property-name provenance belongs to an object's aggregate/serialization summary, not every selected property value or its definedness.

Complete local maps summarize their current children rather than obsolete construction data. Depth, cycle and flow-budget frontiers retain known current candidates and deferred references, including generator inputs and mixed object/scalar alternatives. This does not execute generator bodies or claim full JavaScript semantics. The independent synthetic replays and bounded alias/write/read matrix are recorded in [the follow-up review](../validation/security-improvement-20261202/review-r104-r109-independent.md). Existing production budgets remain unchanged.

Deferred reachability summaries separate scalar facts from live allocation references. Complete, equal fork graphs are deduplicated; a bounded fingerprint that cannot describe a complete graph never proves equality. Joined generator inputs already include their generator alternatives' inputs, so historical alternative wrappers are not traversed again through the same edge. This prevents recursive retention of copied deferred graphs without increasing the 256 MiB runtime heap or analysis budgets. Candidate collection at a known environment resolves current allocations, including public overwrites. The service keeps summary-limit diagnostics as actionable analysis gaps.

Generator creation and resumption remain outside the precise execution profile. Possible candidates include the environment at resumption: a public scalar argument can therefore acquire a conservative candidate from an unrelated later mutation. Conversely, an expression that appears only inside a deferred, uncalled helper body is not guaranteed to be observed. Evaluated captured values and known input candidates are retained; neither a candidate nor its absence proves what a generator will yield. Independent tests record these two limitations separately from bounded resource and supported-value checks.

Async helpers retain evaluated result/rejection candidates and an explicit resumption gap. A rejected promise does not terminate the caller's following synchronous statements. Unresolved callback consumers retain receiver and argument dependencies, but promise settlement, callback scheduling and exact fulfillment values are not certified. Known synchronous throws still stop the corresponding path.

Definedness and truthiness are separate facts: placeholder data for a modeled console method is not JavaScript `undefined`. Joins retain a definite truthiness only when every alternative agrees. Dynamic getter choices run as separate possible paths alongside ordinary properties. Logical assignments evaluate their reference/key/get once and preserve the path that skips RHS and setter execution. Async returns forward known rejection dependencies from returned async values without certifying promise settlement or timing.

Catch parameter patterns enter their own lexical scope before sequential defaults are evaluated; outer names cannot replace preceding catch bindings. This is not a full temporal-dead-zone interpreter. Serialization passes the actual property/index key to a supported nested `toJSON`, retaining the empty key only for the root. Template substitutions snapshot each evaluated operand, while binary operands resolve their current heap after both operands' effects. Finite numeric increments/decrements update the binding or member once and distinguish prefix/postfix results; unmodeled coercions widen while retaining known sources. Successful callback returns and known rejection dependencies enter unresolved-call summaries without proving callback scheduling. Passing a function to a known non-callback operation does not execute its body.

Compound assignments also materialize retained operands from the current heap, preserving earlier scalar read snapshots. Serialization resolves `toJSON` through the partition-aware reader and snapshots enumerable keys after that lookup's getter effects; later property getters do not retroactively extend the key snapshot. Normal helper continuations propagate their allocation state to the caller separately from finalized throw completions. Unresolved callback consumers join skipped/called alternatives, retain both possible synchronous throws and result rejection dependencies, and preserve unknown later/default/rest arguments. Known helper calls still distinguish actually missing arguments.

Normal continuation heaps also restore allocations changed only on a synchronous throwing path, so that path cannot contaminate a later normal log. Catch observations and mutations before an async rejection remain separate supported possibilities. Call/array spreads, array patterns and `for-of` resolve their source allocation before extracting scalar elements; an already extracted scalar remains a snapshot.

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
