# Historical validation record index

This index groups the earlier root-level JSON records by the release label in each filename. A record may describe a different engine version. Follow the accompanying documentation and each record's own scope before interpreting a result. The public-sample and synthetic checks do not establish general detection accuracy, and historical LLM records do not describe the current PR's validation scope.

The JSON files remain at their original paths because saved records and existing links refer to those paths. Their bytes are unchanged. [SHA256SUMS](SHA256SUMS) records their fingerprints; the worker tests check both those fingerprints and the historical path-and-hash references between records.

For the fixed S5 (0.11.1) validation record, see [security improvement validation](../security-improvement-20261203/README.md). For runnable entry points, see the [script index](entrypoints.md).

## Version 0.10.0

Context: [Performance and scope](../../docs/performance-and-scope-0.10.0.md).

| Record                                                                                    | Contents                               |
| ----------------------------------------------------------------------------------------- | -------------------------------------- |
| [assessment-runtime-0.10.0-results.json](../assessment-runtime-0.10.0-results.json)       | Assessment runtime                     |
| [native-profile-0.10.0-results.json](../native-profile-0.10.0-results.json)               | Native scanner profile                 |
| [performance-and-scope-0.10.0-results.json](../performance-and-scope-0.10.0-results.json) | Performance and scope summary          |
| [public-additional-0.10.0-results.json](../public-additional-0.10.0-results.json)         | Additional public samples              |
| [public-assessment-0.10.0-results.json](../public-assessment-0.10.0-results.json)         | Public sample assessment               |
| [public-service-path-0.10.0-results.json](../public-service-path-0.10.0-results.json)     | Public sample modification and recheck |

## Version 0.9.0

Context: [Service scope](../../docs/service-scope-0.9.0.md).

| Record                                                                                                | Contents                                                 |
| ----------------------------------------------------------------------------------------------------- | -------------------------------------------------------- |
| [assessment-runtime-0.9.0-results.json](../assessment-runtime-0.9.0-results.json)                     | Assessment runtime                                       |
| [coverage-causes-0.9.0-results.json](../coverage-causes-0.9.0-results.json)                           | Coverage cause comparison                                |
| [inspection-0.9.0-results.json](../inspection-0.9.0-results.json)                                     | Offline service presentation                             |
| [legacy-0.9.0-results.json](../legacy-0.9.0-results.json)                                             | Legacy synthetic corpus                                  |
| [native-profile-0.9.0-results.json](../native-profile-0.9.0-results.json)                             | Native scanner profile                                   |
| [public-additional-0.9.0-results.json](../public-additional-0.9.0-results.json)                       | Additional public samples                                |
| [public-assessment-0.9.0-first-pass-results.json](../public-assessment-0.9.0-first-pass-results.json) | Public assessment first pass, including recorded failure |
| [public-assessment-0.9.0-results.json](../public-assessment-0.9.0-results.json)                       | Public sample assessment                                 |
| [public-regressions-0.9.0-results.json](../public-regressions-0.9.0-results.json)                     | Public sample regressions                                |
| [public-service-path-0.9.0-results.json](../public-service-path-0.9.0-results.json)                   | Public sample modification and recheck                   |
| [service-scope-0.9.0-results.json](../service-scope-0.9.0-results.json)                               | Service scope summary                                    |
| [service-scope-regressions-0.9.0-results.json](../service-scope-regressions-0.9.0-results.json)       | Service scope regressions                                |
| [static-corpus-0.9.0-results.json](../static-corpus-0.9.0-results.json)                               | Synthetic static corpus                                  |

## Version 0.8.0

Context: [Partial coverage causes](../../docs/partial-causes-0.8.0.md).

| Record                                                                              | Contents                               |
| ----------------------------------------------------------------------------------- | -------------------------------------- |
| [assessment-runtime-0.8.0-results.json](../assessment-runtime-0.8.0-results.json)   | Assessment runtime                     |
| [coverage-causes-0.8.0-results.json](../coverage-causes-0.8.0-results.json)         | Coverage cause comparison              |
| [inspection-0.8.0-results.json](../inspection-0.8.0-results.json)                   | Offline service presentation           |
| [llm-public-three-0.8.0-results.json](../llm-public-three-0.8.0-results.json)       | Historical LLM, three public samples   |
| [partial-causes-0.8.0-results.json](../partial-causes-0.8.0-results.json)           | Partial coverage analysis              |
| [public-additional-0.8.0-results.json](../public-additional-0.8.0-results.json)     | Additional public samples              |
| [public-assessment-0.8.0-results.json](../public-assessment-0.8.0-results.json)     | Public sample assessment               |
| [public-regressions-0.8.0-results.json](../public-regressions-0.8.0-results.json)   | Public sample regressions              |
| [public-service-path-0.8.0-results.json](../public-service-path-0.8.0-results.json) | Public sample modification and recheck |
| [static-corpus-0.8.0-results.json](../static-corpus-0.8.0-results.json)             | Synthetic static corpus                |

## Version 0.7.0

Context: [Service inspection](../../docs/service-inspection-0.7.0.md).

| Record                                                                                  | Contents                               |
| --------------------------------------------------------------------------------------- | -------------------------------------- |
| [assessment-runtime-0.7.0-results.json](../assessment-runtime-0.7.0-results.json)       | Assessment runtime                     |
| [inspection-0.7.0-results.json](../inspection-0.7.0-results.json)                       | Offline service presentation           |
| [llm-public-10-0.7.0-results.json](../llm-public-10-0.7.0-results.json)                 | Historical LLM, 10 public samples      |
| [llm-public-15-0.7.0-results.json](../llm-public-15-0.7.0-results.json)                 | Historical LLM, 15 public samples      |
| [llm-synthetic-0.7.0-results.json](../llm-synthetic-0.7.0-results.json)                 | Historical synthetic LLM checks        |
| [native-profile-0.7.0-results.json](../native-profile-0.7.0-results.json)               | Native scanner profile                 |
| [public-additional-0.7.0-results.json](../public-additional-0.7.0-results.json)         | Additional public samples              |
| [public-assessment-0.7.0-results.json](../public-assessment-0.7.0-results.json)         | Public sample assessment               |
| [public-coverage-0.7.0-results.json](../public-coverage-0.7.0-results.json)             | Public coverage comparison             |
| [public-recheck-2490-0.7.0-results.json](../public-recheck-2490-0.7.0-results.json)     | Public sample 2490 recheck             |
| [public-regressions-0.7.0-results.json](../public-regressions-0.7.0-results.json)       | Public sample regressions              |
| [public-service-path-0.7.0-results.json](../public-service-path-0.7.0-results.json)     | Public sample modification and recheck |
| [remediation-expansion-0.7.0-results.json](../remediation-expansion-0.7.0-results.json) | Expanded synthetic remediation         |
| [service-inspection-0.7.0-results.json](../service-inspection-0.7.0-results.json)       | Service inspection summary             |
| [static-corpus-0.7.0-results.json](../static-corpus-0.7.0-results.json)                 | Synthetic static corpus                |

## Version 0.6.0

Context: [Static expansion](../../docs/static-expansion.md).

| Record                                                                              | Contents                               |
| ----------------------------------------------------------------------------------- | -------------------------------------- |
| [native-profile-0.6.0-results.json](../native-profile-0.6.0-results.json)           | Native scanner profile                 |
| [node-profile-sources-0.6.0.json](../node-profile-sources-0.6.0.json)               | Node profile source identifiers        |
| [public-assessment-0.6.0-results.json](../public-assessment-0.6.0-results.json)     | Public sample assessment               |
| [public-coverage-0.6.0-results.json](../public-coverage-0.6.0-results.json)         | Public coverage comparison             |
| [public-regressions-0.6.0-results.json](../public-regressions-0.6.0-results.json)   | Public sample regressions              |
| [public-service-path-0.6.0-results.json](../public-service-path-0.6.0-results.json) | Public sample modification and recheck |
| [static-corpus-0.6.0-results.json](../static-corpus-0.6.0-results.json)             | Synthetic static corpus                |
| [static-expansion-0.6.0-results.json](../static-expansion-0.6.0-results.json)       | Static expansion summary               |

## Version 0.5.0

Context: [Partial coverage follow-up](../../docs/public-partial-followup.md).

| Record                                                                              | Contents                               |
| ----------------------------------------------------------------------------------- | -------------------------------------- |
| [native-profile-0.5.0-results.json](../native-profile-0.5.0-results.json)           | Native scanner profile                 |
| [partial-followup-0.5.0-results.json](../partial-followup-0.5.0-results.json)       | Partial coverage follow-up             |
| [public-assessment-0.5.0-results.json](../public-assessment-0.5.0-results.json)     | Public sample assessment               |
| [public-coverage-0.5.0-results.json](../public-coverage-0.5.0-results.json)         | Public coverage comparison             |
| [public-regressions-0.5.0-results.json](../public-regressions-0.5.0-results.json)   | Public sample regressions              |
| [public-service-path-0.5.0-results.json](../public-service-path-0.5.0-results.json) | Public sample modification and recheck |
| [static-corpus-0.5.0-results.json](../static-corpus-0.5.0-results.json)             | Synthetic static corpus                |

## Version 0.4.0

Context: [Worker completion](../../docs/worker-completion.md).

| Record                                                                              | Contents                               |
| ----------------------------------------------------------------------------------- | -------------------------------------- |
| [native-profile-0.4.0-results.json](../native-profile-0.4.0-results.json)           | Native scanner profile                 |
| [public-assessment-0.4.0-results.json](../public-assessment-0.4.0-results.json)     | Public sample assessment               |
| [public-regressions-0.4.0-results.json](../public-regressions-0.4.0-results.json)   | Public sample regressions              |
| [public-service-path-0.4.0-results.json](../public-service-path-0.4.0-results.json) | Public sample modification and recheck |
| [worker-ci-lease-fix-0.4.0-results.json](../worker-ci-lease-fix-0.4.0-results.json) | CI lease deadline fix validation       |
| [worker-completion-0.4.0-results.json](../worker-completion-0.4.0-results.json)     | Worker completion summary              |

## Version 0.1.2

Context: [Original validation](../../docs/validation.md).

| Record                                                    | Contents                |
| --------------------------------------------------------- | ----------------------- |
| [legacy-0.1.2-results.json](../legacy-0.1.2-results.json) | Legacy synthetic corpus |

## Earlier records without a version in the filename

Context: [Original validation](../../docs/validation.md) and [static validation](../../docs/static-validation.md).

| Record                                                                    | Contents                                   |
| ------------------------------------------------------------------------- | ------------------------------------------ |
| [assessment-runtime-results.json](../assessment-runtime-results.json)     | Assessment runtime                         |
| [case-sha256.json](../case-sha256.json)                                   | Synthetic corpus input and manifest hashes |
| [external-results.json](../external-results.json)                         | External comparison                        |
| [native-inspection-results.json](../native-inspection-results.json)       | Synthetic native inspection                |
| [native-normal-parity.json](../native-normal-parity.json)                 | Native SQL normal-behavior comparison      |
| [pr19-review-results.json](../pr19-review-results.json)                   | PR 19 review follow-up                     |
| [public-assessment-results.json](../public-assessment-results.json)       | Public sample assessment                   |
| [public-service-path-results.json](../public-service-path-results.json)   | Public sample modification and recheck     |
| [public-static-results.json](../public-static-results.json)               | Public static compatibility                |
| [remediation-behavior-results.json](../remediation-behavior-results.json) | Synthetic remediation behavior             |
| [static-corpus-results.json](../static-corpus-results.json)               | Synthetic static corpus                    |
| [static-tool-results.json](../static-tool-results.json)                   | Static tool and boundary checks            |
| [worker-results.json](../worker-results.json)                             | Worker comparison                          |
