# Worker validation records

This directory keeps reproducible checks and historical results. Start with the record for the code version and validation scope being reviewed.

| Location                                                                                                      | Contents                                                                         |
| ------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| [security-improvement-20261203/](security-improvement-20261203/README.md)                                     | S5 static-scan measurements, evaluation limits, and the fixed holdout protocol   |
| [security-improvement-20261203/reviews/](security-improvement-20261203/reviews/pr71-review-fixes-20261203.md) | PR #71 review fixes and follow-up validation                                     |
| [security-improvement-20261202/](security-improvement-20261202/)                                              | Synthetic semantic, performance, and independent review records from development |
| [verify-lambda-runtime.py](verify-lambda-runtime.py)                                                          | Local Lambda runtime and mock-backend verification used by CI                    |
| [verify-native-profile.mjs](verify-native-profile.mjs)                                                        | Native scanner profile verification                                              |
| Root `*-results.json` files                                                                                   | Earlier versioned result snapshots, retained at their original paths             |
| Root `verify-*.mjs` files                                                                                     | Earlier validation entry points that use those snapshots and fixtures            |

The dated records describe the versions and environments they identify. Local mock or emulator results do not establish a completed team AWS deployment. New runs should write to ignored `evidence-local/` or another explicitly selected output directory, leaving historical measurements unchanged.
