# Worker validation records

This directory contains reproducible checks and historical results. Start with the record for the code version and validation scope being reviewed.

| Location                                                                                   | Contents                                                                         |
| ------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------- |
| [Historical result index](history/README.md)                                               | Earlier records grouped by version and linked to their original files            |
| [Validation script index](history/entrypoints.md)                                          | Checks and helpers grouped by purpose, with their existing entry points          |
| [Historical checksums](history/SHA256SUMS)                                                 | SHA-256 fingerprints of the original root-level JSON records                     |
| [security-improvement-20261203/](security-improvement-20261203/README.md)                  | S5 static-scan measurements, evaluation limits, and the fixed holdout protocol   |
| [PR #71 review fixes](security-improvement-20261203/reviews/pr71-review-fixes-20261203.md) | Review fixes and follow-up validation                                            |
| [security-improvement-20261202/](security-improvement-20261202/)                           | Synthetic semantic, performance, and independent review records from development |

The historical files and scripts remain at their original paths. Some saved results contain paths and SHA-256 values for other records, and existing commands also use those paths. The indexes make those files easier to find without changing their contents or breaking existing references. New checks should use a purpose-specific directory; new results should be written to ignored `evidence-local/` or another explicitly selected output directory.

The dated records describe the versions and environments they identify. Local mock or emulator results do not establish a completed team AWS deployment.
