# Worker validation records

This directory contains reproducible checks and historical results. Start with the record for the code version and validation scope being reviewed.

| Location                                                                                   | Contents                                                                         |
| ------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------- |
| [security-improvement-20261203/](security-improvement-20261203/README.md)                  | S5 static-scan measurements, evaluation limits, and the fixed holdout protocol   |
| [PR #71 review fixes](security-improvement-20261203/reviews/pr71-review-fixes-20261203.md) | Review fixes and follow-up validation                                            |
| [security-improvement-20261202/](security-improvement-20261202/)                           | Synthetic semantic, performance, and independent review records from development |
| Root `*-results.json` files                                                                | Earlier result snapshots kept at their recorded paths                            |
| Root `verify-*.mjs` files                                                                  | Validation entry points and their helper modules                                 |
| [Historical checksums](history/SHA256SUMS)                                                 | SHA-256 fingerprints of the original root-level JSON records                     |

The synthetic input hash manifest used by the validation corpus lives beside the inputs in [fixtures](../fixtures/case-sha256.json). The original [validation/case-sha256.json](case-sha256.json) remains byte-identical for existing links; a test checks both copies. The public sample collector lives in [scripts](../scripts/collect-public-sample.mjs); its [old entry point](collect-public-sample.mjs) remains available for existing commands.

Historical results and validation commands keep their existing paths where other records, links, or CI use them. New runs should write to ignored `evidence-local/` or another explicitly selected output directory, leaving historical measurements unchanged. Local mock or emulator results do not establish a completed team AWS deployment.
