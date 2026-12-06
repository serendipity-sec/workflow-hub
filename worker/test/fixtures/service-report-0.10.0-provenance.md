# Frozen 0.10.0 presentation fixture

`service-report-0.10.0.json` is the report produced by the complete historical
worker source at commit `64ca84c0b8930350f848545a0f81c0aaba2b174d` (engine 0.10.0,
assessment 1.0.0), independently compiled with Node 24.14.0. Its package dependency
declarations match the current pinned versions. No current source was overlaid.

The input is the same authored webhook → Code definition as the presentation
unit test. Workflow SHA-256:
`b2ad5490f6596dc038d05264312f5c23791e3a813c949b40d09f8d5d64d368c7`.
The Code string is analyzed as data; it is not executed. Native tools are mocked
unit inputs, so this fixture makes no native accuracy or performance claim.
Policy evaluation time is fixed at `2026-11-23T00:00:00.000Z`.

The historical renderer produced inspection digest
`1732cc14909f76140cf076d39e5b4a7d9a9b21405dd58c5e70c90a7c88a4e803`
and service-report digest
`ff49f1aca816cf25e28ec20aaff1b75c59ec45c23059f9c9db9640a5dd372807`.
The test applies the current legacy renderer to these fixed historical values
and checks both original digests; it does not rebuild the old fixture from
current findings or rewrite its version.

The raw generated JSON (SHA-256
`9d9daea8806366b6c0cba9fbdfa7e70dd03b22668a02b2c19066889fa28647ff`)
and the complete source/build receipt are preserved outside the checkout under
`output/security-worker-pr71-fixes-20261203/`. The tracked JSON may be formatted
by Prettier; formatting preserves every parsed value and property order.
