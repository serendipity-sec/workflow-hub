# Synthetic Lambda fixture provenance

Current fixtures contain the synthetic workflow from `worker/validation/verify-lambda-runtime.py`
and the unmodified inspection and versions from one completed final S5 real local
RIC invocation. No user workflow, token, queue identity or transport metadata is
stored. The API test rebinds only envelope task/attempt/run/version IDs; original
workflow bytes and the complete inspection, including its policy timestamp, stay intact.

Source: `output/security-worker-static-completion-20261203/lambda-runtime-s5/state.json`.
State SHA-256: `81545acc220fd367ff1c90ae5b9c33bad31864903019d5f12cd1018963f0b3ea`.
Image: `sha256:faf3141a339660513d566f53cf018782cc92a789552d789d18c8a17aaa09bfe1`.
Workflow SHA-256 (unchanged): `ad7e697197a831f3a31749e053e5929543257e9eae4348bf39aa99a1e7b6b57c`.
Inspection fixture SHA-256: `2d96228e1d731931d7d57f134e15642d6d64696ef608cb65441e5242e6e21154`.
Versions fixture SHA-256: `d23cf374d726a13925101514f87338034ab760713b6763b34b09380847457b34`.

The actual inspection completed Gitleaks 8.30.1 and native NLP/Python modes:
Python 3.11.2, Presidio 2.2.366, spaCy 3.8.18, `en_core_web_sm@3.8.0`.
Assessment is 1.1.0, engine 0.11.1, rules 0.2.0. Scope diagnostics remain present.
The final S5 RIC harness passed six invocations, including repeated scan,
hash mismatch, malformed JSON, comparison and wrong queue cases.

## Preserved history and exact refresh difference

Before overwrite the old raw S1 fixtures were copied outside the checkout to
`output/security-worker-static-completion-20261203/backend-fixture-s1-preserved/`.
Old inspection SHA-256: `efcf89ca7ffca843f96163910a490a9717cb7aee06d3fcb769d2a12309b8b5a3`.
Old versions SHA-256: `875fdcdcc619280f420732ab3486379823ce99fd092538d2a7c9a4d08f64dbdc`.
Old source: `output/security-worker-static-lambda-20261203/lambda-runtime-s1-r3/state.json`;
state SHA-256 `6db9bfea7cc493836d8cdd37e5042c909fe984e26d69181325b664da96c37c11`.

Exact recursive inspection comparison found only these changed paths:

- `/assessment/engineVersion`
- `/assessment/files/0/policy/evaluatedAt`
- `/llm/context/engineVersion`
- `/llm/contextSha256`
- `/serviceReport/engineVersion`

Engine version and its derived context hash changed; the timestamp is the new
invocation's actual value. No field was normalized, deleted or rewritten in the
current fixture. Full hashes and native evidence are recorded in
`output/security-worker-static-completion-20261203/backend-fixture-s5-refresh.json`.
The earlier S1-to-S3 parity record remains in
`output/security-worker-static-lambda-20261203/lambda-final-fixture-parity.json`;
it excluded only `/assessment/files/*/policy/evaluatedAt` and concerns the older engine.

This is local real Spring/PostgreSQL acceptance with in-memory private storage and
queue. It does not verify AWS deployment, real S3/SQS, or Supabase integration.
