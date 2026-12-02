# Synthetic Lambda fixture provenance

These fixtures contain only the synthetic Python workflow from
`worker/validation/verify-lambda-runtime.py` and the unmodified inspection and
versions produced by a real local Lambda Runtime Interface Client invocation.
No user workflow, worker token, queue identity or raw transport metadata is stored.
The API test rebinds only task/attempt/run/version IDs in the submission envelope;
the input bytes, inspection, recorded workflow hash and engine/rule versions stay
unchanged. The policy evaluation timestamp remains in this acceptance fixture.

Source run: `output/security-worker-static-lambda-20261203/lambda-runtime-s1-r3/state.json`.
Source state SHA-256: `6db9bfea7cc493836d8cdd37e5042c909fe984e26d69181325b664da96c37c11`.
Workflow SHA-256: `ad7e697197a831f3a31749e053e5929543257e9eae4348bf39aa99a1e7b6b57c`.
Compact UTF-8 inspection fixture SHA-256:
`efcf89ca7ffca843f96163910a490a9717cb7aee06d3fcb769d2a12309b8b5a3`.

The source image ran Gitleaks 8.30.1, Presidio 2.2.366, spaCy 3.8.18,
`en_core_web_sm@3.8.0`, and the Python static analyzer; all modes completed.
This checks the local Spring/PostgreSQL/private-object-store API contract using
mocked storage/queue. It does not verify AWS deployment, real S3/SQS, or Supabase.
If the final image changes the synthetic inspection semantics, refresh the fixture
from that image's successful local RIC run and update the provenance hashes.

Final-image parity was rechecked against both successful scans in
`output/security-worker-static-lambda-20261203/lambda-runtime-s3/state.json`.
Image: `sha256:2b1fa10426bcbc407be96fa9ce7fef248c996fe3819810a88ebe4ff57fdbdfa2`.
Final source state SHA-256:
`65373ec8cd2892755f635848d7cf3e12954ec19301d5880f21ab8ace8124f48c`.
Both final inspections equal this unchanged raw fixture after excluding only
`/assessment/files/*/policy/evaluatedAt`. Their shared canonical normalized SHA-256
is `fb4e58c7395d164a3dca48ed284ef3fb8597278f472969e830b22a2f8d38e2f9`.
Workflow SHA-256 and all six submitted version fields match exactly. Both scans
completed Gitleaks 8.30.1 and the NLP/Python modes (Python 3.11.2, Presidio 2.2.366,
spaCy 3.8.18, model `en_core_web_sm@3.8.0`); diagnostic scope limits remain present
and were not removed. The local receipt is
`output/security-worker-static-lambda-20261203/lambda-final-fixture-parity.json`.
