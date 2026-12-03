// Synthetic real-person contexts only; run against the fixed native helper.
import { spawnSync } from "node:child_process";
import { writeFile } from "node:fs/promises";
const root =
  process.env.SECURITY_EVAL_ROOT ??
  (await import("node:url")).fileURLToPath(
    new URL("../../..", import.meta.url),
  );
const image = process.argv[2] ?? process.env.SECURITY_EVAL_IMAGE;
const texts = [
  "Gemini works with John Smith on API integration.",
  "Gemini and John Smith configured the API.",
  "John Smith and Gemini reviewed the API integration.",
  "Gemini was born in London and configured the API.",
  "Dr. Gemini configured the API.",
  "Gemini, the engineer, configured the API.",
  "The manager Gemini configured the API.",
  "Pinecone and John Smith configured the API.",
  "Dr. Pinecone configured the API.",
  "Pinecone, the engineer, configured the API.",
];
const fields = texts.map((value, index) => ({
  index,
  value,
  namedEntities: "prose",
  role: "instruction_prose",
  literalSegments: null,
  mappingPartial: false,
}));
const docker = process.env.SECURITY_EVAL_DOCKER ?? "docker";
const run = spawnSync(
  docker,
  [
    "run",
    "--rm",
    "--interactive",
    "--pull=never",
    "--network=none",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--memory=1g",
    "--cpus=1",
    "--pids-limit=96",
    "--tmpfs=/tmp:rw,noexec,nosuid,size=64m",
    "--entrypoint",
    "/opt/nlp/bin/python",
    image,
    "-I",
    "-B",
    "/opt/worker/tools/native-inspection.py",
    "nlp",
  ],
  {
    input: JSON.stringify({ fields }),
    encoding: "utf8",
    windowsHide: true,
    maxBuffer: 2 * 1024 * 1024,
  },
);
if (run.status !== 0) throw Error(run.stderr);
const native = JSON.parse(run.stdout);
const findings = native.findings.map((f) => ({
  ...f,
  token: Array.from(texts[f.fieldIndex]).slice(f.start, f.end).join(""),
}));
const output = {
  image,
  status: native.status,
  findings,
  diagnostics: native.diagnostics,
};
await writeFile(
  (process.env.SECURITY_EVAL_OUTPUT ??
    root + "/output/security-worker-improvements-20261202") +
    "/" +
    (process.argv[3] ?? "native-sameword-probe.json"),
  JSON.stringify(output, null, 2) + "\n",
  { flag: "wx" },
);
console.log(JSON.stringify(output));
