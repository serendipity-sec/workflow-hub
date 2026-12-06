// Authored synthetic input is parsed only; never executed.
import { pathToFileURL } from "node:url";
const [dist, countString, scenario = "public"] = process.argv.slice(2);
const count = Number(countString);
const { createContext } = await import(
  pathToFileURL(dist + "/workflow/static-context.js")
);
const { buildValueFlow } = await import(
  pathToFileURL(dist + "/workflow/value-flow.js")
);
const initializers = {
  public: "let mixed=$json.body.flag?{}:'public';",
  scalar: "let mixed=$json.body.flag?{}:$json.body.password;",
  mutable: "const o={p:'public'};let mixed=$json.body.flag?o:'public';",
  overwrite:
    "const o={p:$json.body.password};let mixed=$json.body.flag?o:'public';",
  generator:
    "function* g(x){yield x}let mixed=$json.body.flag?g($json.body.password):['public'];",
  deferred:
    "const o={p:'public'};let root=o;" +
    "root={n:root};".repeat(40) +
    "let mixed=$json.body.flag?root:'public';",
};
if (!(scenario in initializers)) throw new Error("Unknown synthetic scenario");
const suffix =
  scenario === "mutable" || scenario === "deferred"
    ? "o.p=$json.body.password;console.log(mixed)"
    : scenario === "overwrite"
      ? "o.p='public';console.log(mixed)"
      : scenario === "generator"
        ? "const [v]=mixed;console.log(v)"
        : "console.log(mixed)";
const source =
  initializers[scenario] + "if($json.body.flag){}".repeat(count) + suffix;
const context = createContext(
  Buffer.from(
    JSON.stringify({
      nodes: [
        {
          id: "Input",
          name: "Input",
          type: "n8n-nodes-base.webhook",
          typeVersion: 2.1,
          parameters: {},
        },
        {
          id: "Code",
          name: "Code",
          type: "n8n-nodes-base.code",
          typeVersion: 2,
          parameters: { jsCode: source },
        },
      ],
      connections: {
        Input: { main: [[{ node: "Code", type: "main", index: 0 }]] },
      },
    }),
  ),
);
const start = performance.now();
const result = buildValueFlow(context).inspectCodeLogs(
  context.nodeByName.get("Code").key,
  source,
);
console.log(
  JSON.stringify({
    count,
    scenario,
    elapsedMs: Math.round(performance.now() - start),
    rss: process.memoryUsage().rss,
    arguments: result.arguments.length,
    secret: result.arguments.some((v) =>
      v.sensitivityClasses.includes("secret_candidate"),
    ),
    passwordOrigin: result.arguments.some((v) =>
      v.origins.some(
        (o) => o.kind === "webhook" && o.fieldPath === "/body/password",
      ),
    ),
    diagnostics: result.diagnostics,
  }),
);
