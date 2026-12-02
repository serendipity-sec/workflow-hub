// Authored source is parsed as data only. No workflow or Code is executed.
import { pathToFileURL } from "node:url";
const [dist, scenario = "late", countText = "129"] = process.argv.slice(2);
const count = Number(countText);
const { createContext } = await import(
  pathToFileURL(dist + "/workflow/static-context.js")
);
const { buildValueFlow } = await import(
  pathToFileURL(dist + "/workflow/value-flow.js")
);
const initial = scenario === "overwrite" ? "$json.body.password" : "'public'";
const final = scenario === "late" ? "$json.body.password" : "'public'";
const source =
  `async function g(x){${scenario === "rejected" ? "throw" : "return"} x}const o={p:${initial}};let value={};` +
  Array.from(
    { length: count },
    (_, i) => `if($json.body.flag)value=g('public-${i}');`,
  ).join("") +
  `if($json.body.flag)value=g(${scenario === "rejected" ? "$json.body.password" : "o"});o.p=${final};let resolved;try{resolved=await value}catch(e){resolved=e}console.log(resolved)`;
const node = (name, type, parameters = {}, typeVersion = 1) => ({
  id: name,
  name,
  type: `n8n-nodes-base.${type}`,
  typeVersion,
  parameters,
});
const context = createContext(
  Buffer.from(
    JSON.stringify({
      nodes: [
        node("Input", "webhook", {}, 2.1),
        node("Code", "code", { jsCode: source }, 2),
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
    scenario,
    count,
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
