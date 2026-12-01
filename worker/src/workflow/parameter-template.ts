/** Definition text only. Expressions are parsed by ValueFlow, never executed.
 * SQL opts into template mode because its node evaluates embedded templates
 * even without the usual leading '=' marker. */
export interface ParameterTemplate {
  text: string;
  holes: { expression: string; offset: number; end: number }[];
  malformed: boolean;
}

export function parameterTemplate(
  value: string,
  mode: "n8n" | "template" = "n8n",
): ParameterTemplate {
  if (mode === "n8n" && !value.startsWith("="))
    return { text: value, holes: [], malformed: false };
  const text = value.startsWith("=") ? value.slice(1) : value;
  const holes = [...text.matchAll(/\{\{([\s\S]*?)\}\}/g)].map((match) => ({
    expression: match[0],
    offset: match.index,
    end: match.index + match[0].length,
  }));
  const remainder = text.replace(/\{\{([\s\S]*?)\}\}/g, "");
  return { text, holes, malformed: /\{\{|\}\}/.test(remainder) };
}
