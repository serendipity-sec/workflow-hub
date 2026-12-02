import { parse } from "acorn";

/** Definition text only, never executed. Boundaries match n8n's pinned
 * extensions/expression-parser.ts: the first unescaped closer ends code even
 * inside a JS string/comment. Escaped closers are decoded before JS parsing. */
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
  const holes: ParameterTemplate["holes"] = [];
  let cursor = 0,
    start = -1,
    malformed = false;
  while (cursor < text.length) {
    const match = (start < 0 ? /\\?(\{\{)/ : /\\?(\}\})/).exec(
      text.slice(cursor),
    );
    if (!match) {
      if (start >= 0) {
        holes.push({
          expression: text.slice(start),
          offset: start,
          end: text.length,
        });
        malformed = true;
        start = -1;
      }
      break;
    }
    const at = cursor + match.index;
    cursor = at + match[0].length;
    if (match[0].startsWith("\\")) continue;
    if (start < 0) {
      start = at;
      continue;
    }
    const body = text.slice(start + 2, at).replace(/\\\}\}/g, "}}");
    try {
      parse(`(${body}\n)`, {
        ecmaVersion: "latest",
        allowAwaitOutsideFunction: true,
      });
    } catch {
      malformed = true;
    }
    holes.push({ expression: `{{${body}}}`, offset: start, end: cursor });
    start = -1;
    if (holes.length >= 4096) {
      malformed = true;
      break;
    }
  }
  if (start >= 0 && cursor === text.length) {
    holes.push({
      expression: text.slice(start),
      offset: start,
      end: text.length,
    });
    malformed = true;
  }
  return { text, holes, malformed };
}
