import { parse } from "acorn";
import type { Context } from "./static-context.js";

/** Definition text only, never executed. Boundaries match n8n's pinned
 * extensions/expression-parser.ts: the first unescaped closer ends code even
 * inside a JS string/comment. Escaped closers are decoded before JS parsing. */
export interface ParameterTemplate {
  text: string;
  holes: { expression: string; offset: number; end: number }[];
  malformed: boolean;
  syntaxMalformed?: true;
  limitExceeded?: true;
}

/** Postgres selects only complete getResolvables() matches. Unselected braces
 * remain SQL data; this is a different boundary grammar from n8n templates. */
export function postgresQueryTemplate(text: string): ParameterTemplate {
  const holes: ParameterTemplate["holes"] = [];
  let syntaxMalformed = false;
  let cursor = 0;
  while (cursor < text.length) {
    const offset = text.indexOf("{{", cursor);
    if (offset < 0) break;
    const close = text.indexOf("}}", offset + 2);
    if (close < 0) break;
    if (holes.length >= 4096)
      return {
        text,
        holes,
        malformed: true,
        ...(syntaxMalformed ? { syntaxMalformed: true as const } : {}),
        limitExceeded: true,
      };
    cursor = close + 2;
    const expression = text.slice(offset, cursor);
    holes.push({ expression, offset, end: cursor });
    if (parameterTemplate("=" + expression).malformed) syntaxMalformed = true;
  }
  return {
    text,
    holes,
    malformed: syntaxMalformed,
    ...(syntaxMalformed ? { syntaxMalformed: true as const } : {}),
  };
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
        if (holes.length >= 4096)
          return {
            text,
            holes,
            malformed: true,
            ...(malformed ? { syntaxMalformed: true as const } : {}),
            limitExceeded: true,
          };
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
    if (holes.length >= 4096)
      return {
        text,
        holes,
        malformed: true,
        ...(malformed ? { syntaxMalformed: true as const } : {}),
        limitExceeded: true,
      };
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
  }
  if (start >= 0 && cursor === text.length) {
    if (holes.length >= 4096)
      return {
        text,
        holes,
        malformed: true,
        ...(malformed ? { syntaxMalformed: true as const } : {}),
        limitExceeded: true,
      };
    holes.push({
      expression: text.slice(start),
      offset: start,
      end: text.length,
    });
    malformed = true;
  }
  return {
    text,
    holes,
    malformed,
    ...(malformed ? { syntaxMalformed: true as const } : {}),
  };
}

export function isSelfWorkflowReference(
  reference: unknown,
  context: Context,
): boolean {
  if (typeof reference !== "string" || !reference.length) return false;
  if (reference.startsWith("=")) {
    const template = parameterTemplate(reference);
    if (template.malformed || template.holes.length !== 1) return false;
    const hole = template.holes[0]!;
    if (
      template.text.slice(0, hole.offset).trim().length > 0 ||
      template.text.slice(hole.end).trim().length > 0 ||
      template.text.trim() !== hole.expression
    )
      return false;
    return hole.expression.slice(2, -2).trim() === "$workflow.id";
  }
  return (
    typeof context.document.id === "string" &&
    context.document.id.length > 0 &&
    reference === context.document.id
  );
}
