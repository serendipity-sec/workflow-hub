import { createHash } from "node:crypto";
import sqlParser from "node-sql-parser";
import { isObject } from "./static-context.js";
import type { AbstractValue, ValueFlow } from "./value-flow.js";
import { parameterTemplate } from "./parameter-template.js";
import { guardAppliesToIdentity } from "./item-proofs.js";

export type SqlDialect = "Postgresql" | "MySQL" | "TransactSQL";
export type SqlOperation =
  | "select"
  | "insert"
  | "update"
  | "delete"
  | "drop"
  | "alter"
  | "create"
  | "truncate"
  | "execute"
  | "unknown";
export interface SqlOperationDescription {
  status: "parsed" | "unsupported";
  operations: SqlOperation[];
  statementCount: number;
  valueParameterCount: number;
  structureHash: string | null;
  diagnosticCodes: string[];
}
const parser = new sqlParser.Parser();
const hash = (value: unknown): string =>
  createHash("sha256").update(JSON.stringify(value)).digest("hex");
const operationNames = new Set([
  "select",
  "insert",
  "update",
  "delete",
  "drop",
  "alter",
  "create",
  "truncate",
  "execute",
]);

export function inspectSqlOperation(
  query: string,
  dialect: SqlDialect = "Postgresql",
): SqlOperationDescription {
  const unavailable = (code: string): SqlOperationDescription => ({
    status: "unsupported",
    operations: [],
    statementCount: 0,
    valueParameterCount: 0,
    structureHash: null,
    diagnosticCodes: [code],
  });
  if (query.length > 16384) return unavailable("sql_parser_input_limit");
  try {
    // PostgreSQL's $N::type is valid in expressions where this parser version
    // only accepts ($N)::type. Parentheses preserve the value and cast. Never
    // rewrite quoted strings/identifiers, comments, or dollar-quoted bodies.
    const lexical = sqlLexicalView(query, dialect);
    if (lexical.diagnosticCodes.length)
      return unavailable(lexical.diagnosticCodes[0]!);
    const outside = dialect === "Postgresql" ? lexical.text : "";
    let normalized = query;
    for (const match of [
      ...outside.matchAll(/(?<![A-Za-z0-9_$\u0080-\uFFFF])\$(\d+)(?=\s*::)/g),
    ].reverse())
      normalized =
        normalized.slice(0, match.index) +
        "(" +
        match[0] +
        ")" +
        normalized.slice(match.index + match[0].length);
    const parsed = parser.astify(normalized, { database: dialect }) as unknown;
    const statements = Array.isArray(parsed) ? parsed : [parsed];
    if (statements.length > 32 || statements.some((item) => !isObject(item)))
      return unavailable("sql_statement_profile_unsupported");
    const operations: SqlOperation[] = statements.map((item) =>
      isObject(item) &&
      typeof item.type === "string" &&
      operationNames.has(item.type)
        ? (item.type as SqlOperation)
        : "unknown",
    );
    let count = 0,
      parameters = 0;
    const pending: unknown[] = [parsed];
    while (pending.length) {
      const value = pending.pop();
      if (Array.isArray(value)) {
        pending.push(...value);
        continue;
      }
      if (!isObject(value)) continue;
      if (++count > 4096) return unavailable("sql_ast_limit");
      // 일반 SELECT의 into 기본값은 {position:null}이며 생성 절이 아니다.
      if (
        dialect === "Postgresql" &&
        isObject(value.into) &&
        value.into.type === "into" &&
        value.into.expr !== undefined &&
        value.into.expr !== null &&
        !operations.includes("create")
      )
        operations.push("create");
      if (
        typeof value.type === "string" &&
        operationNames.has(value.type) &&
        !operations.includes(value.type as SqlOperation)
      )
        operations.push(value.type as SqlOperation);
      if (
        (value.type === "var" && value.prefix === "$") ||
        (value.type === "origin" && value.value === "?") ||
        (dialect === "TransactSQL" &&
          value.type === "column_ref" &&
          typeof value.column === "string" &&
          /^@[A-Za-z_][A-Za-z0-9_]*$/.test(value.column))
      )
        parameters++;
      for (const child of Object.values(value))
        if (isObject(child) || Array.isArray(child)) pending.push(child);
    }
    return {
      status: "parsed",
      operations,
      statementCount: statements.length,
      valueParameterCount: parameters,
      structureHash: hash(parsed),
      diagnosticCodes: [],
    };
  } catch {
    return unavailable("sql_parse_unsupported");
  }
}

interface SqlTemplate {
  expression: string;
  offset: number;
  end: number;
  quoted: boolean;
  valuePosition: boolean;
}
function sqlTemplates(
  query: string,
  holes: { expression: string; offset: number; end: number }[],
  dialect: SqlDialect,
): SqlTemplate[] {
  // n8n interpolation is independent of SQL quoting and comments. Mask JS
  // before lexing SQL so quotes/backslashes inside a hole cannot change the
  // SQL context, and never skip a hole while advancing over an escape.
  let skeleton = query;
  for (const hole of [...holes].reverse())
    skeleton =
      skeleton.slice(0, hole.offset) +
      "X".repeat(hole.end - hole.offset) +
      skeleton.slice(hole.end);
  const lexical = sqlLexicalView(skeleton, dialect);
  return holes.map((hole) => {
    const quoted = lexical.text[hole.offset] !== "X";
    return {
      ...hole,
      quoted,
      valuePosition:
        !quoted &&
        !lexical.diagnosticCodes.length &&
        /(?:=|<>|!=|<=|>=|<|>)\s*$/.test(lexical.text.slice(0, hole.offset)),
    };
  });
}
export function sqlLexicalView(
  query: string,
  dialect: SqlDialect,
): { text: string; diagnosticCodes: string[] } {
  let masked = "",
    quote: string | undefined,
    blockDepth = 0,
    line = false,
    dollar: string | undefined,
    escapeString = false,
    ambiguousString = false;
  const identifierPart = (value: string | undefined): boolean =>
    value !== undefined && /[A-Za-z0-9_$\u0080-\uFFFF]/.test(value);
  for (let index = 0; index < query.length; index++) {
    if (dollar) {
      if (query.startsWith(dollar, index)) {
        masked += " ".repeat(dollar.length);
        index += dollar.length - 1;
        dollar = undefined;
      } else masked += " ";
      continue;
    }
    if (line) {
      masked += " ";
      if (query[index] === "\n" || query[index] === "\r") line = false;
      continue;
    }
    if (blockDepth) {
      if (dialect !== "MySQL" && query.startsWith("/*", index)) {
        masked += "  ";
        index++;
        blockDepth++;
      } else if (query.startsWith("*/", index)) {
        masked += "  ";
        index++;
        blockDepth--;
      } else masked += " ";
      continue;
    }
    if (quote) {
      masked += " ";
      if (query[index] === quote) {
        if (query[index + 1] === quote) {
          masked += " ";
          index++;
        } else quote = undefined;
      } else if (query[index] === "\\") {
        if (escapeString || (dialect === "MySQL" && quote !== "]")) {
          if (index + 1 < query.length) {
            masked += " ";
            index++;
          }
        } else if (dialect === "Postgresql" && quote === "'") {
          // The workflow does not provide standard_conforming_strings. Do
          // not normalize or certify bindings across an ambiguous boundary.
          ambiguousString = true;
        }
      }
      continue;
    }
    const tag =
      dialect === "Postgresql" && !identifierPart(query[index - 1])
        ? /^(\$[A-Za-z_\u0080-\uFFFF][A-Za-z0-9_\u0080-\uFFFF]*\$|\$\$)/.exec(
            query.slice(index),
          )?.[1]
        : undefined;
    if (tag) {
      dollar = tag;
      masked += " ".repeat(tag.length);
      index += tag.length - 1;
    } else if (query.startsWith("--", index)) {
      line = true;
      masked += "  ";
      index++;
    } else if (query.startsWith("/*", index)) {
      blockDepth = 1;
      masked += "  ";
      index++;
    } else if (
      [
        "'",
        '"',
        ...(dialect === "MySQL" ? ["`"] : []),
        ...(dialect === "TransactSQL" ? ["["] : []),
      ].includes(query[index]!)
    ) {
      quote = query[index] === "[" ? "]" : query[index];
      escapeString =
        dialect === "Postgresql" &&
        quote === "'" &&
        /[eE]/.test(query[index - 1] ?? "") &&
        !identifierPart(query[index - 2]);
      masked += " ";
    } else masked += query[index];
  }
  return {
    text: masked,
    diagnosticCodes: ambiguousString
      ? ["sql_string_escape_context_unverified"]
      : quote || dollar || blockDepth
        ? ["sql_lexical_boundary_unresolved"]
        : [],
  };
}

export interface SqlQueryFacts {
  query: string;
  templates: (SqlTemplate & { value: AbstractValue })[];
  constantQuery: boolean;
  malformed: boolean;
  dynamicQuery?: AbstractValue;
}

/** Resolve bounded scalar definitions once; the resulting SQL is not another
 * n8n template. Both legacy and extended rules consume these same facts. */
export function sqlQueryFacts(
  raw: string,
  nodeKey: string,
  flow: ValueFlow,
  dialect: SqlDialect = "Postgresql",
): SqlQueryFacts {
  // Plain Postgres query text is substituted by getResolvables(), whose
  // {{...}} boundaries do not use n8n's backslash delimiter escaping.
  const template =
    raw.startsWith("=") || dialect !== "Postgresql"
      ? parameterTemplate(raw, "template")
      : (() => {
          const holes: { expression: string; offset: number; end: number }[] =
            [];
          let malformed = false;
          for (const match of raw.matchAll(/{{[\s\S]*?}}/g)) {
            if (holes.length >= 4096) {
              malformed = true;
              break;
            }
            holes.push({
              expression: match[0],
              offset: match.index,
              end: match.index + match[0].length,
            });
            if (parameterTemplate("=" + match[0]).malformed) malformed = true;
          }
          if (raw.indexOf("{{", holes.at(-1)?.end ?? 0) >= 0) malformed = true;
          return { text: raw, holes, malformed };
        })();
  const query = template.text;
  const templates = sqlTemplates(query, template.holes, dialect).map(
    (hole) => ({
      ...hole,
      value: flow.resolveExpression(nodeKey, hole.expression.slice(2, -2)),
    }),
  );
  if (template.holes.length && !template.malformed) {
    // Resolve each hole once. Resolving the full template and then its holes
    // again can exhaust the shared flow budget and invalidate later guards.
    const single =
      template.holes.length === 1 &&
      template.holes[0]!.offset === 0 &&
      template.holes[0]!.end === query.length;
    const value = single ? templates[0]!.value : undefined;
    if (
      value?.status === "resolved" &&
      typeof value.constant === "string" &&
      value.constant.length <= 16384
    ) {
      return {
        query: value.constant,
        templates: [],
        constantQuery: true,
        malformed: false,
      };
    }
    if (single)
      return {
        query,
        templates: [],
        constantQuery: false,
        malformed: false,
        dynamicQuery: value,
      };
    if (
      templates.length &&
      templates.every(
        (hole) =>
          hole.value.status === "resolved" &&
          typeof hole.value.constant === "string",
      )
    ) {
      let constant = query;
      for (const hole of [...templates].reverse()) {
        constant =
          constant.slice(0, hole.offset) +
          hole.value.constant +
          constant.slice(hole.end);
        if (constant.length > 16384) break;
      }
      if (constant.length <= 16384)
        return {
          query: constant,
          templates: [],
          constantQuery: true,
          malformed: false,
        };
    }
  }
  return {
    query,
    templates,
    constantQuery: false,
    malformed: template.malformed,
  };
}

/** Only parsed, single-statement SQL scalar comparator positions may consume
 * the same-value numeric proof. Quoted text and SQL structure never do. */
export function hasSqlNumericGuard(
  operation: SqlOperationDescription,
  template: { valuePosition: boolean },
  value: AbstractValue,
): boolean {
  return (
    operation.status === "parsed" &&
    operation.statementCount === 1 &&
    template.valuePosition &&
    value.status === "resolved" &&
    value.guards.some(
      (guard) =>
        guard.kind === "number_type" && guardAppliesToIdentity(value, guard),
    )
  );
}

export function sqlTemplateStructure(
  query: string,
  templates: SqlTemplate[],
): string {
  let structure = query;
  for (const [index, template] of [...templates.entries()].reverse())
    structure =
      structure.slice(0, template.offset) +
      (template.valuePosition
        ? String(970000 + index)
        : "__workflow_template_" + index) +
      structure.slice(template.end);
  return structure;
}
