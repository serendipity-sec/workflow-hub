import assert from "node:assert/strict";
import test from "node:test";
import { createContext } from "../dist/workflow/static-context.js";
import {
  classifyFieldRole,
  programLiteralSegments,
  templateLiteralSegments,
} from "../dist/workflow/field-semantics.js";
import {
  nativeInspectionResultSchema,
  nativeCandidateTrace,
  analyzeNativeInspection,
  nativeNlpScope,
  nativeSourceAnnotations,
} from "../dist/runtime/native-inspection.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";

const ctx = (type = "httpRequest", version = 4.2) =>
  createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          {
            id: "n",
            name: "n",
            type: "n8n-nodes-base." + type,
            typeVersion: version,
            parameters: {
              queryParameters: {
                parameters: [{ name: "lang", value: "Lang" }],
              },
              jsCode: "const person = 'John Smith';",
              content: "Configure Pinecone API integration",
            },
          },
        ],
        connections: {},
      }),
    ),
  );
const field = (c, suffix) =>
  c.fields.find((f) => f.kind === "value" && f.pointer.endsWith(suffix));
const result = (f, analysis, version = "2.0.0") => ({
  tool: "native_inspection",
  version,
  modes: [
    {
      mode: "nlp",
      status: "completed",
      findings: [
        {
          fieldIndex: f.index,
          code: "nlp_person_candidate",
          start: 0,
          end: Array.from(f.value).length,
          line: null,
          ...(analysis ? { analysis } : {}),
        },
      ],
      diagnostics: [],
      versions: {
        python: "3.12.10",
        presidio: "2.2.366",
        spacy: "3.8.18",
        model: "en_core_web_sm@3.8.0",
      },
    },
  ],
});
const candidate = {
  recognizerId: "SpacyRecognizer",
  score: 0.85,
  role: "data_value",
  disposition: "candidate",
  reasonCode: "recognizer_candidate",
  spanScope: "exact",
  offsetEncoding: "unicode_code_points",
};

test("N01/N02: pinned HTTP key role excludes name NER but not the same data value; future/unknown nodes remain data", () => {
  const c = ctx(),
    key = field(c, "/queryParameters/parameters/0/name"),
    value = field(c, "/queryParameters/parameters/0/value");
  assert.equal(classifyFieldRole(c, key).role, "schema_key");
  assert.equal(nativeNlpScope(key, c), "metadata");
  assert.equal(nativeNlpScope(value, c), "data");
  assert.equal(
    analyzeNativeInspection(
      c,
      result(key, { ...candidate, role: "schema_key" }),
    )[0].findings.length,
    0,
  );
  assert.equal(
    analyzeNativeInspection(c, result(value, candidate))[0].findings.length,
    1,
  );
  for (const c2 of [ctx("httpRequest", 999), ctx("communityNode", 4.2)])
    assert.equal(
      classifyFieldRole(c2, field(c2, "/queryParameters/parameters/0/name"))
        .role,
      "unknown",
    );
  const emailResult = result(key, { ...candidate, role: "schema_key" });
  emailResult.modes[0].findings[0].code = "nlp_email_candidate";
  assert.equal(analyzeNativeInspection(c, emailResult)[0].findings.length, 1);
});
test("N05: Code literals are parsed without execution; decoded escapes are explicitly field-scoped", () => {
  const p = programLiteralSegments(
    "throw Error('John Smith'); globalThis.sideEffect = 1;",
  );
  assert.equal(p.partial, false);
  assert.equal(p.segments[0].text, "John Smith");
  assert.equal(globalThis.sideEffect, undefined);
  assert.equal(
    programLiteralSegments("const x='John\\u0020Smith'").segments[0].mapping,
    "field",
  );
  assert.equal(programLiteralSegments("@ malformed").partial, true);
  assert.equal(programLiteralSegments("a".repeat(65537)).partial, true);
  const c = ctx("code", 2);
  assert.equal(
    classifyFieldRole(c, field(c, "/jsCode")).role,
    "program_literal",
  );
});
test("N05: template literal segments share pinned n8n boundary semantics", () => {
  const p = templateLiteralSegments(
    '=Contact John Smith {{ "\\}}" }} from London',
  );
  assert.deepEqual(
    p.segments.map((s) => s.text),
    ["Contact John Smith ", " from London"],
  );
  assert.equal(p.partial, false);
  assert.equal(templateLiteralSegments("=Contact {{ broken").partial, true);
});
test("N06: code-point offset conversion preserves emoji and Hangul prefixes", () => {
  const c = createContext(
    Buffer.from(
      JSON.stringify({ nodes: [], connections: {}, notes: "😀한 John Smith" }),
    ),
  );
  const f = field(c, "/notes"),
    r = result(f, candidate);
  r.modes[0].findings[0].start = 3;
  r.modes[0].findings[0].end = 13;
  const trace = nativeCandidateTrace(c, r)[0];
  assert.equal(trace.startUtf16, 4);
  assert.equal(trace.endUtf16, 14);
  assert.equal(f.value.slice(trace.startUtf16, trace.endUtf16), "John Smith");
});
test("N03/N07: technical dispositions cannot suppress payload findings; native v1 decoding remains strict", () => {
  const c = ctx(),
    f = field(c, "/0/value");
  const r = result(f, {
    ...candidate,
    disposition: "technical_context",
    reasonCode: "reviewed_product_setup_context",
  });
  assert.ok(
    analyzeNativeInspection(c, r)[0].diagnostics.some(
      (d) => d.code === "native_invalid_report",
    ),
  );
  assert.ok(
    analyzeNativeInspection(c, r)[0].findings.some((finding) =>
      finding.evidence.some((e) => e.code === "nlp_person_candidate"),
    ),
  );
  assert.ok(
    nativeInspectionResultSchema.safeParse(result(f, undefined, "1.0.0"))
      .success,
  );
  assert.equal(
    nativeInspectionResultSchema.safeParse(result(f, candidate, "1.0.0"))
      .success,
    false,
  );
  assert.equal(
    nativeInspectionResultSchema.safeParse(result(f, undefined)).success,
    false,
  );
});
test("N07: exact Set literal candidate reaches downstream projection; note does not become runtime taint", () => {
  const c = createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          {
            id: "set",
            name: "Set",
            type: "n8n-nodes-base.set",
            typeVersion: 3.4,
            parameters: {
              assignments: {
                assignments: [
                  { name: "value", type: "string", value: "John Smith" },
                  { name: "public", type: "string", value: "public" },
                ],
              },
            },
          },
          {
            id: "next",
            name: "Next",
            type: "n8n-nodes-base.code",
            typeVersion: 2,
            parameters: { jsCode: "console.log($json.value)" },
          },
        ],
        connections: {
          Set: { main: [[{ node: "Next", type: "main", index: 0 }]] },
        },
      }),
    ),
  );
  const f = field(c, "/assignments/0/value"),
    annotations = nativeSourceAnnotations(c, result(f, candidate));
  assert.equal(annotations.length, 1);
  assert.equal(annotations[0].fieldPath, "/value");
  const flow = buildValueFlow(c, { sourceAnnotations: annotations });
  assert.ok(
    flow
      .resolve(c.nodes[1].key, "={{ $json.value }}")
      .sensitivityClasses.includes("pii_candidate"),
  );
  assert.equal(
    flow
      .resolve(c.nodes[1].key, "={{ $json.public }}")
      .sensitivityClasses.includes("pii_candidate"),
    false,
  );
  const note = ctx("stickyNote", 1),
    nf = field(note, "/content");
  assert.equal(
    nativeSourceAnnotations(
      note,
      result(nf, { ...candidate, role: "instruction_prose" }),
    ).length,
    0,
  );
});

test("PR71 minor: a later dotted write replaces an ancestor string only in dot notation mode", () => {
  for (const [later, dotNotation, kept] of [
    ["profile.city", true, false],
    ["profile.city", false, true],
    ["other", true, true],
    ["profile", true, false],
  ]) {
    const c = createContext(
      Buffer.from(
        JSON.stringify({
          nodes: [
            {
              id: "set",
              name: "Set",
              type: "n8n-nodes-base.set",
              typeVersion: 3.4,
              parameters: {
                options: { dotNotation },
                assignments: {
                  assignments: [
                    { name: "profile", type: "string", value: "John Smith" },
                    { name: later, type: "string", value: "London" },
                  ],
                },
              },
            },
          ],
          connections: {},
        }),
      ),
    );
    const f = field(c, "/assignments/0/value");
    assert.equal(
      nativeSourceAnnotations(c, result(f, candidate)).some(
        (a) => a.fieldPath === "/profile",
      ),
      kept,
    );
  }
});
test("reviewed note product disposition stays separate from real PII and unsupported content", () => {
  for (const version of [1, 999]) {
    const c = ctx("stickyNote", version);
    const f = field(c, "/parameters/content");
    const technical = result(f, {
      ...candidate,
      role: version === 1 ? "instruction_prose" : "unknown",
      disposition: "technical_context",
      reasonCode: "reviewed_product_setup_context",
    });
    const evaluated = analyzeNativeInspection(c, technical)[0];
    if (version === 1) {
      assert.equal(evaluated.findings.length, 0);
      assert.ok(
        evaluated.diagnostics.some(
          (d) => d.code === "nlp_technical_entity_filtered",
        ),
      );
      const person = result(f, { ...candidate, role: "instruction_prose" });
      assert.equal(analyzeNativeInspection(c, person)[0].findings.length, 1);
    } else {
      assert.ok(
        evaluated.diagnostics.some((d) => d.code === "native_invalid_report"),
      );
    }
  }
});

test("PR71: Set dotNotation equivalence compares parsed path components across dot and bracket spellings", () => {
  for (const [later, dotNotation, kept] of [
    ['profile["name"]', true, false],
    ["profile['name']", true, false],
    ['["profile"]["name"]', true, false],
    ['profile["name"]', false, true],
  ]) {
    const c = createContext(
      Buffer.from(
        JSON.stringify({
          nodes: [
            {
              id: "set",
              name: "Set",
              type: "n8n-nodes-base.set",
              typeVersion: 3.4,
              parameters: {
                options: { dotNotation },
                assignments: {
                  assignments: [
                    {
                      name: "profile.name",
                      type: "string",
                      value: "John Smith",
                    },
                    { name: later, type: "string", value: "public" },
                  ],
                },
              },
            },
            {
              id: "next",
              name: "Next",
              type: "n8n-nodes-base.code",
              typeVersion: 2,
              parameters: { jsCode: "console.log($json.profile.name)" },
            },
          ],
          connections: {
            Set: { main: [[{ node: "Next", type: "main", index: 0 }]] },
          },
        }),
      ),
    );
    const f = field(c, "/assignments/0/value");
    const annotations = nativeSourceAnnotations(c, result(f, candidate));
    assert.equal(
      annotations.some(
        (a) =>
          a.fieldPath === "/profile/name" || a.fieldPath === "/profile.name",
      ),
      kept,
      `${later}:${dotNotation}`,
    );
    const flow = buildValueFlow(c, { sourceAnnotations: annotations });
    assert.equal(
      flow
        .resolve(
          c.nodes[1].key,
          dotNotation
            ? "={{ $json.profile.name }}"
            : '={{ $json["profile.name"] }}',
        )
        .sensitivityClasses.includes("pii_candidate"),
      kept,
      `${later}:${dotNotation}`,
    );
    if (!dotNotation)
      assert.equal(
        flow
          .resolve(c.nodes[1].key, "={{ $json.profile.name }}")
          .sensitivityClasses.includes("pii_candidate"),
        false,
      );
  }
});

test("Set native annotations and flow agree on raw name ordering and Lodash path text", () => {
  const assignment = (name, value, type = "string") => ({ name, value, type });
  const object = assignment("profile", { name: "public" }, "object");
  const person = assignment("profile.name", "John Smith");
  for (const [assignments, index, path, expected] of [
    [[object, person, object], 1, "/profile/name", true],
    [[person, object], 0, "/profile/name", false],
    [
      [
        assignment("profile[1e2]", "John Smith"),
        assignment("profile[100]", "public"),
      ],
      0,
      "/profile/1e2",
      true,
    ],
    [
      [
        assignment('profile["a\\nb"]', "John Smith"),
        assignment("profile.other", "public"),
      ],
      0,
      "/profile/anb",
      true,
    ],
  ]) {
    const c = createContext(
      Buffer.from(
        JSON.stringify({
          nodes: [
            {
              id: "set",
              name: "Set",
              type: "n8n-nodes-base.set",
              typeVersion: 3.4,
              parameters: { assignments: { assignments } },
            },
          ],
          connections: {},
        }),
      ),
    );
    const f = field(c, "/assignments/" + index + "/value");
    const annotations = nativeSourceAnnotations(c, result(f, candidate));
    assert.equal(
      annotations.some((entry) => entry.fieldPath === path),
      expected,
      path,
    );
    const flow = buildValueFlow(c, { sourceAnnotations: annotations });
    const value = flow.output(c.nodes[0].key, path);
    assert.equal(
      value.sensitivityClasses.includes("pii_candidate"),
      expected,
      path,
    );
    assert.equal(value.constant, expected ? "John Smith" : "public", path);
  }
});

test("Set retains later sensitive child writes when selecting the parent object", () => {
  for (const [reverse, expected] of [
    [false, true],
    [true, false],
  ]) {
    const object = { name: "profile", type: "object", value: { item: "old" } };
    const person = {
      name: "profile.label",
      type: "string",
      value: "John Smith",
    };
    const assignments = reverse ? [person, object] : [object, person];
    const c = createContext(
      Buffer.from(
        JSON.stringify({
          nodes: [
            {
              id: "set",
              name: "Set",
              type: "n8n-nodes-base.set",
              typeVersion: 3.4,
              parameters: { assignments: { assignments } },
            },
          ],
          connections: {},
        }),
      ),
    );
    const f = field(c, "/assignments/" + (reverse ? 0 : 1) + "/value");
    const annotations = nativeSourceAnnotations(c, result(f, candidate));
    const flow = buildValueFlow(c, { sourceAnnotations: annotations });
    assert.equal(
      flow
        .output(c.nodes[0].key, "/profile")
        .sensitivityClasses.includes("pii_candidate"),
      expected,
    );
  }
});

test("inherited object updates retain sensitive candidates across a whole-object copy", () => {
  const make = (name, assignments, includeOtherFields = false) => ({
    id: name,
    name,
    type: "n8n-nodes-base.set",
    typeVersion: 3.4,
    parameters: { includeOtherFields, assignments: { assignments } },
  });
  const edge = (node) => ({ node, type: "main", index: 0 });
  const c = createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          make("Input", [
            {
              name: "profile",
              type: "object",
              value: { group: { tag: "old" } },
            },
          ]),
          make(
            "Update",
            [
              {
                name: "profile.group.tag",
                type: "string",
                value: "fixture@example.test",
              },
            ],
            true,
          ),
          make("Copy", [
            { name: "root", type: "object", value: "={{ $json }}" },
          ]),
        ],
        connections: {
          Input: { main: [[edge("Update")]] },
          Update: { main: [[edge("Copy")]] },
        },
      }),
    ),
  );
  const flow = buildValueFlow(c);
  const value = flow.output(
    c.nodeByName.get("Copy").key,
    "/root/profile/group",
  );
  assert.notEqual(value.status, "resolved");
  assert.ok(value.sensitivityClasses.includes("pii_candidate"));
});

test("Set selected fields handle a dot inside bracket quotes and project string members", () => {
  for (const [includeFields, expected] of [
    ['["a.b"]', undefined],
    ["a.b", "public"],
  ]) {
    const c = createContext(
      Buffer.from(
        JSON.stringify({
          nodes: [
            {
              id: "input",
              name: "Input",
              type: "n8n-nodes-base.set",
              typeVersion: 3.4,
              parameters: {
                assignments: {
                  assignments: [
                    { name: "a.b", type: "string", value: "public" },
                  ],
                },
              },
            },
            {
              id: "next",
              name: "Next",
              type: "n8n-nodes-base.set",
              typeVersion: 3.4,
              parameters: {
                includeOtherFields: true,
                include: "selected",
                includeFields,
              },
            },
          ],
          connections: {
            Input: { main: [[{ node: "Next", type: "main", index: 0 }]] },
          },
        }),
      ),
    );
    const flow = buildValueFlow(c);
    const next = c.nodeByName.get("Next").key;
    const value = flow.output(next, "/b");
    assert.equal(value.constant, expected);
    assert.equal(
      value.diagnosticCodes.includes("set_include_fields_unresolved"),
      expected === undefined,
    );
    if (expected) {
      assert.equal(flow.output(next, "/b/length").constant, 6);
      assert.equal(flow.output(next, "/b/0").constant, "p");
      assert.equal(flow.output(next, "/b/12").presence, "absent");
    }
  }
});

test("Set respects an inherited literal key and keeps its detector evidence when the target is ambiguous", () => {
  const name = "profile[1e2]";
  for (const shape of ["present", "absent", "unknown"]) {
    const input =
      shape === "unknown"
        ? { type: "n8n-nodes-base.webhook", typeVersion: 2.1, parameters: {} }
        : {
            type: "n8n-nodes-base.set",
            typeVersion: 3.4,
            parameters: {
              options: { dotNotation: false },
              assignments: {
                assignments:
                  shape === "present"
                    ? [{ name, value: "public", type: "string" }]
                    : [],
              },
            },
          };
    const c = createContext(
      Buffer.from(
        JSON.stringify({
          nodes: [
            { id: "input", name: "Input", ...input },
            {
              id: "set",
              name: "Set",
              type: "n8n-nodes-base.set",
              typeVersion: 3.4,
              parameters: {
                includeOtherFields: true,
                assignments: {
                  assignments: [{ name, value: "John Smith", type: "string" }],
                },
              },
            },
          ],
          connections: {
            Input: { main: [[{ node: "Set", type: "main", index: 0 }]] },
          },
        }),
      ),
    );
    const key = c.nodeByName.get("Set").key;
    const f = c.fields.find(
      (entry) =>
        entry.kind === "value" &&
        entry.location.nodeKey === key &&
        entry.pointer.endsWith("/assignments/0/value"),
    );
    const annotations = nativeSourceAnnotations(c, result(f, candidate));
    const flow = buildValueFlow(c, { sourceAnnotations: annotations });
    const literal = flow.output(key, "/" + name);
    const nested = flow.output(key, "/profile/1e2");
    assert.equal(
      literal.sensitivityClasses.includes("pii_candidate"),
      shape !== "absent",
    );
    assert.equal(
      nested.sensitivityClasses.includes("pii_candidate"),
      shape !== "present",
    );
    if (shape === "unknown") {
      assert.equal(literal.status, "partial");
      assert.ok(
        nested.diagnosticCodes.includes(
          "set_literal_key_resolution_unverified",
        ),
      );
    }
  }
});

test("an uncertain binary assignment retains the string detector candidate", () => {
  const c = createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          {
            id: "n",
            name: "Set",
            type: "n8n-nodes-base.set",
            typeVersion: 3.4,
            parameters: {
              assignments: {
                assignments: [
                  { name: "label", type: "string", value: "John Smith" },
                  { name: "label", type: "binary", value: "attachment" },
                ],
              },
            },
          },
        ],
        connections: {},
      }),
    ),
  );
  const annotations = nativeSourceAnnotations(
    c,
    result(field(c, "/assignments/0/value"), candidate),
  );
  const value = buildValueFlow(c, { sourceAnnotations: annotations }).output(
    c.nodes[0].key,
    "/label",
  );
  assert.equal(value.status, "partial");
  assert.ok(value.sensitivityClasses.includes("pii_candidate"));
  assert.ok(
    value.diagnosticCodes.includes("set_binary_json_assignment_unverified"),
  );
});
