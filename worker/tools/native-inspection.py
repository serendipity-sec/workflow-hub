"""Fixed trusted helper. Parses supplied text; never executes or imports it."""
import ast
import importlib.metadata
import importlib.util
import json
import logging
import re
import sys

MAX_INPUT = 2 * 1024 * 1024
MAX_FINDINGS = 256
VERSIONS = {"python": sys.version.split()[0], "presidio": None, "spacy": None, "model": None}
SCOPE_ONLY_CODES = {
    "nlp_english_model_profile",
    "nlp_language_outside_profile",
    "nlp_metadata_formats_only",
    "nlp_program_formats_only",
    "nlp_template_literal_text_only",
    "nlp_json_string_values_only",
    "nlp_technical_entity_filtered",
    "nlp_chunked_text_profile",
    "python_static_profile_limited",
}
logging.disable(logging.CRITICAL)


def text_chunks(text):
    """Bound each NLP call, preserve offsets and overlap boundary context."""
    size, overlap, start = 16384, 256, 0
    while start < len(text):
        end = min(start + size, len(text))
        if end < len(text):
            # Prefer a whitespace boundary near the end; still make progress
            # for long unbroken tokens. Such context is explicitly partial.
            boundary = max(text.rfind(char, end - overlap, end) for char in " \t\r\n")
            if boundary >= end - overlap:
                end = boundary + 1
        yield start, text[start:end]
        if end == len(text):
            break
        start = end - overlap


def technical_context(text, start, end, field):
    if field.get("role") != "instruction_prose":
        return False
    if re.fullmatch(r"(?:Pinecone|Gemini|JSON|Gmail|PostgreSQL|n8n|HTTP|HTTPS|API|OAuth2?|JavaScript|TypeScript|Slack)", text[start:end], re.I) is None:
        return False
    left = max(text.rfind("\n", 0, start), text.rfind(". ", 0, start)) + 1
    stops = [value for value in (text.find("\n", end), text.find(". ", end)) if value >= 0]
    sentence = text[left:min(stops) if stops else len(text)]
    if re.search(r"\b(?:Dr|Mr|Mrs|Ms|Professor|manager|person|customer|patient|recipient|lives|resides|address|contact|shipping|born|named|employee)\b", sentence, re.I):
        return False
    # Product role must be adjacent: "Gemini configured the API" may
    # describe a person despite the setup word elsewhere in the sentence.
    before, after = text[left:start], text[end:min(stops) if stops else len(text)]
    # Explicit retrieval/embedding grammar resolves a product mention; the
    # token alone, a distant setup word, or an unreviewed payload never does.
    return (re.search(r"\b(?:configure|install|set up)\s+(?:the\s+)?$", before, re.I) is not None
            or re.match(r"\s+(?:API|model|provider|integration|vector\s+database|database|credentials?|account|node)\b", after, re.I) is not None
            or re.match(r"\s+embedding\s+model\b", after, re.I) is not None
            or re.match(r"-powered\s+retrieval\s+QA\s+chain\b", after, re.I) is not None
            or re.search(r"\b(?:embedded|embeddings?|vectors?)\b.{0,160}\b(?:stored|indexed|upserted)\s+in\s+$", before, re.I) is not None)


def run(mode, fields):
    result = {"mode": mode, "status": "completed", "findings": [], "diagnostics": [], "versions": dict(VERSIONS)}
    finding_chunks = []

    def diagnostic(code, index=None):
        item = {"fieldIndex": index, "code": code}
        if item in result["diagnostics"]:
            return
        if code in SCOPE_ONLY_CODES:
            if len(result["diagnostics"]) < 240:
                result["diagnostics"].append(item)
            return
        if len(result["diagnostics"]) < 256:
            result["diagnostics"].append(item)
            return
        for offset in range(len(result["diagnostics"]) - 1, -1, -1):
            if result["diagnostics"][offset]["code"] in SCOPE_ONLY_CODES:
                result["diagnostics"][offset] = item
                return

    def finding(index, code, start=None, end=None, line=None, analysis=None, chunk_range=None):
        # The public Python mapper reports one field/code observation. Dedup
        # before budgeting so repeated calls cannot erase distinct risk codes.
        if mode == "python" and any(previous["fieldIndex"] == index and previous["code"] == code for previous in result["findings"]):
            return
        item = {"fieldIndex": index, "code": code, "start": start, "end": end, "line": line}
        if analysis is not None:
            item["analysis"] = analysis
        # Overlapping NLP windows can emit a clipped entity at one window's
        # edge and its complete span in the next. Consolidate only contained
        # edge fragments from different overlapping windows, retaining metadata and
        # observed score of the selected complete span. Disjoint occurrences,
        # recognizers/roles/dispositions and decoded field-scope spans stay
        # distinct; this is offset normalization, not a semantic entity claim.
        if chunk_range is not None and start is not None and end is not None:
            remove = []
            identity = {key: value for key, value in (analysis or {}).items() if key != "score"}
            for position, previous in enumerate(result["findings"]):
                previous_chunk = finding_chunks[position]
                if (previous_chunk is None or previous_chunk == chunk_range
                        or max(previous_chunk[0], chunk_range[0]) >= min(previous_chunk[1], chunk_range[1])
                        or previous["fieldIndex"] != index or previous["code"] != code
                        or previous["start"] is None or previous["end"] is None
                        or {key: value for key, value in previous.get("analysis", {}).items() if key != "score"} != identity):
                    continue
                previous_start, previous_end = previous["start"], previous["end"]
                if previous_start <= start and end <= previous_end:
                    if (previous_start, previous_end) != (start, end) and start != chunk_range[0] and end != chunk_range[1]:
                        continue
                    if (previous_start, previous_end) != (start, end) or previous.get("analysis", {}).get("score", 0) >= (analysis or {}).get("score", 0):
                        return
                    remove.append(position)
                elif start <= previous_start and previous_end <= end:
                    if previous_start != previous_chunk[0] and previous_end != previous_chunk[1]:
                        continue
                    remove.append(position)
            for position in reversed(remove):
                result["findings"].pop(position)
                finding_chunks.pop(position)
        if len(result["findings"]) >= MAX_FINDINGS:
            diagnostic("native_finding_limit")
            # Distinct risk codes must survive even when earlier fields filled
            # the raw result with informational SQL-use observations.
            replace = next((position for position in range(len(result["findings"]) - 1, -1, -1)
                            if result["findings"][position]["code"] == "python_sql_execution_call"), None) if mode == "python" and code != "python_sql_execution_call" else None
            if replace is None:
                return
            result["findings"].pop(replace)
            finding_chunks.pop(replace)
        if item not in result["findings"]:
            result["findings"].append(item)
            finding_chunks.append(chunk_range)

    if mode == "nlp":
        expected = {"presidio-analyzer": "2.2.366", "spacy": "3.8.18", "en_core_web_sm": "3.8.0"}
        try:
            for package, version in expected.items():
                if importlib.metadata.version(package) != version:
                    raise ValueError("version")
            if importlib.util.find_spec("en_core_web_sm") is None:
                raise ValueError("model")
            import spacy
            from presidio_analyzer import AnalyzerEngine
            from presidio_analyzer.nlp_engine import SpacyNlpEngine
            # Do NOT call SpacyNlpEngine.load(): it includes automatic downloading.
            engine = SpacyNlpEngine(models=[{"lang_code": "en", "model_name": "en_core_web_sm"}])
            engine.nlp = {"en": spacy.load("en_core_web_sm")}
            analyzer = AnalyzerEngine(nlp_engine=engine, supported_languages=["en"], log_decision_process=False)
            result["versions"].update({"presidio": expected["presidio-analyzer"], "spacy": expected["spacy"], "model": "en_core_web_sm@3.8.0"})
        except Exception:
            result["status"] = "error"
            diagnostic("native_model_or_dependency_unavailable")
            return result
        entities = {"PERSON": "nlp_person_candidate", "LOCATION": "nlp_location_candidate", "EMAIL_ADDRESS": "nlp_email_candidate", "PHONE_NUMBER": "nlp_phone_candidate", "CREDIT_CARD": "nlp_payment_card_candidate", "IP_ADDRESS": "nlp_ip_address_candidate"}
        format_hint = re.compile(r"[@\d:]")
        artifacts_cache = {}
        format_cache = {}
        ner_cache = {}

        def get_artifacts(chunk):
            cached = artifacts_cache.get(chunk)
            if cached is None:
                cached = analyzer.nlp_engine.process_text(chunk, "en")
                if len(artifacts_cache) < 512:
                    artifacts_cache[chunk] = cached
            return cached

        def metadata(match, field, scope="exact", disposition="candidate", reason_code=None):
            if "role" not in field:
                return None
            recognition = getattr(match, "recognition_metadata", None) or {}
            recognizer = recognition.get("recognizer_name", "PresidioRecognizer")
            if not isinstance(recognizer, str) or re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", recognizer) is None:
                recognizer = "PresidioRecognizer"
            resolved_reason = reason_code or ("reviewed_product_setup_context" if disposition == "technical_context" else "recognizer_candidate")
            return {"recognizerId": recognizer, "score": float(match.score), "role": field["role"], "disposition": disposition,
                    "reasonCode": resolved_reason,
                    "spanScope": scope, "offsetEncoding": "unicode_code_points"}

        diagnostic("nlp_english_model_profile")
        chars = 0
        for offset, field in enumerate(fields):
            index, text = field["index"], field["value"]
            if field.get("role") == "unknown":
                diagnostic("nlp_field_role_unresolved", index)
            if field.get("mappingPartial"):
                diagnostic("nlp_literal_mapping_partial", index)
            if offset >= 2048 or chars + len(text) > 262144:
                diagnostic("native_input_scope_limit")
                break
            chars += len(text)
            if len(text) > 16384:
                diagnostic("nlp_chunked_text_profile", index)
            if re.search(r"[\u0400-\u052f\u0600-\u06ff\u0900-\u097f\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]", text):
                diagnostic("nlp_language_outside_profile", index)
            if not text.strip():
                continue
            try:
                # Format scanning covers every original field, including metadata,
                # code, expressions and keys. Named entities have a separate scope.
                formats = [name for name in entities if name not in ("PERSON", "LOCATION")]
                for chunk_start, chunk in text_chunks(text):
                    if not format_hint.search(chunk):
                        continue
                    cached_formats = format_cache.get(chunk)
                    if cached_formats is None:
                        cached_formats = [
                            match
                            for match in analyzer.analyze(
                                text=chunk,
                                language="en",
                                entities=formats,
                                score_threshold=0.5,
                                nlp_artifacts=get_artifacts(chunk),
                            )
                            if match.entity_type in entities
                        ]
                        if len(format_cache) < 512:
                            format_cache[chunk] = cached_formats
                    for match in cached_formats:
                        finding(index, entities[match.entity_type], chunk_start + match.start, chunk_start + match.end, analysis=metadata(match, field), chunk_range=(chunk_start + len(chunk) - len(chunk.lstrip()), chunk_start + len(chunk.rstrip())))
                scope = field["namedEntities"]
                if scope == "metadata" or (scope == "program" and not field.get("literalSegments")):
                    diagnostic("nlp_metadata_formats_only" if scope == "metadata" else "nlp_program_formats_only")
                    continue
                if re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", text.strip()):
                    diagnostic("nlp_metadata_formats_only")
                    continue
                candidates = [(text, False, 0, None)]
                if field.get("literalSegments") is not None:
                    candidates = [(segment["text"], segment["mapping"] != "exact", segment["start"], segment.get("context")) for segment in field["literalSegments"]]
                    if scope == "template":
                        diagnostic("nlp_template_literal_text_only")
                elif scope == "template":
                    diagnostic("nlp_template_literal_text_only")
                    # Preserve offsets while excluding expression syntax. An
                    # unterminated interpolation has no proven literal suffix.
                    masked = re.sub(r"\{\{[\s\S]*?(?:\}\}|$)", lambda m: " " * len(m.group()), text)
                    if masked.lstrip().startswith("="):
                        pos = len(masked) - len(masked.lstrip())
                        masked = masked[:pos] + " " + masked[pos + 1:]
                    candidates = [(masked, False, 0, None)]
                elif scope == "json":
                    diagnostic("nlp_json_string_values_only")
                    try:
                        decoded = json.loads(text)
                        pending, candidates = [decoded], []
                        count = 0
                        while pending and count < 2048:
                            value = pending.pop()
                            count += 1
                            if isinstance(value, str):
                                candidates.append((value, True, 0, None))
                            elif isinstance(value, dict):
                                pending.extend(value.values())
                            elif isinstance(value, list):
                                pending.extend(value)
                        if pending:
                            diagnostic("native_input_scope_limit", index)
                    except (ValueError, RecursionError):
                        diagnostic("nlp_json_text_unresolved", index)
                        candidates = []
                for candidate, decoded_json, base_offset, seg_context in candidates:
                    if not candidate.strip():
                        continue
                    for chunk_start, chunk in text_chunks(candidate):
                        cached_ner = ner_cache.get(chunk)
                        if cached_ner is None:
                            cached_ner = [
                                match
                                for match in analyzer.analyze(
                                    text=chunk,
                                    language="en",
                                    entities=["PERSON", "LOCATION"],
                                    score_threshold=0.5,
                                    nlp_artifacts=get_artifacts(chunk),
                                )
                                if match.entity_type in entities
                            ]
                            if len(ner_cache) < 512:
                                ner_cache[chunk] = cached_ner
                        for match in cached_ner:
                            start = 0 if decoded_json else base_offset + chunk_start + match.start
                            end = len(text) if decoded_json else base_offset + chunk_start + match.end
                            if seg_context == "js_locale_argument" and not decoded_json:
                                disposition = "technical_context"
                                reason_code = "reviewed_js_locale_argument"
                            elif not decoded_json and technical_context(text, start, end, field):
                                disposition = "technical_context"
                                reason_code = "reviewed_product_setup_context"
                            else:
                                disposition = "candidate"
                                reason_code = "recognizer_candidate"
                            if disposition == "technical_context":
                                diagnostic("nlp_technical_entity_filtered", index)
                            finding(index, entities[match.entity_type], start, end, analysis=metadata(match, field, "field" if decoded_json else "exact", disposition, reason_code), chunk_range=None if decoded_json else (base_offset + chunk_start + len(chunk) - len(chunk.lstrip()), base_offset + chunk_start + len(chunk.rstrip())))
            except Exception:
                diagnostic("nlp_field_analysis_failed", index)
    else:
        for field in fields:
            index, source = field["index"], field["value"]
            diagnostic("python_static_profile_limited", index)
            if len(source) > 65536:
                diagnostic("native_field_size_limit", index)
                continue
            try:
                try:
                    tree = ast.parse(source, mode="exec")
                except (RecursionError, MemoryError):
                    diagnostic("python_ast_limit", index)
                    continue
                except SyntaxError as error:
                    if "too many nested" in str(error.msg):
                        diagnostic("python_ast_limit", index)
                        continue
                    raise
                nodes = list(ast.walk(tree))
                if len(nodes) > 10000:
                    diagnostic("python_ast_limit", index)
                    continue
                # Bindings are lexical: a function parameter named sql cannot
                # invalidate an unrelated module-level constant of that name.
                scopes = {0: {"parent": None, "kind": "module", "locals": set(), "globals": set(), "nonlocals": set()}}
                node_scopes = {}
                function_scopes = {}
                default_scopes = {}
                pending = [(tree, 0)]
                while pending:
                    current, scope = pending.pop()
                    scope = default_scopes.get(id(current), scope)
                    node_scopes[id(current)] = scope
                    info = scopes[scope]
                    if isinstance(current, ast.Name) and isinstance(current.ctx, ast.Store):
                        info["locals"].add(current.id)
                    elif isinstance(current, ast.arg):
                        info["locals"].add(current.arg)
                    elif isinstance(current, ast.Global):
                        info["globals"].update(current.names)
                    elif isinstance(current, ast.Nonlocal):
                        info["nonlocals"].update(current.names)
                    elif isinstance(current, (ast.Import, ast.ImportFrom)):
                        info["locals"].update(entry.asname or (entry.name.split(".")[0] if isinstance(current, ast.Import) else entry.name) for entry in current.names)
                    elif isinstance(current, ast.ExceptHandler) and current.name:
                        info["locals"].add(current.name)
                    elif isinstance(current, (ast.MatchAs, ast.MatchStar)) and current.name:
                        info["locals"].add(current.name)
                    elif isinstance(current, ast.MatchMapping) and current.rest:
                        info["locals"].add(current.rest)
                    if isinstance(current, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                        child = len(scopes)
                        scopes[child] = {"parent": scope, "kind": "comprehension", "locals": set(), "globals": set(), "nonlocals": set()}
                        for field_name, value in ast.iter_fields(current):
                            for part in value if isinstance(value, list) else [value]:
                                if isinstance(part, ast.AST):
                                    pending.append((part, child))
                        # Only the first iterable is evaluated in the outer scope.
                        if current.generators:
                            default_scopes[id(current.generators[0].iter)] = scope
                        continue
                    if isinstance(current, ast.NamedExpr) and info["kind"] == "comprehension":
                        owner = scope
                        while scopes[owner]["kind"] == "comprehension":
                            owner = scopes[owner]["parent"]
                        pending.extend([(current.target, owner), (current.value, scope)])
                        continue
                    if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                        if not isinstance(current, ast.Lambda):
                            info["locals"].add(current.name)
                        child = len(scopes)
                        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            function_scopes[id(current)] = child
                        scopes[child] = {"parent": scope, "kind": "class" if isinstance(current, ast.ClassDef) else "function", "locals": set(), "globals": set(), "nonlocals": set()}
                        for field_name, value in ast.iter_fields(current):
                            children = value if isinstance(value, list) else [value]
                            for part in children:
                                if isinstance(part, ast.AST):
                                    pending.append((part, child if field_name in ("body", "args") else scope))
                        # Defaults execute in the enclosing scope.
                        if hasattr(current, "args"):
                            default_scopes.update((id(part), scope) for part in [*current.args.defaults, *current.args.kw_defaults] if part is not None)
                        continue
                    pending.extend((part, scope) for part in ast.iter_child_nodes(current))

                def binding_key(name, node):
                    scope = node_scopes.get(id(node), 0)
                    while scope:
                        info = scopes[scope]
                        if name in info["globals"]:
                            return (0, name)
                        if name in info["locals"] and name not in info["nonlocals"]:
                            return (scope, name)
                        scope = info["parent"]
                        # Methods do not close over class namespace bindings.
                        if info["kind"] in ("function", "comprehension") and scopes[scope]["kind"] == "class":
                            scope = scopes[scope]["parent"]
                    return (0, name)

                def key(node):
                    return binding_key(node.id, node)

                aliases = {(0, name): "builtins." + name for name in ("eval", "exec", "compile", "print", "open", "__import__", "min", "max", "iter")}
                tainted = {(0, name) for name in ({"_query", "query"} if field.get("inputProfile") == "model_tool" else {"_json", "_input", "_items", "_item", "items"})}
                non_static = set(tainted)
                functions = {}
                helper_refs = {}
                for item in nodes:
                    if isinstance(item, ast.Import):
                        for entry in item.names:
                            non_static.add(binding_key(entry.asname or entry.name.split(".")[0], item))
                            aliases[binding_key(entry.asname or entry.name.split(".")[0], item)] = entry.name if entry.asname else entry.name.split(".")[0]
                    elif isinstance(item, ast.ImportFrom):
                        for entry in item.names:
                            if entry.name == "*":
                                diagnostic("python_wildcard_import_unresolved", index)
                                info = scopes[node_scopes.get(id(item), 0)]
                                non_static.update(binding_key(name, item) for name in info["locals"] | info["globals"])
                            else:
                                non_static.add(binding_key(entry.asname or entry.name, item))
                                imported = binding_key(entry.asname or entry.name, item)
                                if item.module and item.level == 0:
                                    aliases[imported] = item.module + "." + entry.name
                                else:
                                    # Keep an existing absolute API as a possible
                                    # candidate across control-flow paths. The
                                    # relative import alone proves no API alias.
                                    if imported in aliases:
                                        diagnostic("python_relative_import_binding_unresolved", index)
                    elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        aliases.pop(binding_key(item.name, item), None)
                        non_static.add(binding_key(item.name, item))
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            functions.setdefault(binding_key(item.name, item), []).append(item)
                            reference = "@helper:" + str(id(item))
                            helper_refs[reference] = item
                            aliases[binding_key(item.name, item)] = reference
                            for arg in [*item.args.posonlyargs, *item.args.args, *item.args.kwonlyargs]:
                                non_static.add(binding_key(arg.arg, arg))
                            if item.args.vararg:
                                non_static.add(binding_key(item.args.vararg.arg, item.args.vararg))
                            if item.args.kwarg:
                                non_static.add(binding_key(item.args.kwarg.arg, item.args.kwarg))
                    elif isinstance(item, ast.Lambda):
                        for arg in [*item.args.posonlyargs, *item.args.args, *item.args.kwonlyargs, item.args.vararg, item.args.kwarg]:
                            if arg:
                                non_static.add(binding_key(arg.arg, arg))
                    elif isinstance(item, (ast.For, ast.AsyncFor, ast.comprehension)):
                        for binding in ast.walk(item.target):
                            if isinstance(binding, ast.Name):
                                non_static.add(key(binding))
                    elif isinstance(item, ast.ExceptHandler) and item.name:
                        non_static.add(binding_key(item.name, item))
                    elif isinstance(item, ast.AugAssign):
                        for binding in ast.walk(item.target):
                            if isinstance(binding, ast.Name):
                                non_static.add(key(binding))
                    elif isinstance(item, (ast.MatchAs, ast.MatchStar)) and item.name:
                        non_static.add(binding_key(item.name, item))
                    elif isinstance(item, ast.MatchMapping) and item.rest:
                        non_static.add(binding_key(item.rest, item))

                lexical_aliases = dict(aliases)
                lexical_non_static = set(non_static)
                intrinsic_rebindings = set()
                for item in nodes:
                    if isinstance(item, (ast.For, ast.AsyncFor, ast.comprehension)):
                        intrinsic_rebindings.update(key(part) for part in ast.walk(item.target) if isinstance(part, ast.Name))
                    elif isinstance(item, (ast.Import, ast.ImportFrom)):
                        intrinsic_rebindings.update(binding_key(entry.asname or entry.name.split(".")[0], item) for entry in item.names if entry.name != "*")
                    elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        intrinsic_rebindings.add(binding_key(item.name, item))
                    elif isinstance(item, ast.ExceptHandler) and item.name:
                        intrinsic_rebindings.add(binding_key(item.name, item))
                    elif isinstance(item, (ast.MatchAs, ast.MatchStar)) and item.name:
                        intrinsic_rebindings.add(binding_key(item.name, item))
                    elif isinstance(item, ast.MatchMapping) and item.rest:
                        intrinsic_rebindings.add(binding_key(item.rest, item))

                evaluated = {}
                evaluation_owner = None
                function_instances = {}
                helper_defaults = {}
                helper_iterators = {}
                helper_cells = {}
                call_return_facts = {}
                return_stack = []
                active_cells = []
                cell_journals = []
                visible_cells = {}
                bound_names = set()
                possible_bound_names = set()
                event_binding_reads = False
                contexts_used = 0
                active_generators = set()
                parents = {id(child): parent for parent in nodes for child in ast.iter_child_nodes(parent)}
                def alias_options(alias):
                    return alias.split("\x1f") if alias else []

                def join_aliases(*values):
                    entries = sorted({entry for value in values for entry in alias_options(value)}, key=lambda entry: (entry not in helper_refs and not entry.startswith("@deferred:"), len(entry), entry))
                    selected, size = [], 0
                    for entry in entries:
                        if len(selected) >= 32 or len(entry) > 512 or size + len(entry) > 4096:
                            diagnostic("python_alias_value_limit", index)
                            continue
                        selected.append(entry)
                        size += len(entry)
                    return "\x1f".join(sorted(selected))

                def binding_fact(binding):
                    return (binding in tainted, aliases.get(binding, ""), binding in db_connections, binding in db_cursors, binding in static_strings, binding in non_static)

                def iterated_fact(iterable):
                    if isinstance(iterable, (ast.Tuple, ast.List)) and iterable.elts and not any(isinstance(part, ast.Starred) for part in iterable.elts):
                        facts = [expression_fact(part) for part in iterable.elts]
                        result = facts[0]
                        for fact in facts[1:]:
                            result = merge_fact(result, fact)
                        return result
                    diagnostic("python_call_effect_unresolved", index)
                    return (external(iterable), "", False, False, False, True)

                def read_fact(item):
                    nonlocal call_argument_work
                    binding = key(item)
                    fact = binding_fact(binding)
                    if not event_binding_reads or not isinstance(item.ctx, ast.Load) or scopes[binding[0]]["kind"] != "class":
                        return fact
                    current = item
                    while id(current) in parents:
                        call_argument_work += 1
                        if call_argument_work > 8192:
                            diagnostic("python_call_argument_limit", index)
                            break
                        parent = parents[id(current)]
                        if isinstance(parent, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                            break
                        if isinstance(parent, (ast.For, ast.AsyncFor)) and current in parent.body and any(isinstance(target, ast.Name) and key(target) == binding for target in ast.walk(parent.target)):
                            return iterated_fact(parent.iter)
                        current = parent
                    if binding in bound_names:
                        return fact
                    global_fact = binding_fact((0, item.id))
                    return merge_fact(global_fact, fact) if binding in possible_bound_names else global_fact

                def name_of(item):
                    cached = evaluated.get(id(item))
                    if cached is not None:
                        return cached[1]
                    if isinstance(item, ast.Attribute) and id(item.value) in evaluated:
                        return join_aliases(*(base + "." + item.attr for base in alias_options(evaluated[id(item.value)][1])))
                    # Iterative resolution prevents RecursionError on deep chains
                    # (`a.a.a...`) from dropping downstream sink findings.
                    attributes = []
                    while isinstance(item, ast.Attribute):
                        attributes.append(item.attr)
                        item = item.value
                    if not isinstance(item, ast.Name):
                        return ""
                    base = read_fact(item)[1]
                    if not base:
                        return ""
                    return join_aliases(*(p + ("." + ".".join(reversed(attributes)) if attributes else "") for p in alias_options(base)))

                def external(item):
                    cached = evaluated.get(id(item))
                    if cached is not None:
                        return cached[0]
                    pending = [item]
                    while pending:
                        part = pending.pop()
                        fact = evaluated.get(id(part))
                        if fact is not None:
                            if fact[0]:
                                return True
                            continue
                        elif isinstance(part, ast.Name) and read_fact(part)[0]:
                            return True
                        pending.extend(ast.iter_child_nodes(part))
                    return False

                db_connect_calls = {
                    "sqlite3.connect",
                    "psycopg2.connect",
                    "psycopg.connect",
                    "pymysql.connect",
                    "MySQLdb.connect",
                    "mysql.connector.connect",
                    "pyodbc.connect",
                    "duckdb.connect",
                    "aiosqlite.connect",
                    "asyncpg.connect",
                    "sqlalchemy.create_engine",
                }
                db_connections = set()
                db_cursors = set()
                static_strings = set()

                def is_connect_expr(expr):
                    if id(expr) in evaluated:
                        return evaluated[id(expr)][2]
                    return (isinstance(expr, ast.Name) and read_fact(expr)[2]) or isinstance(expr, ast.Call) and (
                        bool(set(alias_options(name_of(expr.func))) & db_connect_calls)
                        or (
                            isinstance(expr.func, ast.Attribute)
                            and expr.func.attr == "connect"
                            and is_connect_expr(expr.func.value)
                        )
                    )

                def is_cursor_expr(expr):
                    if id(expr) in evaluated:
                        return evaluated[id(expr)][3]
                    return (
                        isinstance(expr, ast.Name) and read_fact(expr)[3]
                    ) or (
                        isinstance(expr, ast.Call)
                        and isinstance(expr.func, ast.Attribute)
                        and expr.func.attr == "cursor"
                        and (
                            is_connect_expr(expr.func.value)
                        )
                    )

                def is_static_sql_expr(expr):
                    if id(expr) in evaluated:
                        return evaluated[id(expr)][4]
                    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
                        return True
                    if isinstance(expr, ast.Name):
                        fact = read_fact(expr)
                        return fact[4] and not fact[5] and not fact[0]
                    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
                        return is_static_sql_expr(expr.left) and is_static_sql_expr(
                            expr.right
                        )
                    return False

                def assignment_pairs(target, value):
                    if (
                        isinstance(target, (ast.Tuple, ast.List))
                        and isinstance(value, (ast.Tuple, ast.List))
                        and len(target.elts) == len(value.elts)
                        and not any(isinstance(part, ast.Starred) for part in [*target.elts, *value.elts])
                    ):
                        for left, right in zip(target.elts, value.elts):
                            yield from assignment_pairs(left, right)
                    else:
                        yield target, value

                # AST field order for calls is semantic: positional unpacking
                # is evaluated before keyword values, even when written later.
                # Precompute postorder once; invocation bodies reuse it.
                assignment_markers = {}
                marked_assignments = set()
                marker_unpacks = {}
                def leaves(target, value):
                    for left, right in assignment_pairs(target, value):
                        if isinstance(left, (ast.Tuple, ast.List)):
                            for child in left.elts:
                                yield from leaves(child, right)
                        else:
                            yield left, right
                for statement in nodes:
                    if isinstance(statement, ast.Assign):
                        marked_assignments.add(id(statement))
                        for target in statement.targets:
                            for left, right in leaves(target, statement.value):
                                marker = ast.copy_location(ast.Assign(targets=[left], value=right), statement)
                                node_scopes[id(marker)] = node_scopes[id(statement)]
                                parents[id(marker)] = parents.get(id(statement))
                                assignment_markers.setdefault(id(left), []).append(marker)
                                if isinstance(target, (ast.Tuple, ast.List)):
                                    marker_unpacks[id(marker)] = statement.value
                deferred_expressions = {}
                deferred_owners = {}
                for expression in nodes:
                    if isinstance(expression, ast.GeneratorExp):
                        token = "@deferred-expression:" + str(id(expression))
                        deferred_expressions[token] = expression
                        parts = [expression.elt]
                        for position, generator in enumerate(expression.generators):
                            parts.extend([generator.target, *generator.ifs])
                            if position:
                                parts.append(generator.iter)
                        for part in parts:
                            for member in ast.walk(part):
                                if isinstance(member, (ast.expr, ast.stmt, ast.comprehension)):
                                    deferred_owners[id(member)] = id(expression)
                        for generator in expression.generators:
                            deferred_owners[id(generator)] = id(expression)
                ordered_nodes = []
                pending_order = [(tree, False)]
                while pending_order:
                    item, ready = pending_order.pop()
                    if ready:
                        if id(item) not in marked_assignments:
                            ordered_nodes.append(item)
                        ordered_nodes.extend(assignment_markers.get(id(item), []))
                        continue
                    children = list(ast.iter_child_nodes(item))
                    if isinstance(item, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and item.value is not None:
                        targets = item.targets if isinstance(item, ast.Assign) else [item.target]
                        children = [item.value, *targets]
                        if isinstance(item, ast.AnnAssign):
                            children.append(item.annotation)
                    elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        children = [*item.decorator_list, item.args, *item.body]
                        if item.returns is not None:
                            children.append(item.returns)
                    elif isinstance(item, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                        elements = [item.key, item.value] if isinstance(item, ast.DictComp) else [item.elt]
                        children = [*item.generators, *elements]
                    elif isinstance(item, ast.comprehension):
                        children = [item.iter, item.target, *item.ifs]
                    elif isinstance(item, (ast.For, ast.AsyncFor)):
                        children = [item.iter, item.target, *item.body, *item.orelse]
                    elif isinstance(item, ast.Dict):
                        children = [part for pair in zip(item.keys, item.values) for part in pair if part is not None]
                    pending_order.append((item, True))
                    pending_order.extend((child, False) for child in reversed(children))

                deferred_ordered = {}
                for item in ordered_nodes:
                    if id(item) in deferred_owners:
                        deferred_ordered.setdefault(deferred_owners[id(item)], []).append(item)

                call_argument_work = 0
                def bind_arguments(call, function):
                    nonlocal call_argument_work
                    call_argument_work += 1
                    if call_argument_work > 8192:
                        diagnostic("python_call_argument_limit", index)
                        return []
                    positional = [*function.args.posonlyargs, *function.args.args]
                    named = {arg.arg: arg for arg in [*function.args.args, *function.args.kwonlyargs]}
                    arguments = []
                    unknown_arguments = []
                    position_uncertain = False
                    pending_arguments = list(reversed(call.args))
                    while pending_arguments and call_argument_work <= 8192:
                        call_argument_work += 1
                        argument = pending_arguments.pop()
                        if isinstance(argument, ast.Starred):
                            if isinstance(argument.value, (ast.Tuple, ast.List)):
                                pending_arguments.extend(reversed(argument.value.elts))
                            else:
                                unknown_arguments.append(argument.value)
                                position_uncertain = True
                        else:
                            (unknown_arguments if position_uncertain else arguments).append(argument)
                    keywords, unknown_keywords = [], []
                    for entry in call.keywords:
                        if entry.arg is not None:
                            keywords.append((entry.arg, entry.value))
                            continue
                        pending_mapping, mapping, known = [(None, entry.value)], {}, True
                        while pending_mapping and call_argument_work <= 8192:
                            call_argument_work += 1
                            name, value = pending_mapping.pop()
                            if name is not None:
                                mapping[name] = value
                            elif isinstance(value, ast.Dict) and all(key is None or isinstance(key, ast.Constant) and isinstance(key.value, str) for key in value.keys):
                                pending_mapping.extend(reversed([(key.value if key is not None else None, actual) for key, actual in zip(value.keys, value.values)]))
                            else:
                                known = False
                                break
                        if known and not pending_mapping:
                            keywords.extend(mapping.items())
                        else:
                            unknown_keywords.append(entry.value)
                    bound = [(formal, actual) for formal, actual in zip(positional, arguments)]
                    bound.extend((named[name], value) for name, value in keywords if name in named)
                    supplied = {formal.arg for formal, _ in bound}
                    if unknown_arguments or unknown_keywords:
                        diagnostic("python_call_effect_unresolved", index)
                        for formals, actuals in (([*positional, function.args.vararg], unknown_arguments), ([*named.values(), function.args.kwarg], unknown_keywords)):
                            if actuals:
                                possible_arguments = ast.Tuple(elts=actuals, ctx=ast.Load())
                                bound.extend((formal, possible_arguments) for formal in formals if formal is not None and formal.arg not in supplied)
                    defaults = [*zip(positional[len(positional) - len(function.args.defaults):], function.args.defaults), *zip(function.args.kwonlyargs, function.args.kw_defaults)]
                    bound.extend((formal, default) for formal, default in defaults if default is not None and formal.arg not in supplied)
                    if function.args.vararg:
                        bound.extend((function.args.vararg, actual) for actual in arguments[len(positional):])
                    if function.args.kwarg:
                        bound.extend((function.args.kwarg, value) for name, value in keywords if name not in named)
                    call_argument_work += len(bound)
                    if call_argument_work > 8192:
                        diagnostic("python_call_argument_limit", index)
                        return []
                    return bound

                # Ordinary assignment propagation is separate from helper
                # invocation contexts: parameter facts from two calls never mix.
                def transfer(selected, budgeted):
                    nonlocal call_argument_work
                    if budgeted:
                        call_argument_work += len(selected)
                        if call_argument_work > 8192:
                            diagnostic("python_call_argument_limit", index)
                            return False
                    changed = False
                    for item in selected:
                        if isinstance(item, ast.comprehension) and external(item.iter):
                            for binding in ast.walk(item.target):
                                if isinstance(binding, ast.Name) and key(binding) not in tainted:
                                    tainted.add(key(binding))
                                    changed = True
                        if isinstance(item, ast.Match) and external(item.subject):
                            for case in item.cases:
                                for capture in ast.walk(case.pattern):
                                    name = capture.name if isinstance(capture, (ast.MatchAs, ast.MatchStar)) else capture.rest if isinstance(capture, ast.MatchMapping) else None
                                    if name and binding_key(name, capture) not in tainted:
                                        tainted.add(binding_key(name, capture))
                                        changed = True
                        if isinstance(item, ast.AugAssign):
                            for binding in ast.walk(item.target):
                                if isinstance(binding, ast.Name):
                                    target = key(binding)
                                    if not (isinstance(item.op, ast.Add) and is_static_sql_expr(item.target) and is_static_sql_expr(item.value)) and target not in non_static:
                                        non_static.add(target)
                                        static_strings.discard(target)
                                        changed = True
                                    if external(item.value) and target not in tainted:
                                        tainted.add(target)
                                        changed = True
                        if isinstance(item, (ast.With, ast.AsyncWith)):
                            for witem in item.items:
                                if not witem.optional_vars:
                                    continue
                                # __enter__/__aenter__ assigns the target even
                                # for an unknown context manager. A previous
                                # static SQL binding can no longer prove it.
                                for binding in ast.walk(witem.optional_vars):
                                    if isinstance(binding, ast.Name):
                                        if key(binding) not in non_static:
                                            non_static.add(key(binding))
                                            static_strings.discard(key(binding))
                                            changed = True
                                        if external(witem.context_expr) and key(binding) not in tainted:
                                            tainted.add(key(binding))
                                            changed = True
                                if is_connect_expr(witem.context_expr):
                                    for binding in ast.walk(witem.optional_vars):
                                        if isinstance(binding, ast.Name) and key(binding) not in db_connections:
                                            db_connections.add(key(binding))
                                            changed = True
                                elif is_cursor_expr(witem.context_expr):
                                    for binding in ast.walk(witem.optional_vars):
                                        if isinstance(binding, ast.Name) and key(binding) not in db_cursors:
                                            db_cursors.add(key(binding))
                                            changed = True
                            continue
                        if not isinstance(item, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) or item.value is None:
                            continue
                        targets = item.targets if isinstance(item, ast.Assign) else [item.target]
                        pairs = [pair for target in targets for pair in assignment_pairs(target, item.value)]
                        for target, assigned in pairs:
                            for binding in ast.walk(target):
                                if isinstance(binding, ast.Name):
                                    alias = name_of(assigned)
                                    if alias and aliases.get(key(binding)) != alias:
                                        aliases[key(binding)] = alias
                                        changed = True
                                    if external(assigned) and key(binding) not in tainted:
                                        tainted.add(key(binding))
                                        changed = True
                                    if is_connect_expr(assigned) and key(binding) not in db_connections:
                                        db_connections.add(key(binding))
                                        changed = True
                                    elif is_cursor_expr(assigned) and key(binding) not in db_cursors:
                                        db_cursors.add(key(binding))
                                        changed = True
                                    if is_static_sql_expr(assigned):
                                        if key(binding) not in non_static and key(binding) not in static_strings:
                                            static_strings.add(key(binding))
                                            changed = True
                                    else:
                                        if key(binding) not in non_static:
                                            non_static.add(key(binding))
                                            static_strings.discard(key(binding))
                                            changed = True
                    return changed

                def settle(selected, budgeted=False):
                    for _ in range(8):
                        if not transfer(selected, budgeted):
                            break
                    else:
                        diagnostic("python_alias_analysis_limit", index)

                def inspect_calls(selected, capability_scopes=()):
                    for item in selected:
                        if not isinstance(item, ast.Call):
                            continue
                        call = name_of(item.func)
                        options = alias_options(call)
                        if len(options) > 1:
                            prior = evaluated.get(id(item.func))
                            fact = prior or expression_fact(item.func)
                            for option in options:
                                evaluated[id(item.func)] = (fact[0], option, *fact[2:])
                                inspect_calls([item], capability_scopes)
                            if prior is None:
                                evaluated.pop(id(item.func), None)
                            else:
                                evaluated[id(item.func)] = prior
                            continue
                        arguments = list(item.args) + [entry.value for entry in item.keywords]
                        influenced = any(external(argument) for argument in arguments)
                        if (
                            isinstance(item.func, ast.Attribute)
                            and item.func.attr in ("execute", "executemany", "executescript")
                            and (
                                is_cursor_expr(item.func.value)
                                or is_connect_expr(item.func.value)
                            )
                        ):
                            finding(index, "python_sql_execution_call", line=item.lineno)
                            if owners[node_scopes.get(id(item), 0)] in capability_scopes:
                                continue
                            # Literal unpacking preserves argument order. Binding
                            # values after the first actual argument are not SQL.
                            pending_args = list(reversed(item.args))
                            sql_arg, sql_unknown = None, False
                            argument_work = 0
                            while pending_args:
                                argument_work += 1
                                argument = pending_args.pop()
                                if argument_work > 512:
                                    sql_unknown = True
                                    break
                                if isinstance(argument, ast.Starred):
                                    if isinstance(argument.value, (ast.Tuple, ast.List)):
                                        pending_args.extend(reversed(argument.value.elts))
                                        continue
                                    sql_unknown = True
                                    break
                                sql_arg = argument
                                break
                            if sql_arg is None and not sql_unknown:
                                sql_arg = next(
                                    (
                                        entry.value
                                        for entry in item.keywords
                                        if entry.arg in ("sql", "query")
                                    ),
                                    None,
                                )
                                sql_unknown = sql_arg is None and any(entry.arg is None for entry in item.keywords)
                            if sql_unknown:
                                finding(index, "python_dynamic_sql_call", line=item.lineno)
                            elif sql_arg is not None and not is_static_sql_expr(sql_arg):
                                finding(
                                    index,
                                    "python_external_input_sql_call"
                                    if external(sql_arg)
                                    else "python_dynamic_sql_call",
                                    line=item.lineno,
                                )
                        elif call in ("os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput") or (call.startswith("subprocess.") and call.rsplit(".", 1)[1] in ("run", "Popen", "call", "check_call", "check_output")):
                            shell = call in ("os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput") or any(entry.arg == "shell" and isinstance(entry.value, ast.Constant) and entry.value.value is True for entry in item.keywords)
                            finding(index, "python_process_execution_call", line=item.lineno)
                            if influenced:
                                finding(index, "python_external_input_shell_call" if shell else "python_external_input_process_argument", line=item.lineno)
                        elif call in ("builtins.eval", "builtins.exec", "builtins.compile"):
                            finding(index, "python_dynamic_evaluation_call", line=item.lineno)
                            if influenced:
                                finding(index, "python_external_input_evaluation", line=item.lineno)
                        elif call.startswith(("requests.", "httpx.")) and call.rsplit(".", 1)[1] in ("request", "get", "post", "put", "patch", "delete", "head", "options") or call in ("urllib.request.urlopen", "urllib.request.urlretrieve"):
                            finding(index, "python_outbound_request_call", line=item.lineno)
                            if influenced:
                                finding(index, "python_external_input_request_call", line=item.lineno)
                        elif call == "builtins.print" or call.startswith("logging.") and call.rsplit(".", 1)[1] in ("debug", "info", "warning", "warn", "error", "critical", "exception", "log"):
                            finding(index, "python_log_call", line=item.lineno)
                            if influenced:
                                finding(index, "python_external_input_log_call", line=item.lineno)
                        elif call in ("builtins.open", "pathlib.Path.read_text", "pathlib.Path.write_text"):
                            finding(index, "python_file_access_call", line=item.lineno)
                        elif call == "builtins.__import__" or call == "importlib.import_module":
                            diagnostic("python_dynamic_import_unresolved", index)

                settle(nodes)
                owners = {0: None}
                for scope, info in scopes.items():
                    if scope:
                        owners[scope] = scope if info["kind"] == "function" else owners[info["parent"]]
                bodies = {}
                for item in nodes:
                    # CPython shares operator/context nodes between unrelated
                    # AST branches. They have no binding transfer or call work.
                    if isinstance(item, (ast.stmt, ast.expr, ast.comprehension)):
                        bodies.setdefault(owners[node_scopes.get(id(item), 0)], []).append(item)
                ordered_bodies = {}
                for item in ordered_nodes:
                    ordered_bodies.setdefault(owners[node_scopes.get(id(item), 0)], []).append(item)
                free_bindings = {}
                for owner, body in bodies.items():
                    if owner is not None:
                        free_bindings[owner] = {key(item) for item in body if isinstance(item, ast.Name) and owners[key(item)[0]] != owner}
                        for item in body:
                            if isinstance(item, (ast.Import, ast.ImportFrom)):
                                bindings = [binding_key(entry.asname or entry.name.split(".")[0], item) for entry in item.names if entry.name != "*"]
                            elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)) and item.name:
                                bindings = [binding_key(item.name, item)]
                            elif isinstance(item, (ast.MatchAs, ast.MatchStar)) and item.name:
                                bindings = [binding_key(item.name, item)]
                            elif isinstance(item, ast.MatchMapping) and item.rest:
                                bindings = [binding_key(item.rest, item)]
                            else:
                                bindings = []
                            free_bindings[owner].update(binding for binding in bindings if owners[binding[0]] != owner)
                for item in nodes:
                    name = item.name if isinstance(item, (ast.MatchAs, ast.MatchStar, ast.ExceptHandler)) else item.rest if isinstance(item, ast.MatchMapping) else None
                    if name:
                        owner = owners[node_scopes.get(id(item), 0)]
                        binding = binding_key(name, item)
                        if owner is not None and owners[binding[0]] != owner:
                            free_bindings.setdefault(owner, set()).add(binding)
                closure_work = 0
                for owner in sorted(free_bindings, reverse=True):
                    parent = owners[scopes[owner]["parent"]]
                    if parent is None:
                        continue
                    for binding in free_bindings[owner]:
                        closure_work += 1
                        if closure_work > 8192:
                            diagnostic("python_call_argument_limit", index)
                            break
                        if owners[binding[0]] != parent:
                            free_bindings.setdefault(parent, set()).add(binding)
                    if closure_work > 8192:
                        break
                baseline = (dict(aliases), set(tainted), set(db_connections), set(db_cursors), set(static_strings), set(non_static))
                summaries = {}
                active_functions = set()
                covered_scopes = set()
                incomplete_scopes = set()
                effect_stack = []
                possible_writes = {
                    owner: {key(item) for item in body if isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del)) and owners[key(item)[0]] != owner}
                    for owner, body in bodies.items() if owner is not None
                }
                for owner, body in bodies.items():
                    if owner is None:
                        continue
                    for item in body:
                        if isinstance(item, (ast.Import, ast.ImportFrom)):
                            writes = [binding_key(entry.asname or entry.name.split(".")[0], item) for entry in item.names if entry.name != "*"]
                        elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            writes = [binding_key(item.name, item)]
                        else:
                            writes = []
                        possible_writes[owner].update(binding for binding in writes if owners[binding[0]] != owner)
                for item in nodes:
                    name = item.name if isinstance(item, (ast.MatchAs, ast.MatchStar)) else item.rest if isinstance(item, ast.MatchMapping) else None
                    if name:
                        owner = owners[node_scopes.get(id(item), 0)]
                        binding = binding_key(name, item)
                        if owner is not None and owners[binding[0]] != owner:
                            possible_writes.setdefault(owner, set()).add(binding)
                for owner in sorted(possible_writes, reverse=True):
                    parent = owners[scopes[owner]["parent"]]
                    if parent is not None:
                        possible_writes.setdefault(parent, set()).update(binding for binding in possible_writes[owner] if owners[binding[0]] != parent)
                structured = {
                    owner: any(isinstance(item, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, getattr(ast, "TryStar", ast.Try), ast.With, ast.AsyncWith, ast.Match, ast.comprehension, ast.IfExp, ast.BoolOp)) for item in body)
                    for owner, body in bodies.items()
                }

                def expression_fact(expr):
                    nonlocal call_argument_work
                    # Repeated argument/assignment walks share the invocation
                    # budget even when their resulting facts are cached.
                    cached = evaluated.get(id(expr))
                    if cached is not None:
                        return cached
                    if evaluation_owner is not None:
                        call_argument_work += 1 + sum(1 for _ in ast.iter_child_nodes(expr))
                    static = is_static_sql_expr(expr)
                    alias = generator_reference(expr) if isinstance(expr, ast.GeneratorExp) else name_of(expr)
                    if isinstance(expr, ast.IfExp):
                        left, right = expression_fact(expr.body)[1], expression_fact(expr.orelse)[1]
                        alias = join_aliases(left or "@unknown-callable", right or "@unknown-callable") if left or right else ""
                    if isinstance(expr, ast.Lambda):
                        positional = [*expr.args.posonlyargs, *expr.args.args]
                        if len(positional) == 1 and not expr.args.vararg and not expr.args.kwarg and not expr.args.kwonlyargs and isinstance(expr.body, ast.Name) and key(expr.body) == binding_key(positional[0].arg, positional[0]):
                            alias = "@identity-decorator"
                    if isinstance(expr, ast.Call) and call_return_facts.get(id(expr), (None, None))[1] == "@identity-decorator":
                        alias = "@identity-decorator"
                    if isinstance(expr, ast.Call) and name_of(expr.func) == "builtins.iter":
                        arguments, uncertain = consumer_arguments(expr)
                        if not uncertain and len(arguments) == 1:
                            candidate = expression_fact(arguments[0])[1]
                            if candidate in deferred_expressions or candidate.startswith("@deferred:"):
                                alias = candidate
                        else:
                            diagnostic("python_call_effect_unresolved", index)
                    return (external(expr), alias, is_connect_expr(expr), is_cursor_expr(expr), static, not static)

                def write_cell(cell, binding, fact):
                    if cell_journals:
                        cell_journals[-1].setdefault((id(cell), binding), (cell, cell.get(binding, unspecified_cell)))
                    cell[binding] = fact

                def put_fact(binding, fact, weak=False, alias_weak=None):
                    possible_bound_names.add(binding)
                    if not (weak if alias_weak is None else alias_weak):
                        bound_names.add(binding)
                    influenced, alias, connection, cursor_type, static, dynamic = fact
                    if weak:
                        prior = binding_fact(binding)
                        influenced = influenced or prior[0]
                        if alias_weak is not False:
                            alias = join_aliases(alias or ("@unknown-callable" if prior[1] else ""), prior[1])
                        connection = connection or prior[2]
                        cursor_type = cursor_type or prior[3]
                        static = static and prior[4]
                        dynamic = dynamic or prior[5]
                    if alias:
                        aliases[binding] = alias
                    else:
                        aliases.pop(binding, None)
                    for collection, present in [(tainted, influenced), (db_connections, connection), (db_cursors, cursor_type), (static_strings, static and not influenced and not dynamic), (non_static, dynamic or influenced)]:
                        if present:
                            collection.add(binding)
                        else:
                            collection.discard(binding)


                    fact = binding_fact(binding)
                    if binding in visible_cells:
                        write_cell(visible_cells[binding], binding, fact)
                    if active_cells and current_cell(binding) is active_cells[-1][1]:
                        write_cell(active_cells[-1][1], binding, fact)

                unspecified_cell = object()

                def current_cell(binding):
                    return visible_cells.get(binding, next((bank for owner, bank in reversed(active_cells) if owners[binding[0]] == owner), None))

                def generator_reference(expr):
                    nonlocal call_argument_work
                    base = "@deferred-expression:" + str(id(expr))
                    if len(function_instances) >= 128:
                        diagnostic("python_call_argument_limit", index)
                        return base
                    captures = {}
                    local_scope = node_scopes.get(id(expr.elt), 0)
                    for part in deferred_ordered.get(id(expr), []):
                        call_argument_work += 1
                        if call_argument_work > 8192:
                            diagnostic("python_call_argument_limit", index)
                            return base
                        if isinstance(part, ast.Name) and (isinstance(part.ctx, ast.Load) or isinstance(parents.get(id(part)), ast.NamedExpr) and parents[id(part)].target is part):
                            binding = key(part)
                            if binding[0] not in (0, local_scope):
                                cell = current_cell(binding)
                                if cell is not None:
                                    captures[binding] = cell
                    reference = base + "@" + str(len(function_instances))
                    function_instances[(id(expr), "generator", len(function_instances))] = reference
                    deferred_expressions[reference] = expr
                    helper_cells[reference] = captures
                    helper_iterators[reference] = expression_fact(expr.generators[0].iter)
                    return reference

                def merge_fact(prior, fact):
                    return (prior[0] or fact[0], join_aliases(prior[1], fact[1]), prior[2] or fact[2], prior[3] or fact[3], prior[4] and fact[4], prior[5] or fact[5])

                def record_write(binding, certain, cell=unspecified_cell):
                    if effect_stack:
                        if cell is unspecified_cell:
                            cell = current_cell(binding)
                        target = (binding, id(cell) if cell is not None else 0)
                        previous = effect_stack[-1].get(target)
                        effect_stack[-1][target] = (certain or previous is not None and previous[0], cell)

                def unresolved_effect(function, weak=True, reference=None):
                    owner = function_scopes[id(function)]
                    incomplete_scopes.add(owner)
                    writes = set()
                    pending, visited, queued, work = [function], set(), {id(function)}, 0
                    while pending and work <= 8192:
                        current = pending.pop()
                        if id(current) in visited:
                            continue
                        visited.add(id(current))
                        current_owner = function_scopes[id(current)]
                        writes.update(possible_writes.get(current_owner, set()))
                        for item in bodies.get(current_owner, []):
                            work += 1
                            if work > 8192:
                                break
                            if isinstance(item, ast.Name):
                                binding = key(item)
                                targets = list(functions.get(binding, []))
                                for alias_reference in alias_options(aliases.get(binding, baseline[0].get(binding, ""))):
                                    if alias_reference in helper_refs:
                                        targets.append(helper_refs[alias_reference])
                                for target in targets:
                                    work += 1
                                    if work > 8192:
                                        break
                                    if id(target) not in queued:
                                        queued.add(id(target))
                                        pending.append(target)
                    if pending or work > 8192:
                        writes.update(binding for values in possible_writes.values() for binding in values)
                    writes = {binding for binding in writes if owners[binding[0]] != owner}
                    if writes:
                        diagnostic("python_call_effect_unresolved", index)
                    effects = {}
                    for binding in writes:
                        cell = helper_cells.get(reference, {}).get(binding, current_cell(binding))
                        fact = cell.get(binding, (False, "", False, False, False, True)) if cell is not None else binding_fact(binding)
                        fact = (fact[0] or binding in baseline[1], join_aliases(fact[1], baseline[0].get(binding, "")), fact[2] or binding in baseline[2], fact[3] or binding in baseline[3], False, True)
                        effects[(binding, id(cell) if cell is not None else 0)] = (fact, False, cell)
                    apply_effects(effects, weak)

                def apply_effects(effects, conditional=False):
                    for (binding, _), (fact, certain, cell) in effects.items():
                        weak = conditional or not certain
                        if cell is None or current_cell(binding) is cell:
                            put_fact(binding, fact, weak)
                        else:
                            # A callee can mutate a different invocation's cell
                            # with the same lexical name. Update that cell only.
                            prior = cell.get(binding, (False, "", False, False, False, True))
                            write_cell(cell, binding, merge_fact(prior, fact) if weak else fact)
                        record_write(binding, certain and not conditional, cell)

                def consume_generator(reference):
                    nonlocal call_argument_work, visible_cells
                    generator = deferred_expressions[reference]
                    diagnostic("python_call_effect_unresolved", index)
                    if reference in active_generators or call_argument_work > 8192:
                        return
                    active_generators.add(reference)
                    cells = helper_cells.get(reference, {})
                    saved = {binding: (binding_fact(binding), current_cell(binding)) for binding in cells}
                    previous_visible = visible_cells
                    visible_cells = {**visible_cells, **cells}
                    for binding, cell in cells.items():
                        put_fact(binding, cell.get(binding, (False, "", False, False, False, True)))
                    first_iterable = generator.generators[0].iter
                    previous_iterable = evaluated.get(id(first_iterable), unspecified_cell)
                    if reference in helper_iterators:
                        evaluated[id(first_iterable)] = helper_iterators[reference]
                    consume_deferred(first_iterable)
                    selected = deferred_ordered.get(id(generator), [])
                    for part in selected:
                        evaluated.pop(id(part), None)
                    settle(selected, True)
                    for part in selected:
                        call_argument_work += 1
                        if call_argument_work > 8192:
                            diagnostic("python_call_argument_limit", index)
                            break
                        if isinstance(part, ast.Call):
                            deferred = visit_call(part, 1, True)
                            consume_call(part)
                            inspect_calls([part])
                            fact = expression_fact(part)
                            evaluated[id(part)] = (fact[0], deferred, *fact[2:]) if deferred else fact
                        elif isinstance(part, ast.NamedExpr) and isinstance(part.target, ast.Name):
                            put_fact(key(part.target), expression_fact(part.value), True)
                            record_write(key(part.target), False)
                        elif isinstance(part, ast.expr):
                            evaluated[id(part)] = expression_fact(part)
                        parent = parents.get(id(part))
                        if isinstance(parent, ast.comprehension) and parent.iter is part:
                            compound = parents.get(id(parent))
                            if not isinstance(compound, ast.GeneratorExp) or compound is generator:
                                consume_deferred(part)
                    if previous_iterable is unspecified_cell:
                        evaluated.pop(id(first_iterable), None)
                    else:
                        evaluated[id(first_iterable)] = previous_iterable
                    visible_cells = previous_visible
                    for binding, (fact, previous_cell) in saved.items():
                        if previous_cell is not cells[binding]:
                            put_fact(binding, fact)
                    active_generators.remove(reference)

                def consume_deferred(expr, reference_override=None):
                    for reference in ([reference_override] if reference_override else alias_options(expression_fact(expr)[1])):
                        if reference in deferred_expressions:
                            consume_generator(reference)
                        elif reference.startswith("@deferred:"):
                            target = reference[len("@deferred:"):]
                            function = helper_refs.get(target)
                            if function is not None:
                                unresolved_effect(function, reference=target)

                def consumer_arguments(item):
                    nonlocal call_argument_work
                    arguments, uncertain = [], False
                    pending = list(reversed(item.args))
                    while pending:
                        call_argument_work += 1
                        if call_argument_work > 8192:
                            diagnostic("python_call_argument_limit", index)
                            return arguments, True
                        argument = pending.pop()
                        if isinstance(argument, ast.Starred):
                            if isinstance(argument.value, (ast.Tuple, ast.List)):
                                pending.extend(reversed(argument.value.elts))
                            else:
                                uncertain = True
                        else:
                            arguments.append(argument)
                    return arguments, uncertain

                def unresolved_deferred(argument):
                    nonlocal call_argument_work
                    pending, seen = [argument], set()
                    while pending and call_argument_work <= 8192:
                        part = pending.pop()
                        call_argument_work += 1
                        references = alias_options(expression_fact(part)[1])
                        deferred = False
                        for reference in references:
                            if reference in seen:
                                continue
                            seen.add(reference)
                            if reference.startswith("@deferred:"):
                                deferred = True
                                diagnostic("python_call_effect_unresolved", index)
                                target = reference[len("@deferred:"):]
                                if target in helper_refs:
                                    unresolved_effect(helper_refs[target], reference=target)
                            elif reference in deferred_expressions:
                                deferred = True
                                diagnostic("python_call_effect_unresolved", index)
                                cells = helper_cells.get(reference, {})
                                for member in deferred_ordered.get(id(deferred_expressions[reference]), []):
                                    call_argument_work += 1
                                    if call_argument_work > 8192:
                                        break
                                    if isinstance(member, ast.Call):
                                        fact = cells.get(key(member.func), {}).get(key(member.func)) if isinstance(member.func, ast.Name) else None
                                        for option in alias_options(fact[1] if fact is not None else name_of(member.func)):
                                            if option in helper_refs:
                                                unresolved_effect(helper_refs[option], reference=option)
                                    elif isinstance(member, ast.NamedExpr) and isinstance(member.target, ast.Name):
                                        binding = key(member.target)
                                        cell = cells.get(binding, current_cell(binding))
                                        fact = cell.get(binding, (False, "", False, False, False, True)) if cell is not None else binding_fact(binding)
                                        unknown = (fact[0] or binding in baseline[1], fact[1], fact[2], fact[3], False, True)
                                        apply_effects({(binding, id(cell) if cell is not None else 0): (unknown, False, cell)}, True)
                        if not deferred:
                            pending.extend(child for child in ast.iter_child_nodes(part) if isinstance(child, ast.expr))
                    if pending or call_argument_work > 8192:
                        diagnostic("python_call_argument_limit", index)

                def consume_call(item):
                    consumers = {
                        "asyncio.run": (1, 1), "builtins.list": (0, 1),
                        "builtins.tuple": (0, 1), "builtins.set": (0, 1),
                        "builtins.next": (1, 2), "builtins.sum": (1, 2),
                        "builtins.any": (1, 1), "builtins.all": (1, 1),
                        "builtins.sorted": (1, 1),
                    }
                    options = alias_options(name_of(item.func))
                    opaque = not options
                    for consumer in options:
                        recognized = consumer in helper_refs or consumer in ("builtins.iter", "builtins.print", "builtins.open", "@identity-decorator")
                        if consumer in ("builtins.min", "builtins.max") or consumer in consumers:
                            recognized = True
                            arguments, uncertain = consumer_arguments(item)
                            if consumer in ("builtins.min", "builtins.max"):
                                if len(arguments) == 1:
                                    consume_deferred(arguments[0])
                            else:
                                minimum, maximum = consumers[consumer]
                                if arguments and len(arguments) <= maximum and (uncertain or len(arguments) >= minimum):
                                    consume_deferred(arguments[0])
                            if uncertain or any(entry.arg is None or entry.arg == "key" and not (isinstance(entry.value, ast.Constant) and entry.value.value is None) for entry in item.keywords):
                                diagnostic("python_call_effect_unresolved", index)
                        elif consumer.rsplit(".", 1)[0] in deferred_expressions and consumer.rsplit(".", 1)[-1] in ("__next__", "send"):
                            recognized = True
                            consume_deferred(item, consumer.rsplit(".", 1)[0])
                        elif consumer.startswith("@deferred:") and consumer.rsplit(".", 1)[-1] in ("__next__", "send", "throw", "close", "asend", "athrow", "aclose"):
                            recognized = True
                            reference = consumer[len("@deferred:"):].rsplit(".", 1)[0]
                            function = helper_refs.get(reference)
                            if function is not None:
                                unresolved_effect(function, reference=reference)
                        opaque = opaque or not recognized
                    if opaque:
                        for argument in [*item.args, *(entry.value for entry in item.keywords)]:
                            unresolved_deferred(argument)

                def visit_call(call, depth, conditional):
                    call_return_facts.pop(id(call), None)
                    options = alias_options(name_of(call.func))
                    deferred = []
                    for reference in options:
                        function = helper_refs.get(reference)
                        if function is not None:
                            if visit_function(call, function, reference, depth, conditional or len(options) > 1):
                                deferred.append("@deferred:" + reference)
                    return join_aliases(*deferred)

                def visit_function(call, function, reference, depth, conditional):
                    nonlocal call_argument_work, contexts_used
                    owner = function_scopes[id(function)]
                    body = bodies.get(owner, [])
                    # Calling these objects does not execute their bodies. Their
                    # unvisited bodies retain baseline capability observations.
                    deferred = isinstance(function, ast.AsyncFunctionDef) or any(isinstance(item, (ast.Yield, ast.YieldFrom)) for item in body)
                    if deferred:
                        diagnostic("python_call_effect_unresolved", index)
                        return True
                    if depth >= 32 or call_argument_work > 8192:
                        diagnostic("python_call_argument_limit", index)
                        unresolved_effect(function, reference=reference)
                        return
                    facts = {}
                    defaults = helper_defaults.get(reference, {})
                    default_ids = {id(value) for value in [*function.args.defaults, *(value for value in function.args.kw_defaults if value is not None)]}
                    for formal, actual in bind_arguments(call, function):
                        target = binding_key(formal.arg, formal)
                        fact = defaults.get(id(actual), (False, "", False, False, False, True)) if id(actual) in default_ids else expression_fact(actual)
                        prior = facts.get(target)
                        facts[target] = fact if prior is None else (prior[0] or fact[0], join_aliases(prior[1], fact[1]), prior[2] or fact[2], prior[3] or fact[3], prior[4] and fact[4], prior[5] or fact[5])
                    # Descendant callees may read bindings that this wrapper
                    # never references. Cache the live caller environment so a
                    # changed global/closure/API cannot reuse a stale summary.
                    free = {binding for collection in (aliases, tainted, db_connections, db_cursors, static_strings, non_static) for binding in collection if owners[binding[0]] != owner}
                    call_argument_work += len(free)
                    if call_argument_work > 8192:
                        unresolved_effect(function, reference=reference)
                        return
                    captured = {binding: binding_fact(binding) for binding in free}
                    cells = helper_cells.get(reference, {})
                    captured.update((binding, cell.get(binding, (False, "", False, False, False, True))) for binding, cell in cells.items())
                    cell_snapshot = {}
                    pending_refs = [option for fact in [*facts.values(), *captured.values()] for option in alias_options(fact[1])]
                    seen_refs = set()
                    while pending_refs and call_argument_work <= 8192:
                        candidate = pending_refs.pop()
                        if candidate.startswith("@deferred:"):
                            candidate = candidate[len("@deferred:"):]
                        base = candidate.rsplit(".", 1)[0]
                        if base in helper_iterators or base in helper_cells:
                            candidate = base
                        if candidate in seen_refs:
                            continue
                        seen_refs.add(candidate)
                        call_argument_work += 1
                        for binding, cell in helper_cells.get(candidate, {}).items():
                            call_argument_work += 1
                            if call_argument_work > 8192:
                                break
                            fact = cell.get(binding, (False, "", False, False, False, True))
                            cell_snapshot[(binding, id(cell))] = fact
                            pending_refs.extend(alias_options(fact[1]))
                        if candidate in helper_iterators:
                            call_argument_work += 1
                            pending_refs.extend(alias_options(helper_iterators[candidate][1]))
                    if call_argument_work > 8192:
                        diagnostic("python_call_argument_limit", index)
                        unresolved_effect(function, reference=reference)
                        return
                    signature = (reference, tuple(sorted(facts.items())), tuple(sorted(captured.items())), tuple(sorted(cell_snapshot.items())))
                    if id(function) in active_functions:
                        unresolved_effect(function, reference=reference)
                        return
                    if signature in summaries:
                        effects, returned = summaries[signature]
                        prior = call_return_facts.get(id(call))
                        call_return_facts[id(call)] = returned if prior is None else merge_fact(prior, returned)
                        apply_effects(effects, conditional)
                        return
                    if contexts_used >= 128:
                        diagnostic("python_call_argument_limit", index)
                        unresolved_effect(function, reference=reference)
                        return
                    contexts_used += 1
                    active_functions.add(id(function))
                    instances_before = len(function_instances)
                    effects, returned = inspect_context(function, facts, cells, depth + 1)
                    active_functions.remove(id(function))
                    if len(function_instances) == instances_before and not any(isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) for item in body):
                        summaries[signature] = (effects, returned)
                    prior = call_return_facts.get(id(call))
                    call_return_facts[id(call)] = returned if prior is None else merge_fact(prior, returned)
                    apply_effects(effects, conditional)

                def conditionally_executed(item):
                    owner = owners[node_scopes.get(id(item), 0)]
                    current, first_clause = item, None
                    while id(current) in parents:
                        parent = parents[id(current)]
                        if isinstance(parent, (ast.Module, ast.Lambda)):
                            return False
                        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)) and function_scopes[id(parent)] == owner:
                            return False
                        if isinstance(parent, (ast.If, ast.IfExp, ast.While)) and current is not parent.test:
                            return True
                        if isinstance(parent, ast.BoolOp) and current is not parent.values[0]:
                            return True
                        if isinstance(parent, ast.Compare) and current is not parent.left and current is not parent.comparators[0]:
                            return True
                        if isinstance(parent, (ast.For, ast.AsyncFor)) and current is not parent.iter:
                            return True
                        if isinstance(parent, (ast.Try, getattr(ast, "TryStar", ast.Try), ast.With, ast.AsyncWith, ast.Match)):
                            return True
                        if isinstance(parent, ast.comprehension):
                            compound = parents.get(id(parent))
                            if current is not parent.iter or parent is not compound.generators[0]:
                                return True
                            first_clause = parent
                        if isinstance(parent, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                            if current is not first_clause:
                                return True
                            first_clause = None
                        current = parent
                    return False

                def inspect_events(owner, depth):
                    nonlocal call_argument_work
                    body = [item for item in bodies.get(owner, []) if id(item) not in deferred_owners]
                    conservative = structured.get(owner, False)
                    if conservative:
                        settle(body, owner is not None)
                        for binding in possible_writes.get(owner, set()):
                            record_write(binding, False)
                    # Deletion and opaque target-binding protocols cannot
                    # retain a caller's old constant-string proof.
                    for item in body:
                        if isinstance(item, (ast.Delete, ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.Match)):
                            if isinstance(item, ast.Delete):
                                targets = item.targets
                            elif isinstance(item, (ast.With, ast.AsyncWith)):
                                targets = [entry.optional_vars for entry in item.items if entry.optional_vars is not None]
                            elif isinstance(item, (ast.For, ast.AsyncFor)):
                                targets = [item.target]
                            else:
                                targets = [case.pattern for case in item.cases]
                            for target in targets:
                                for part in ast.walk(target):
                                    binding = key(part) if isinstance(part, ast.Name) and isinstance(part.ctx, (ast.Store, ast.Del)) else binding_key(part.name, part) if isinstance(part, (ast.MatchAs, ast.MatchStar)) and part.name else binding_key(part.rest, part) if isinstance(part, ast.MatchMapping) and part.rest else None
                                    if binding is not None:
                                        static_strings.discard(binding)
                                        non_static.add(binding)
                                        record_write(binding, False)
                                        if owners[binding[0]] != owner:
                                            diagnostic("python_call_effect_unresolved", index)
                    event_types = (ast.expr, ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Return, ast.Raise, ast.Delete, ast.MatchAs, ast.MatchStar, ast.MatchMapping)
                    events = [item for item in ordered_bodies.get(owner, []) if isinstance(item, event_types) and id(item) not in deferred_owners]
                    for item in events:
                        conditional = conditionally_executed(item)
                        if owner is not None:
                            call_argument_work += 1
                        if call_argument_work > 8192:
                            diagnostic("python_call_argument_limit", index)
                            incomplete_scopes.add(owner)
                            return
                        if isinstance(item, ast.Call):
                            deferred = visit_call(item, depth, conservative or conditional)
                            consume_call(item)
                            inspect_calls([item])
                            fact = expression_fact(item)
                            evaluated[id(item)] = (fact[0], deferred, *fact[2:]) if deferred else fact
                            parent = parents.get(id(item))
                            if deferred and (isinstance(parent, ast.Await) or isinstance(parent, (ast.For, ast.AsyncFor)) and parent.iter is item):
                                for reference in alias_options(deferred):
                                    unresolved_effect(helper_refs[reference[len("@deferred:"):]], reference=reference[len("@deferred:"):])
                        elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            reference = "@helper:" + str(id(item)) if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) else ""
                            if reference:
                                defaults = {id(default): expression_fact(default) for default in [*item.args.defaults, *(entry for entry in item.args.kw_defaults if entry is not None)]}
                                captures = {}
                                child_owner = function_scopes[id(item)]
                                for binding in free_bindings.get(child_owner, set()):
                                    if binding[0] == 0:
                                        continue
                                    cell = visible_cells.get(binding, next((bank for scope, bank in reversed(active_cells) if owners[binding[0]] == scope), None))
                                    if cell is not None:
                                        captures[binding] = cell
                                if defaults or captures:
                                    signature = (id(item), tuple(sorted(defaults.items())), len(function_instances) if captures else None)
                                    if signature not in function_instances and len(function_instances) < 128:
                                        instance = reference + "@" + str(len(function_instances))
                                        function_instances[signature] = instance
                                        helper_refs[instance] = item
                                        helper_defaults[instance] = defaults
                                        helper_cells[instance] = captures
                                    reference = function_instances.get(signature, reference)
                                    if reference not in helper_defaults:
                                        diagnostic("python_call_argument_limit", index)
                            definition_fact = (False, reference, False, False, False, True)
                            if item.decorator_list:
                                diagnostic("python_call_effect_unresolved", index)
                                argument = ast.copy_location(ast.Constant(value=None), item)
                                evaluated[id(argument)] = definition_fact
                                for decorator in reversed(item.decorator_list):
                                    application = ast.copy_location(ast.Call(func=decorator, args=[argument], keywords=[]), item)
                                    node_scopes[id(application)] = node_scopes.get(id(item), 0)
                                    options = alias_options(name_of(decorator))
                                    if any(option in helper_refs for option in options):
                                        visit_call(application, depth, conservative or conditional)
                                    unknown = not options or any(option not in helper_refs and option != "@identity-decorator" for option in options)
                                    if unknown:
                                        for target in list(static_strings):
                                            call_argument_work += 1
                                            put_fact(target, (*binding_fact(target)[:4], False, True))
                                            record_write(target, False)
                                    inspect_calls([application])
                                    returned = call_return_facts.pop(id(application), None)
                                    if "@identity-decorator" in options:
                                        returned = definition_fact if returned is None else merge_fact(returned, definition_fact)
                                    if unknown or returned is None:
                                        unknown_fact = (False, "@unknown-callable", False, False, False, True)
                                        returned = unknown_fact if returned is None else merge_fact(returned, unknown_fact)
                                    definition_fact = returned
                                    evaluated[id(argument)] = definition_fact
                                evaluated.pop(id(argument), None)
                            binding = binding_key(item.name, item)
                            put_fact(binding, definition_fact, conditional)
                            record_write(binding, not conditional)
                        elif isinstance(item, (ast.Return, ast.Raise)):
                            if isinstance(item, ast.Return) and item.value is not None and return_stack:
                                return_stack[-1].append(expression_fact(item.value))
                            if not conservative:
                                break
                        elif isinstance(item, ast.Delete):
                            for target in item.targets:
                                for name in ast.walk(target):
                                    if isinstance(name, ast.Name):
                                        binding = key(name)
                                        if scopes[binding[0]]["kind"] == "class":
                                            if not conditional:
                                                put_fact(binding, (False, "", False, False, False, True))
                                                possible_bound_names.discard(binding)
                                            bound_names.discard(binding)
                                        record_write(binding, False)
                        elif isinstance(item, (ast.MatchAs, ast.MatchStar, ast.MatchMapping)):
                            name = item.rest if isinstance(item, ast.MatchMapping) else item.name
                            if name:
                                statement = item
                                while id(statement) in parents and not isinstance(statement, ast.Match):
                                    statement = parents[id(statement)]
                                binding = binding_key(name, item)
                                put_fact(binding, (external(statement.subject) if isinstance(statement, ast.Match) else False, "", False, False, False, True), True)
                                record_write(binding, False)
                        elif isinstance(item, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and item.value is not None:
                            targets = item.targets if isinstance(item, ast.Assign) else [item.target]
                            if id(item) in marker_unpacks:
                                consume_deferred(marker_unpacks[id(item)])
                            elif any(isinstance(target, (ast.Tuple, ast.List)) for target in targets):
                                consume_deferred(item.value)
                            # All RHS facts precede all target writes (including
                            # tuple swaps and chained assignments).
                            assigned = [(target, expression_fact(value)) for outer in targets for target, value in assignment_pairs(outer, item.value)]
                            for target, fact in assigned:
                                for binding in ast.walk(target):
                                    if isinstance(binding, ast.Name) and isinstance(binding.ctx, ast.Store):
                                        put_fact(key(binding), fact, conservative or conditional, alias_weak=conditional)
                                        record_write(key(binding), not conditional)
                        elif isinstance(item, ast.AugAssign):
                            if isinstance(item.target, ast.Name):
                                left = expression_fact(item.target)
                                right = expression_fact(item.value)
                                static = isinstance(item.op, ast.Add) and left[4] and right[4]
                                put_fact(key(item.target), (left[0] or right[0], "", False, False, static, not static), conservative)
                                record_write(key(item.target), not conditional)
                            else:
                                transfer([item], True)
                                diagnostic("python_call_effect_unresolved", index)
                        elif isinstance(item, (ast.Import, ast.ImportFrom)):
                            for entry in item.names:
                                if entry.name == "*":
                                    info = scopes[node_scopes.get(id(item), 0)]
                                    for name in info["locals"] | info["globals"]:
                                        binding = binding_key(name, item)
                                        static_strings.discard(binding)
                                        non_static.add(binding)
                                        record_write(binding, False)
                                    continue
                                binding = binding_key(entry.asname or entry.name.split(".")[0], item)
                                alias = entry.name if isinstance(item, ast.Import) and entry.asname else entry.name.split(".")[0] if isinstance(item, ast.Import) else item.module + "." + entry.name if item.module and item.level == 0 else aliases.get(binding, "")
                                put_fact(binding, (False, alias, False, False, False, True), conservative, alias_weak=conditional)
                                record_write(binding, not conditional)
                        elif isinstance(item, ast.expr):
                            evaluated[id(item)] = expression_fact(item)
                            if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store) and scopes[key(item)[0]]["kind"] == "class":
                                current = item
                                while id(current) in parents and not isinstance(parents[id(current)], ast.stmt):
                                    current = parents[id(current)]
                                statement = parents.get(id(current))
                                if isinstance(statement, (ast.For, ast.AsyncFor)) and statement.target is current:
                                    put_fact(key(item), iterated_fact(statement.iter), True)
                        if isinstance(item, ast.expr):
                            parent = parents.get(id(item))
                            if isinstance(parent, (ast.Await, ast.Starred)) or isinstance(parent, (ast.For, ast.AsyncFor)) and parent.iter is item:
                                consume_deferred(item)
                            elif isinstance(parent, ast.comprehension) and parent.iter is item and not isinstance(parents.get(id(parent)), ast.GeneratorExp):
                                consume_deferred(item)
                            if isinstance(parent, ast.withitem) and parent.context_expr is item:
                                statement = parents.get(id(parent))
                                if isinstance(statement, (ast.With, ast.AsyncWith)):
                                    transfer([statement], True)
                                    if parent.optional_vars is not None:
                                        for binding in ast.walk(parent.optional_vars):
                                            if isinstance(binding, ast.Name) and isinstance(binding.ctx, ast.Store):
                                                put_fact(key(binding), binding_fact(key(binding)))
                                                record_write(key(binding), False)
                    if owner is not None and call_argument_work <= 8192:
                        covered_scopes.add(owner)

                def inspect_context(function, facts, cells, depth):
                    nonlocal aliases, tainted, db_connections, db_cursors, static_strings, non_static, evaluated, evaluation_owner, visible_cells, bound_names, possible_bound_names
                    saved_visible = visible_cells
                    owner = function_scopes[id(function)]
                    visible_cells = {binding: cell for binding, cell in visible_cells.items() if owners[binding[0]] != owner}
                    visible_cells.update(cells)
                    bank = {}
                    active_cells.append((function_scopes[id(function)], bank))
                    cell_journals.append({})
                    saved_evaluated = evaluated
                    saved_owner = evaluation_owner
                    evaluation_owner = function_scopes[id(function)]
                    evaluated = {}
                    saved = (aliases, tainted, db_connections, db_cursors, static_strings, non_static)
                    owner = function_scopes[id(function)]
                    local = lambda binding: owners[binding[0]] == owner
                    saved_bound = bound_names
                    saved_possible_bound = possible_bound_names
                    bound_names = {binding for binding in bound_names if not local(binding)}
                    possible_bound_names = {binding for binding in possible_bound_names if not local(binding)}
                    # Caller globals and enclosing bindings stay current; only
                    # this invocation's local namespace is reset.
                    aliases = {binding: value for binding, value in saved[0].items() if not local(binding)}

                    tainted, db_connections, db_cursors, static_strings, non_static = ({binding for binding in values if not local(binding)} for values in saved[1:])
                    non_static.update(binding for binding in lexical_non_static if local(binding))
                    for binding, cell in cells.items():
                        put_fact(binding, cell.get(binding, (False, "", False, False, False, True)))
                    for target, fact in facts.items():
                        put_fact(target, fact)
                    effect_stack.append({})
                    return_stack.append([])
                    inspect_events(owner, depth)
                    returned = return_stack.pop()
                    result = returned[0] if returned else (False, "", False, False, False, True)
                    for fact in returned[1:]:
                        result = merge_fact(result, fact)
                    written = effect_stack.pop()
                    effects = {}
                    for (binding, identity), (certain, cell) in written.items():
                        if cell is None or current_cell(binding) is cell:
                            fact = binding_fact(binding)
                            if cell is not None:
                                write_cell(cell, binding, fact)
                        else:
                            fact = cell.get(binding, (False, "", False, False, False, True))
                        if not local(binding) or cell is not bank:
                            effects[(binding, identity)] = (fact, certain, cell)
                    for binding in {key(item) for item in bodies.get(owner, []) if isinstance(item, ast.Name) and local(key(item))} | set(bank):
                        write_cell(bank, binding, binding_fact(binding))
                    journal = cell_journals.pop()
                    for (_, binding), (cell, previous) in journal.items():
                        if cell is bank:
                            continue
                        if previous is unspecified_cell:
                            cell.pop(binding, None)
                        else:
                            cell[binding] = previous
                    active_cells.pop()
                    visible_cells = saved_visible
                    aliases, tainted, db_connections, db_cursors, static_strings, non_static = saved
                    evaluated = saved_evaluated
                    evaluation_owner = saved_owner
                    bound_names = saved_bound
                    possible_bound_names = saved_possible_bound
                    return effects, result

                # The module starts with lexical APIs and input sources, rather
                # than the fixed point of assignments in future helper bodies.
                aliases = {(0, name): "builtins." + name for name in ("eval", "exec", "compile", "print", "open", "__import__", "list", "tuple", "set", "next", "sum", "any", "all", "sorted", "min", "max", "iter")}
                tainted = {(0, name) for name in ({"_query", "query"} if field.get("inputProfile") == "model_tool" else {"_json", "_input", "_items", "_item", "items"})}
                db_connections, db_cursors, static_strings = set(), set(), set()
                non_static = set(lexical_non_static)
                event_binding_reads = True
                inspect_events(None, 0)
                event_binding_reads = False
                aliases, tainted, db_connections, db_cursors, static_strings, non_static = baseline
                evaluated = {}
                # A syntactic call is not evidence that its context was visited.
                # Keep baseline candidates if a function had no complete context,
                # or one of its contexts hit an analysis limit.
                for owner, body in bodies.items():
                    if (owner is not None and owner not in covered_scopes) or owner in incomplete_scopes:
                        inspect_calls(body)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                diagnostic("python_parse_unavailable", index)
            except Exception:
                diagnostic("python_analysis_failed", index)
    return result


def validate_fields(mode, fields):
    if not isinstance(fields, list) or len(fields) > 16384:
        raise ValueError("fields")
    seen = set()
    for field in fields:
        expected_keys = {"index", "value", "namedEntities"} if mode == "nlp" else {"index", "value"}
        if mode == "nlp" and isinstance(field, dict) and "role" in field:
            expected_keys.update(("role", "literalSegments", "mappingPartial"))
            if field["role"] not in ("schema_key", "enum_or_selector", "data_value", "instruction_prose", "program_literal", "template_text", "unknown") or type(field["mappingPartial"]) is not bool:
                raise ValueError("role")
            segments = field["literalSegments"]
            if segments is not None:
                if not isinstance(segments, list) or len(segments) > 256:
                    raise ValueError("segments")
                for segment in segments:
                    if (
                        not isinstance(segment, dict)
                        or not ({"text", "start", "end", "mapping"} <= set(segment) <= {"text", "start", "end", "mapping", "context"})
                        or ("context" in segment and segment["context"] != "js_locale_argument")
                        or not isinstance(segment["text"], str)
                        or type(segment["start"]) is not int
                        or type(segment["end"]) is not int
                        or not 0 <= segment["start"] <= segment["end"] <= len(field["value"])
                        or segment["mapping"] not in ("exact", "field")
                    ):
                        raise ValueError("segment")
        if mode == "python" and isinstance(field, dict) and "inputProfile" in field:
            expected_keys.add("inputProfile")
            if field["inputProfile"] not in ("code", "model_tool"):
                raise ValueError("scope")
        if not isinstance(field, dict) or set(field) != expected_keys or type(field["index"]) is not int or field["index"] < 0 or field["index"] in seen or not isinstance(field["value"], str):
            raise ValueError("field")
        if mode == "nlp" and field["namedEntities"] not in ("metadata", "program", "prose", "data", "template", "json"):
            raise ValueError("scope")
        seen.add(field["index"])


def run_batch_mode(item_mode, payload):
    try:
        validate_fields(item_mode, payload)
        return run(item_mode, payload)
    except Exception:
        return {"mode": item_mode, "status": "error", "findings": [], "diagnostics": [{"fieldIndex": None, "code": "native_invalid_input"}], "versions": dict(VERSIONS)}


def main():
    mode = sys.argv[1] if len(sys.argv) == 2 and sys.argv[1] in ("nlp", "python", "batch") else None
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT + 1)
        if mode is None or len(raw) > MAX_INPUT:
            raise ValueError("input")
        data = json.loads(raw.decode("utf-8", errors="strict"))
        if mode == "batch":
            if not isinstance(data, dict) or set(data) != {"nlp", "python"}:
                raise ValueError("batch")
            result = {"modes": [run_batch_mode("nlp", data["nlp"]), run_batch_mode("python", data["python"])]}
        else:
            if not isinstance(data, dict) or "fields" not in data:
                raise ValueError("fields")
            validate_fields(mode, data["fields"])
            result = run(mode, data["fields"])
    except Exception:
        if mode == "batch":
            result = {
                "modes": [
                    {"mode": item, "status": "error", "findings": [], "diagnostics": [{"fieldIndex": None, "code": "native_invalid_input"}], "versions": dict(VERSIONS)}
                    for item in ("nlp", "python")
                ]
            }
        else:
            result = {"mode": mode or "python", "status": "error", "findings": [], "diagnostics": [{"fieldIndex": None, "code": "native_invalid_input"}], "versions": dict(VERSIONS)}
    sys.stdout.write(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
