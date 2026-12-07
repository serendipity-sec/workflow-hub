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

                aliases = {(0, name): "builtins." + name for name in ("eval", "exec", "compile", "print", "open", "__import__")}
                tainted = {(0, name) for name in ({"_query", "query"} if field.get("inputProfile") == "model_tool" else {"_json", "_input", "_items", "_item", "items"})}
                non_static = set(tainted)
                functions = {}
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

                def name_of(item):
                    # Iterative resolution prevents RecursionError on deep chains
                    # (`a.a.a...`) from dropping downstream sink findings.
                    attributes = []
                    while isinstance(item, ast.Attribute):
                        attributes.append(item.attr)
                        item = item.value
                    if not isinstance(item, ast.Name):
                        return ""
                    base = aliases.get(key(item), "")
                    if not base:
                        return ""
                    return ".".join([base, *reversed(attributes)])

                def external(item):
                    return any(isinstance(part, ast.Name) and key(part) in tainted for part in ast.walk(item))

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
                    return (isinstance(expr, ast.Name) and key(expr) in db_connections) or isinstance(expr, ast.Call) and (
                        name_of(expr.func) in db_connect_calls
                        or (
                            isinstance(expr.func, ast.Attribute)
                            and expr.func.attr == "connect"
                            and isinstance(expr.func.value, ast.Name)
                            and key(expr.func.value) in db_connections
                        )
                    )

                def is_cursor_expr(expr):
                    return (
                        isinstance(expr, ast.Name) and key(expr) in db_cursors
                    ) or (
                        isinstance(expr, ast.Call)
                        and isinstance(expr.func, ast.Attribute)
                        and expr.func.attr == "cursor"
                        and (
                            (
                                isinstance(expr.func.value, ast.Name)
                                and key(expr.func.value) in db_connections
                            )
                            or is_connect_expr(expr.func.value)
                        )
                    )

                def is_static_sql_expr(expr):
                    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
                        return True
                    if isinstance(expr, ast.Name):
                        return (
                            key(expr) in static_strings
                            and key(expr) not in non_static
                            and key(expr) not in tainted
                        )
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

                call_argument_work = 0
                def bind_arguments(call, function):
                    nonlocal call_argument_work
                    call_argument_work += 1
                    if call_argument_work > 8192:
                        diagnostic("python_call_argument_limit", index)
                        return []
                    positional = [*function.args.posonlyargs, *function.args.args]
                    named = {arg.arg: arg for arg in [*positional, *function.args.kwonlyargs]}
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
                    bound = [(formal, actual) for formal, actual in zip(positional, arguments)]
                    bound.extend((named[entry.arg], entry.value) for entry in call.keywords if entry.arg in named)
                    unknown_arguments.extend(entry.value for entry in call.keywords if entry.arg is None)
                    if unknown_arguments:
                        possible_arguments = ast.Tuple(elts=unknown_arguments, ctx=ast.Load())
                        bound.extend((formal, possible_arguments) for formal in [*positional, *function.args.kwonlyargs, function.args.vararg, function.args.kwarg] if formal is not None)
                    else:
                        supplied = {formal.arg for formal, _ in bound}
                        defaults = [*zip(positional[len(positional) - len(function.args.defaults):], function.args.defaults), *zip(function.args.kwonlyargs, function.args.kw_defaults)]
                        bound.extend((formal, default) for formal, default in defaults if default is not None and formal.arg not in supplied)
                    if function.args.vararg:
                        bound.extend((function.args.vararg, actual) for actual in arguments[len(positional):])
                    if function.args.kwarg:
                        bound.extend((function.args.kwarg, entry.value) for entry in call.keywords if entry.arg is not None and entry.arg not in named)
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
                        arguments = list(item.args) + [entry.value for entry in item.keywords]
                        influenced = any(external(argument) for argument in arguments)
                        if (
                            isinstance(item.func, ast.Attribute)
                            and item.func.attr in ("execute", "executemany", "executescript")
                            and (
                                (
                                    isinstance(item.func.value, ast.Name)
                                    and key(item.func.value) in (db_connections | db_cursors)
                                )
                                or is_cursor_expr(item.func.value)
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
                free_bindings = {}
                for owner, body in bodies.items():
                    if owner is not None:
                        free_bindings[owner] = {key(item) for item in body if isinstance(item, ast.Name) and owners[key(item)[0]] != owner}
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
                called_scopes = {function_scopes[id(function)] for item in nodes if isinstance(item, ast.Call) and isinstance(item.func, ast.Name) for function in functions.get(key(item.func), [])}
                inspect_calls(nodes, called_scopes)
                baseline = (dict(aliases), set(tainted), set(db_connections), set(db_cursors), set(static_strings), set(non_static))
                seen_contexts = set()

                def visit_calls(selected, depth=0):
                    nonlocal aliases, tainted, db_connections, db_cursors, static_strings, non_static
                    nonlocal call_argument_work
                    if depth >= 32:
                        diagnostic("python_call_argument_limit", index)
                        return
                    for call in selected:
                        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name):
                            continue
                        for function in functions.get(key(call.func), []):
                            if call_argument_work > 8192:
                                diagnostic("python_call_argument_limit", index)
                                return
                            facts = {}
                            for formal, actual in bind_arguments(call, function):
                                target = binding_key(formal.arg, formal)
                                fact = (external(actual), name_of(actual), is_connect_expr(actual), is_cursor_expr(actual), is_static_sql_expr(actual))
                                prior = facts.get(target)
                                facts[target] = fact if prior is None else (prior[0] or fact[0], prior[1] or fact[1], prior[2] or fact[2], prior[3] or fact[3], prior[4] and fact[4])
                            free = free_bindings.get(function_scopes[id(function)], set())
                            call_argument_work += len(free)
                            if call_argument_work > 8192:
                                diagnostic("python_call_argument_limit", index)
                                return
                            captured = {binding: (binding in tainted, aliases.get(binding, ""), binding in db_connections, binding in db_cursors, binding in static_strings, binding in non_static) for binding in free}
                            signature = (id(function), tuple(sorted(facts.items())), tuple(sorted(captured.items())))
                            if signature in seen_contexts:
                                continue
                            if len(seen_contexts) >= 128:
                                diagnostic("python_call_argument_limit", index)
                                return
                            seen_contexts.add(signature)
                            inspect_context(function, facts, captured, depth)

                def inspect_context(function, facts, captured, depth):
                    nonlocal aliases, tainted, db_connections, db_cursors, static_strings, non_static
                    saved = (aliases, tainted, db_connections, db_cursors, static_strings, non_static)
                    owner = function_scopes[id(function)]
                    local = lambda binding: owners[binding[0]] == owner
                    aliases = {binding: value for binding, value in baseline[0].items() if not local(binding)}
                    aliases.update((binding, value) for binding, value in lexical_aliases.items() if local(binding))
                    tainted = {binding for binding in baseline[1] if not local(binding)}
                    db_connections = {binding for binding in baseline[2] if not local(binding)}
                    db_cursors = {binding for binding in baseline[3] if not local(binding)}
                    static_strings = {binding for binding in baseline[4] if not local(binding)}
                    non_static = {binding for binding in baseline[5] if not local(binding)}
                    non_static.update(binding for binding in lexical_non_static if local(binding))
                    for binding, (influenced, alias, connection, cursor_type, static, dynamic) in captured.items():
                        if alias:
                            aliases[binding] = alias
                        else:
                            aliases.pop(binding, None)
                        for collection, present in [(tainted, influenced), (db_connections, connection), (db_cursors, cursor_type), (static_strings, static), (non_static, dynamic)]:
                            if present:
                                collection.add(binding)
                            else:
                                collection.discard(binding)
                    for target, (influenced, alias, connection, cursor_type, static) in facts.items():
                        if influenced:
                            tainted.add(target)
                        if alias:
                            aliases[target] = alias
                        if connection:
                            db_connections.add(target)
                        if cursor_type:
                            db_cursors.add(target)
                        if static and not influenced and target not in intrinsic_rebindings:
                            static_strings.add(target)
                            non_static.discard(target)
                        else:
                            static_strings.discard(target)
                            non_static.add(target)
                    body = bodies.get(owner, [])
                    settle(body, True)
                    inspect_calls(body)
                    visit_calls(body, depth + 1)
                    aliases, tainted, db_connections, db_cursors, static_strings, non_static = saved

                visit_calls(bodies.get(None, []))
                if call_argument_work > 8192:
                    diagnostic("python_call_argument_limit", index)
                aliases, tainted, db_connections, db_cursors, static_strings, non_static = baseline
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
