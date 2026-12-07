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


def inspect_python(tree, index, field, finding, diagnostic):
    """Bounded lexical may-flow, not a Python execution or call-context model.

    All syntactic alternatives join. Calls/returns only transfer possible origins
    and API references; they never establish constants or execution/reachability.
    No closure cells, generator resumption, decorators or class path interpreter.
    """
    nodes = list(ast.walk(tree))
    scopes = {0: {"parent": None, "kind": "module", "locals": set(), "globals": set(), "nonlocals": set()}}
    node_scopes = {}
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

    # Facts: general input influence, aliases, DB receiver, literal SQL, and
    # input attributable to SQL text. Unknown unpacking keeps general influence
    # without treating a mixed container's parameter as its SQL-text element.
    empty = (False, frozenset(), False, False, False)
    facts = {}
    values = {}
    functions = {}
    returns = {}
    assignments = []
    non_static = set()
    gaps = set()
    opaque_effect = False
    binding_work = 0
    inputs = {"_query", "query"} if field.get("inputProfile") == "model_tool" else {"_json", "_input", "_items", "_item", "items"}
    db_calls = {"sqlite3.connect", "psycopg2.connect", "psycopg.connect", "pymysql.connect", "MySQLdb.connect", "mysql.connector.connect", "pyodbc.connect", "duckdb.connect", "aiosqlite.connect", "asyncpg.connect", "sqlalchemy.create_engine"}
    # Keep the finite reviewed APIs independently of the arbitrary-alias budget.
    # Otherwise many local/opaque alternatives can hide a known sink or DB root.
    api_calls = db_calls | {
        "builtins.print", "builtins.open", "builtins.eval", "builtins.exec", "builtins.compile", "builtins.__import__",
        "contextlib.nullcontext", "os.system", "os.popen", "importlib.import_module",
        "urllib.request.urlopen", "urllib.request.urlretrieve", "pathlib.Path.read_text", "pathlib.Path.write_text",
    } | {"subprocess." + name for name in ("run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput")} | {
        module + "." + name for module in ("requests", "httpx") for name in ("request", "get", "post", "put", "patch", "delete", "head", "options")
    } | {"logging." + name for name in ("debug", "info", "warning", "warn", "error", "critical", "exception", "log")}
    retained_aliases = api_calls | {alias.rsplit(".", count)[0] for alias in api_calls for count in range(1, alias.count(".") + 1)}

    def gap(code):
        gaps.add(code)
        diagnostic(code, index)

    def merge(left, right):
        aliases = left[1] | right[1]
        arbitrary = aliases - retained_aliases
        if len(arbitrary) > 32:
            gap("python_alias_value_limit")
            aliases = (aliases & retained_aliases) | frozenset(sorted(arbitrary)[:32])
        return (left[0] or right[0], aliases, left[2] or right[2], left[3] and right[3], left[4] or right[4])

    def union(items):
        out = None
        for item in items:
            out = item if out is None else merge(out, item)
        return out or empty

    def put(binding, fact):
        if binding in non_static:
            fact = (*fact[:3], False, fact[4])
        prior = facts.get(binding)
        joined = fact if prior is None else merge(prior, fact)
        facts[binding] = joined
        return joined != prior

    def read(item):
        binding = key(item)
        fact = facts.get(binding, empty)
        if binding in non_static:
            fact = (*fact[:3], False, fact[4])
        # A class may read a module name on paths where its local is unbound.
        # Do not try to prove a particular class path or execution order.
        if scopes[binding[0]]["kind"] == "class":
            fact = merge(fact, facts.get((0, item.id), empty))
        return fact

    def pairs(target, value, assignment=False):
        pending = [(target, value)]
        while pending:
            left, right = pending.pop()
            if (isinstance(left, (ast.Tuple, ast.List)) and isinstance(right, (ast.Tuple, ast.List))
                    and len(left.elts) == len(right.elts)
                    and not any(isinstance(part, ast.Starred) for part in [*left.elts, *right.elts])):
                pending.extend(zip(left.elts, right.elts))
            else:
                if assignment and isinstance(left, (ast.Tuple, ast.List, ast.Starred)):
                    # Unknown positions cannot attribute a parameter to SQL text.
                    # Keep general source influence and a dynamic SQL candidate.
                    gap("python_call_effect_unresolved")
                    right = (right,)  # Internal marker, not an uploaded AST node.
                # Subscript/attribute targets do not bind the Names they read.
                pending_names = [left]
                while pending_names:
                    part = pending_names.pop()
                    if isinstance(part, ast.Name) and isinstance(part.ctx, ast.Store):
                        yield key(part), right
                    elif isinstance(part, (ast.Tuple, ast.List)):
                        pending_names.extend(part.elts)
                    elif isinstance(part, ast.Starred):
                        pending_names.append(part.value)

    for name in ("eval", "exec", "compile", "print", "open", "__import__"):
        put((0, name), (False, frozenset({"builtins." + name}), False, False, False))
    for name in inputs:
        put((0, name), (True, frozenset(), False, False, True))
        non_static.add((0, name))

    for item in nodes:
        scope = node_scopes[id(item)]
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            gap("python_function_flow_unresolved")
            child = node_scopes[id(item.args)]
            reference = "@function:" + str(child)
            functions[reference] = item
            returns[reference] = [item.body] if isinstance(item, ast.Lambda) else []
            if not isinstance(item, ast.Lambda):
                put(binding_key(item.name, item), (False, frozenset({reference}), False, False, False))
            for arg in [*item.args.posonlyargs, *item.args.args, *item.args.kwonlyargs, item.args.vararg, item.args.kwarg]:
                if arg:
                    non_static.add(binding_key(arg.arg, arg))
        if isinstance(item, ast.ClassDef):
            gap("python_class_flow_unresolved")
            non_static.add(binding_key(item.name, item))
        if isinstance(item, (ast.GeneratorExp, ast.Yield, ast.YieldFrom, ast.Await, ast.AsyncFunctionDef)):
            gap("python_deferred_flow_unresolved")
        if isinstance(item, (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.Match, ast.BoolOp, ast.ListComp, ast.SetComp, ast.DictComp)) or type(item).__name__ == "TryStar":
            gap("python_control_flow_unresolved")
        if isinstance(item, (ast.Import, ast.ImportFrom)):
            for entry in item.names:
                if entry.name == "*":
                    gap("python_wildcard_import_unresolved")
                    continue
                binding = binding_key(entry.asname or (entry.name.split(".")[0] if isinstance(item, ast.Import) else entry.name), item)
                non_static.add(binding)
                if isinstance(item, ast.Import):
                    alias = entry.name if entry.asname else entry.name.split(".")[0]
                elif item.level or not item.module:
                    gap("python_relative_import_binding_unresolved")
                    continue
                else:
                    alias = item.module + "." + entry.name
                put(binding, (False, frozenset({alias}), False, False, False))
        elif isinstance(item, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and item.value is not None:
            for target in item.targets if isinstance(item, ast.Assign) else [item.target]:
                assignments.extend(pairs(target, item.value, assignment=True))
        elif isinstance(item, ast.AugAssign):
            for binding, value in pairs(item.target, item.value):
                non_static.add(binding)
                assignments.append((binding, value))
        elif isinstance(item, (ast.For, ast.AsyncFor, ast.comprehension)):
            for binding, value in pairs(item.target, item.iter):
                non_static.add(binding)
                assignments.append((binding, value))
        elif isinstance(item, (ast.With, ast.AsyncWith)):
            for entry in item.items:
                if entry.optional_vars:
                    for binding, value in pairs(entry.optional_vars, entry.context_expr):
                        non_static.add(binding)
                        assignments.append((binding, value))
        elif isinstance(item, ast.ExceptHandler) and item.name:
            non_static.add(binding_key(item.name, item))
        elif isinstance(item, ast.Match):
            for case in item.cases:
                for capture in ast.walk(case.pattern):
                    name = capture.name if isinstance(capture, (ast.MatchAs, ast.MatchStar)) else capture.rest if isinstance(capture, ast.MatchMapping) else None
                    if name:
                        binding = binding_key(name, capture)
                        non_static.add(binding)
                        assignments.append((binding, item.subject))
        elif isinstance(item, ast.Delete):
            gap("python_control_flow_unresolved")
            for target in item.targets:
                for part in ast.walk(target):
                    if isinstance(part, ast.Name) and isinstance(part.ctx, ast.Del):
                        non_static.add(key(part))

    for item in nodes:
        if isinstance(item, ast.Return) and item.value is not None:
            reference = "@function:" + str(node_scopes[id(item)])
            if reference in returns:
                returns[reference].append(item.value)
    assigned = set()
    for binding, _ in assignments:
        if binding in assigned:
            gap("python_control_flow_unresolved")
        assigned.add(binding)

    def value(item):
        if isinstance(item, tuple):
            return (*value(item[0])[:3], False, False)
        if isinstance(item, ast.Name):
            return read(item)
        return values.get(id(item), empty)

    def known_call(alias):
        return alias in functions or alias in api_calls - {
            "builtins.eval", "builtins.exec", "builtins.__import__", "importlib.import_module",
        }

    def evaluate():
        nonlocal opaque_effect
        opaque_effect = False
        return_facts = {ref: union(value(expr) for expr in expressions) for ref, expressions in returns.items()}
        # ast.walk is breadth first; reversing it visits every child first.
        for item in reversed(nodes):
            children = union(value(part) for part in ast.iter_child_nodes(item))
            fact = (children[0], frozenset(), False, False, children[4])
            if isinstance(item, ast.Name):
                fact = read(item)
            elif isinstance(item, ast.Constant):
                fact = (False, frozenset(), False, isinstance(item.value, str), False)
            elif isinstance(item, ast.Attribute):
                base = value(item.value)
                fact = (base[0], frozenset(a + "." + item.attr for a in base[1] if not a.startswith("@") and len(a) + len(item.attr) < 512), False, False, base[4])
            elif isinstance(item, ast.Lambda):
                fact = (False, frozenset({"@function:" + str(node_scopes[id(item.args)])}), False, False, False)
            elif isinstance(item, (ast.IfExp, ast.NamedExpr)):
                fact = union(value(part) for part in ([item.body, item.orelse] if isinstance(item, ast.IfExp) else [item.value]))
            elif isinstance(item, (ast.Starred, ast.Await)):
                base = value(item.value)
                fact = (*base[:3], False, base[4])
            elif isinstance(item, ast.BinOp) and isinstance(item.op, ast.Add):
                fact = (children[0], frozenset(), False, value(item.left)[3] and value(item.right)[3], children[4])
            elif isinstance(item, (ast.Tuple, ast.List, ast.Set, ast.Dict)):
                fact = (children[0], children[1], children[2], False, children[4])
            elif isinstance(item, ast.Call):
                callee = value(item.func)
                arguments = union(value(arg) for arg in [*item.args, *(kw.value for kw in item.keywords)])
                is_db = bool(callee[1] & db_calls) or isinstance(item.func, ast.Attribute) and item.func.attr in ("connect", "cursor") and value(item.func.value)[2]
                possible_returns = union(return_facts.get(ref, empty) for ref in callee[1])
                # Unknown calls cannot prove a sanitizer, constant or loss of a
                # known input/API passed to them. This is a possible-flow fact.
                fact = (arguments[0] or possible_returns[0], possible_returns[1], bool(is_db or possible_returns[2]), False, arguments[4] or possible_returns[4])
                enter = item.args[0] if item.args else next((kw.value for kw in item.keywords if kw.arg == "enter_result"), None)
                if callee[1] == frozenset({"contextlib.nullcontext"}) and enter is not None:
                    entered = value(enter)
                    fact = (*entered[:3], False, entered[4])
                elif not is_db and (not callee[1] or any(not known_call(alias) for alias in callee[1])) and not (isinstance(item.func, ast.Attribute) and value(item.func.value)[2] and item.func.attr in ("execute", "executemany", "executescript", "commit", "rollback", "close")):
                    opaque_effect = True
            values[id(item)] = fact

    def bind_calls():
        nonlocal binding_work
        changed = False
        for item in nodes:
            if not isinstance(item, ast.Call):
                continue
            for reference in value(item.func)[1]:
                function = functions.get(reference)
                if function is None:
                    continue
                args = [*function.args.posonlyargs, *function.args.args]
                binding_work += len(item.args) + len(item.keywords) + len(args) + len(function.args.kwonlyargs) + len(function.args.defaults) + len(function.args.kw_defaults) + 1
                if binding_work > 8192:
                    gap("python_call_argument_limit")
                    return changed
                keyword_targets = {arg.arg: arg for arg in [*function.args.args, *function.args.kwonlyargs]}
                # Join possible arguments once per lexical function. Deliberately
                # no call-specific constants, capture instances or effect replay.
                positional = []
                pending_args = list(reversed(item.args))
                while pending_args:
                    binding_work += 1
                    if binding_work > 8192:
                        gap("python_call_argument_limit")
                        return changed
                    expr = pending_args.pop()
                    if isinstance(expr, ast.Starred) and isinstance(expr.value, (ast.Tuple, ast.List)):
                        pending_args.extend(reversed(expr.value.elts))
                    else:
                        positional.append(expr)
                first_unknown = next((i for i, arg in enumerate(positional) if isinstance(arg, ast.Starred)), len(positional))
                for arg, expr in zip(args, positional[:first_unknown]):
                    changed |= put(binding_key(arg.arg, arg), value(expr))
                for keyword in item.keywords:
                    arg = keyword_targets.get(keyword.arg)
                    if arg is not None:
                        changed |= put(binding_key(arg.arg, arg), value(keyword.value))
                if function.args.vararg:
                    arg = function.args.vararg
                    changed |= put(binding_key(arg.arg, arg), union(value(expr) for expr in positional[len(args):]))
                if function.args.kwarg:
                    arg = function.args.kwarg
                    changed |= put(binding_key(arg.arg, arg), union(value(kw.value) for kw in item.keywords if kw.arg not in keyword_targets))
                uncertain_positional = [value(arg) for arg in positional[first_unknown:]]
                uncertain_keywords = [value(kw.value) for kw in item.keywords if kw.arg is None]
                if uncertain_positional or uncertain_keywords:
                    gap("python_call_effect_unresolved")
                if uncertain_positional:
                    possible = union(uncertain_positional)
                    for arg in args[first_unknown:]:
                        changed |= put(binding_key(arg.arg, arg), possible)
                    if function.args.vararg:
                        arg = function.args.vararg
                        changed |= put(binding_key(arg.arg, arg), possible)
                if uncertain_keywords:
                    possible = union(uncertain_keywords)
                    filled = {arg.arg for arg in args[:first_unknown]} | {kw.arg for kw in item.keywords if kw.arg is not None}
                    for name, arg in keyword_targets.items():
                        if name not in filled:
                            changed |= put(binding_key(arg.arg, arg), possible)
                for arg, expr in [*zip(args[-len(function.args.defaults):], function.args.defaults), *zip(function.args.kwonlyargs, function.args.kw_defaults)]:
                    if expr is not None:
                        changed |= put(binding_key(arg.arg, arg), value(expr))
        return changed

    for _ in range(8):
        evaluate()
        changed = False
        for binding, expr in assignments:
            changed |= put(binding, value(expr))
        changed |= bind_calls()
        # A constant is a separate must-fact: every lexical write must be a
        # literal string. Do not freeze an initially unresolved alias as unsafe
        # before its earlier literal assignment has reached the fixed point.
        writes = {}
        for binding, expr in assignments:
            writes[binding] = writes.get(binding, True) and value(expr)[3]
        for binding, static in writes.items():
            prior = facts[binding]
            fact = (*prior[:3], static and binding not in non_static and not prior[0], prior[4])
            changed |= prior != fact
            facts[binding] = fact
        if not changed:
            break
    else:
        gap("python_alias_analysis_limit")
        non_static.update(facts)
    evaluate()
    if opaque_effect or "python_wildcard_import_unresolved" in gaps or any(isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and item.decorator_list for item in nodes):
        gap("python_call_effect_unresolved")
        # Opaque effects can overwrite a previously constant binding. A
        # literal SQL argument is still a literal; names need a new proof.
        non_static.update(facts)
        evaluate()

    # Preserve source-level provenance even when a supported sink cannot be
    # connected through an unsupported factory/decorator/opaque call.
    for item in nodes:
        if not isinstance(item, ast.Call):
            continue
        calls = value(item.func)[1]
        arguments = [*item.args, *(kw.value for kw in item.keywords)]
        influenced = any(value(arg)[0] for arg in arguments)
        if isinstance(item.func, ast.Attribute) and item.func.attr in ("execute", "executemany", "executescript") and value(item.func.value)[2]:
            finding(index, "python_sql_execution_call", line=item.lineno)
            pending = list(reversed(item.args))
            sql = None
            unresolved_unpacking = False
            while pending:
                arg = pending.pop()
                if isinstance(arg, ast.Starred) and isinstance(arg.value, (ast.Tuple, ast.List)):
                    pending.extend(reversed(arg.value.elts))
                elif isinstance(arg, ast.Starred):
                    unresolved_unpacking = True
                    break
                else:
                    sql = arg
                    break
            if sql is None:
                sql = next((kw.value for kw in item.keywords if kw.arg in ("sql", "query", "operation")), None)
            if unresolved_unpacking:
                gap("python_call_effect_unresolved")
                finding(index, "python_dynamic_sql_call", line=item.lineno)
            elif sql is not None and not value(sql)[3]:
                finding(index, "python_external_input_sql_call" if value(sql)[4] else "python_dynamic_sql_call", line=item.lineno)
            elif sql is None and any(kw.arg is None for kw in item.keywords):
                finding(index, "python_dynamic_sql_call", line=item.lineno)
        for call in calls:
            if call in ("os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput") or (call.startswith("subprocess.") and call.rsplit(".", 1)[1] in ("run", "Popen", "call", "check_call", "check_output")):
                shell = call in ("os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput") or any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in item.keywords)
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
            elif call in ("builtins.__import__", "importlib.import_module"):
                gap("python_dynamic_import_unresolved")

    if gaps and any(isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load) and key(item) == (0, item.id) and item.id in inputs for item in nodes):
        finding(index, "python_external_input_reference", line=None)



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
        marker = {"fieldIndex": None, "code": "native_input_scope_limit"}
        if marker not in result["diagnostics"]:
            result["diagnostics"][-1] = marker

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
                            if result["findings"][position]["code"] in ("python_sql_execution_call", "python_external_input_reference")), None) if mode == "python" and code not in ("python_sql_execution_call", "python_external_input_reference") else None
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
                inspect_python(tree, index, field, finding, diagnostic)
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
