# Extracts the actual trusted helper consolidation closure for deterministic
# simulated recognizer outputs. No model, workflow, or user code is executed.
import ast
import hashlib
import json
from pathlib import Path
import sys

source = Path(sys.argv[1]).read_text(encoding="utf-8")
module = ast.parse(source)
run = next(n for n in module.body if isinstance(n, ast.FunctionDef) and n.name == "run")
finding = next(n for n in run.body if isinstance(n, ast.FunctionDef) and n.name == "finding")
actual = ast.get_source_segment(source, finding)
assert actual

def evaluate(ops):
    result = {"findings": [], "diagnostics": []}
    namespace = {"result": result, "finding_chunks": [], "MAX_FINDINGS": 256, "diagnostic": lambda *args: None}
    exec(compile(actual, "trusted-native-finding", "exec"), namespace)
    for kwargs in ops:
        namespace["finding"](**kwargs)
    return result["findings"]

def meta(recognizer="A", role="data_value", disposition="candidate", scope="exact", score=0.5):
    return {"recognizerId": recognizer, "role": role, "disposition": disposition, "spanScope": scope, "score": score}

def hit(start, end, chunk, **kwargs):
    return {"index": kwargs.pop("index", 0), "code": kwargs.pop("code", "nlp_person_candidate"), "start": start, "end": end, "analysis": meta(**kwargs), "chunk_range": chunk}

base = (0, 100)
next_window = (80, 180)
cases = {
    "edge_fragment_replaced_by_full": ([hit(90, 100, base, score=0.9),hit(90, 105, next_window, score=0.6)], [(90,105,0.6)]),
    "interior_contained_distinct": ([hit(90,95,base),hit(90,100,next_window)], [(90,95,0.5),(90,100,0.5)]),
    "equal_cross_window_higher_score": ([hit(90,95,base,score=0.4),hit(90,95,next_window,score=0.8)], [(90,95,0.8)]),
    "full_then_edge_fragment": ([hit(80,100,base,score=0.6),hit(80,95,next_window,score=0.9)], [(80,100,0.6)]),
    "disjoint": ([hit(85,89,base),hit(90,96,next_window)], [(85,89,0.5),(90,96,0.5)]),
    "partial_overlap_not_contained": ([hit(85,95,base),hit(90,100,next_window)], [(85,95,0.5),(90,100,0.5)]),
    "different_recognizer": ([hit(90,100,base),hit(90,105,next_window,recognizer="B")], [(90,100,0.5),(90,105,0.5)]),
    "different_role": ([hit(90,100,base),hit(90,105,next_window,role="schema_key")], [(90,100,0.5),(90,105,0.5)]),
    "different_disposition": ([hit(90,100,base),hit(90,105,next_window,disposition="technical_context")], [(90,100,0.5),(90,105,0.5)]),
    "different_field": ([hit(90,100,base),hit(90,105,next_window,index=1)], [(90,100,0.5),(90,105,0.5)]),
    "different_code": ([hit(90,100,base),hit(90,105,next_window,code="nlp_location_candidate")], [(90,100,0.5),(90,105,0.5)]),
    "decoded_field_scope": ([hit(90,95,None,scope="field"),hit(90,100,None,scope="field")], [(90,95,0.5),(90,100,0.5)]),
    "same_window": ([hit(90,95,base),hit(90,100,base)], [(90,95,0.5),(90,100,0.5)]),
}
rows=[]
for name,(ops,expected) in cases.items():
    values=evaluate(ops)
    observed=[(x["start"],x["end"],x["analysis"]["score"]) for x in values]
    rows.append({"id":name,"passed":observed==expected,"count":len(values)})
output={"kind":"actual helper closure with simulated recognizer outputs, not real NLP","helperSha256":hashlib.sha256(source.encode()).hexdigest(),"cases":rows,"passed":all(x["passed"] for x in rows)}
Path(sys.argv[2]).open("x",encoding="utf-8").write(json.dumps(output,indent=2)+"\n")
print(json.dumps(output))
if not output["passed"]:raise SystemExit(1)
