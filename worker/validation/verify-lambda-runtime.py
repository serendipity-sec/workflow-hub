#!/usr/bin/env python3
"""Local real-RIC contract check. Requires an already built image; never pulls/deploys."""
import argparse
import hashlib
import http.server
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import threading
import time
import uuid

TOKEN = "synthetic-runtime-verification-only"
ARN = "arn:aws:sqs:ap-northeast-2:123456789012:synthetic-runtime-queue"

def digest(value):
    return hashlib.sha256(value).hexdigest()

def serve(directory):
    root = Path(directory)
    pending = queue.Queue()
    state = {"results": {}, "runtime": {}, "errors": [], "requests": []}
    tasks = {}
    lock = threading.RLock()
    def save():
        with lock:
            temporary = root / "state.tmp"
            temporary.write_text(json.dumps(state), encoding="utf-8")
            temporary.replace(root / "state.json")
    class Server(http.server.ThreadingHTTPServer):
        daemon_threads = True
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass
        def body(self):
            length = int(self.headers.get("Content-Length", "0"))
            if length > 7 * 1024 * 1024:
                raise ValueError("request limit")
            return self.rfile.read(length)
        def reply(self, status, body=b"{}", headers=None):
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", "application/json")
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)
        def do_GET(self):
            if self.path == "/health":
                return self.reply(200)
            if self.path == "/2018-06-01/runtime/invocation/next":
                request_id, event = pending.get()
                return self.reply(200, json.dumps(event).encode(), {
                    "Lambda-Runtime-Aws-Request-Id": request_id,
                    "Lambda-Runtime-Deadline-Ms": str(int(time.time() * 1000) + 240000),
                    "Lambda-Runtime-Invoked-Function-Arn": "arn:aws:lambda:ap-northeast-2:123456789012:function:synthetic-local",
                    "Lambda-Runtime-Trace-Id": "Root=1-00000000-000000000000000000000000",
                })
            return self.worker("GET")
        def do_POST(self):
            if self.path == "/control":
                data = json.loads(self.body())
                tasks[data["task"]["taskId"]] = data
                pending.put((data["requestId"], data["event"]))
                return self.reply(200)
            if self.path.startswith("/2018-06-01/runtime/invocation/"):
                parts = self.path.split("/")
                request_id, outcome = parts[-2:]
                payload = json.loads(self.body())
                with lock:
                    state["runtime"][request_id] = {"outcome": outcome, "body": payload}
                    save()
                return self.reply(202)
            if self.path == "/2018-06-01/runtime/init/error":
                with lock:
                    state["errors"].append("runtime_init_error")
                    save()
                return self.reply(202)
            return self.worker("POST")
        def do_PUT(self):
            return self.worker("PUT")
        def worker(self, method):
            if self.headers.get("Authorization") != "Bearer " + TOKEN:
                state["errors"].append("invalid_worker_auth")
                save()
                return self.reply(401)
            parts = self.path.split("/")
            if len(parts) < 9 or parts[1:4] != ["internal", "worker", "v1"]:
                return self.reply(404)
            task_id = parts[5]
            data = tasks.get(task_id)
            if data is None or parts[7] != data["task"]["attemptId"]:
                return self.reply(404)
            task = data["task"]
            state["requests"].append({"method": method, "path": self.path})
            expires = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 60))
            if self.path.endswith("/file"):
                body = bytes.fromhex(data["fileHex"])
                return self.reply(200, body, {"X-Input-Sha256": task["inputSha256"], "X-Lease-Expires-At": expires})
            if "/assessments/" in self.path:
                before = self.path.endswith("/before")
                scan_id = task["baseScanRunId"] if before else task["targetScanRunId"]
                assessment = state["results"][scan_id]["inspection"]["assessment"]
                return self.reply(200, json.dumps(assessment, separators=(",", ":")).encode(), {
                    "X-Input-Sha256": assessment["inputSha256"], "X-Scan-Run-Id": scan_id,
                    "X-Lease-Expires-At": expires})
            if self.path.endswith("/heartbeat"):
                return self.reply(200, json.dumps({"data": {"taskId": task_id, "attemptId": task["attemptId"], "leaseExpiresAt": expires}}).encode())
            if self.path.endswith("/result"):
                raw = self.body()
                if self.headers.get("Idempotency-Key") != digest(raw):
                    state["errors"].append("invalid_result_digest")
                    save()
                    return self.reply(400)
                payload = json.loads(raw)
                if payload["taskId"] != task_id or payload["attemptId"] != task["attemptId"]:
                    state["errors"].append("invalid_result_identity")
                    save()
                    return self.reply(409)
                with lock:
                    state["results"][task.get("scanRunId", task_id)] = payload
                    save()
                return self.reply(201)
            return self.reply(404)
    save()
    Server(("0.0.0.0", 8080), Handler).serve_forever()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="workflow-worker-lambda:static-20261203")
    parser.add_argument("--output", required=True)
    parser.add_argument("--subnet", default="10.231.71.0/28", help="Unused private Docker subnet for this isolated test network")
    parser.add_argument("--serve")
    args = parser.parse_args()
    if args.serve:
        serve(args.serve)
        return
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    nonce = uuid.uuid4().hex[:10]
    network, mock, worker = ("wh-runtime-" + nonce + suffix for suffix in ("-net", "-mock", "-worker"))
    (output / "state.json").unlink(missing_ok=True)
    script = output / "synthetic-runtime-server.py"
    shutil.copyfile(Path(__file__), script)
    def docker(*arguments, input_value=None, check=True, timeout=60):
        result = subprocess.run(["docker", *arguments], input=input_value, text=True,
                                capture_output=True, timeout=timeout)
        if check and result.returncode:
            raise RuntimeError("docker command failed: " + " ".join(arguments[:3]) + "\n" + result.stderr[-3000:])
        return (result.stdout + (result.stderr if arguments and arguments[0] == "logs" else "")).strip()
    def state():
        try:
            return json.loads((output / "state.json").read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            return {}
    def wait(predicate, seconds=240):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            snapshot = state()
            if snapshot.get("errors"):
                raise AssertionError(snapshot["errors"])
            if predicate(snapshot):
                return snapshot
            time.sleep(1)
        raise TimeoutError("local runtime verification deadline")
    def invoke(task, body=b"", wrong_queue=False):
        request_id = str(uuid.uuid4())
        record = {"messageId": str(uuid.uuid4()), "body": json.dumps(task),
                  "eventSource": "aws:sqs", "eventSourceARN": ARN + ("-wrong" if wrong_queue else ""),
                  "awsRegion": "ap-northeast-2", "attributes": {}, "messageAttributes": {}}
        data = {"requestId": request_id, "task": task, "fileHex": body.hex(), "event": {"Records": [record]}}
        code = "import sys,urllib.request;d=sys.stdin.buffer.read();r=urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8080/control',data=d,headers={'Content-Type':'application/json'}));assert r.status==200"
        docker("exec", "-i", mock, "/opt/nlp/bin/python", "-c", code, input_value=json.dumps(data))
        snapshot = wait(lambda s: request_id in s.get("runtime", {}))
        return snapshot["runtime"][request_id], snapshot
    def task(body, kind="security_scan"):
        result = {"contractVersion": "1.0.0", "taskKind": kind, "taskId": str(uuid.uuid4()),
                  "attemptId": str(uuid.uuid4()), "attemptNumber": 1, "maxAttempts": 3,
                  "enqueuedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        if kind == "security_scan":
            result.update(scanRunId=str(uuid.uuid4()), workflowVersionId=str(uuid.uuid4()),
                          inputSha256=digest(body), sizeBytes=len(body))
        return result
    def good_runtime(result):
        assert result["outcome"] == "response", result
        assert result["body"] == {"batchItemFailures": []}, result
    limits = {"readOnlyRoot": True, "tmpfsBytes": 67108864, "memoryBytes": 1073741824,
              "cpus": 1, "pids": 96, "uid": 65532, "capabilities": "ALL dropped", "network": "internal"}
    evidence = {"scope": "local-only real Lambda Runtime Interface Client with synthetic backend", "limits": limits}
    try:
        evidence["imageId"] = docker("image", "inspect", args.image, "--format", "{{.Id}}")
        docker("network", "create", "--internal", "--subnet", args.subnet, network)
        shared = ["--network", network, "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m,uid=65532,gid=65532", "--memory", "1g", "--cpus", "1", "--pids-limit", "96", "--user", "65532:65532", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
        docker("run", "-d", "--name", mock, *shared, "--mount", f"type=bind,source={output},target=/evidence", "--entrypoint", "/opt/nlp/bin/python", args.image, "/evidence/synthetic-runtime-server.py", "--output", "/evidence", "--serve", "/evidence")
        wait(lambda s: "results" in s, 30)
        ip = docker("inspect", mock, "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}")
        assert ip.startswith(("10.", "172.", "192.168.")), "internal Docker address must be private"
        docker("run", "-d", "--name", worker, *shared, "-e", "AWS_LAMBDA_RUNTIME_API=" + ip + ":8080", "-e", "WORKER_API_BASE_URL=http://" + ip + ":8080", "-e", "WORKER_ALLOW_PRIVATE_HTTP=true", "-e", "WORKER_API_TOKEN=" + TOKEN, "-e", "WORKER_SQS_QUEUE_ARN=" + ARN, args.image)
        workflow = {"nodes": [{"id": "synthetic-python", "name": "Synthetic Python", "type": "n8n-nodes-base.code", "typeVersion": 2, "position": [0, 0], "parameters": {"language": "python", "pythonCode": "value = 'synthetic'\nreturn [{'json': {'value': value}}]"}}], "connections": {}}
        raw = (json.dumps(workflow, separators=(",", ":")) + "\n").encode()
        scans = []
        for _ in range(2):
            current = task(raw)
            runtime, snapshot = invoke(current, raw)
            good_runtime(runtime)
            result = snapshot["results"][current["scanRunId"]]
            assert result["outcome"] == "completed", result.get("error")
            inspection = result["inspection"]
            assert inspection["inputSha256"] == digest(raw)
            assert inspection["llm"]["status"] == "unavailable"
            assert inspection["llm"]["code"] == "disabled"
            files = inspection["assessment"]["files"]
            assert files, "assessment must contain analyzed files"
            for item in files:
                tools = item["tools"]
                assert tools["gitleaks"]["status"] == "completed", tools["gitleaks"]
                modes = {mode["mode"]: mode for mode in tools["native"]["modes"]}
                assert set(modes) == {"nlp", "python"}, modes
                assert all(mode["status"] == "completed" for mode in modes.values()), modes
                assert modes["nlp"]["versions"]["presidio"] == "2.2.366"
                assert modes["python"]["versions"]["python"]
            scans.append((current, result))
        # Policy evaluation time is observational metadata, not analysis content.
        # Remove only this exact documented field; preserve every other output byte value.
        normalized = []
        for _, result in scans:
            inspection = json.loads(json.dumps(result["inspection"]))
            for item in inspection["assessment"]["files"]:
                item["policy"].pop("evaluatedAt", None)
            normalized.append(inspection)
        stable = [digest(json.dumps(inspection, sort_keys=True, separators=(",", ":")).encode()) for inspection in normalized]
        assert stable[0] == stable[1], "same-byte repeated scan changed inspection"
        mismatch = task(raw)
        mismatch["inputSha256"] = "0" * 64
        runtime, snapshot = invoke(mismatch, raw)
        good_runtime(runtime)
        mismatch_result = snapshot["results"][mismatch["scanRunId"]]
        assert mismatch_result["outcome"] == "failed" and mismatch_result["error"]["code"] == "hash_mismatch"
        assert "inspection" not in mismatch_result
        malformed = task(b'{"nodes":')
        runtime, snapshot = invoke(malformed, b'{"nodes":')
        good_runtime(runtime)
        malformed_result = snapshot["results"][malformed["scanRunId"]]
        assert malformed_result["outcome"] == "failed" and malformed_result["error"]["code"] == "invalid_json", malformed_result
        comparison = task(b"", "assessment_comparison")
        comparison.update(baseScanRunId=scans[0][0]["scanRunId"], targetScanRunId=scans[1][0]["scanRunId"], baseInputSha256=digest(raw), targetInputSha256=digest(raw))
        runtime, snapshot = invoke(comparison)
        good_runtime(runtime)
        compared = snapshot["results"][comparison["taskId"]]
        assert compared["outcome"] == "completed" and compared["comparison"]["basis"] == "same_input", compared
        before_requests = len(snapshot["requests"])
        runtime, snapshot = invoke(task(raw), raw, wrong_queue=True)
        assert runtime["outcome"] == "error", runtime
        assert len(snapshot["requests"]) == before_requests, "wrong queue reached worker backend"
        evidence.update(status="passed", assertions=["real RIC event loop", "two deterministic scans", "native Gitleaks/NLP/Python complete", "hash mismatch fails before analysis", "malformed JSON fails", "shared queue comparison", "wrong queue rejected", "Bearer and raw-body idempotency digest"], inputSha256=digest(raw), inspectionSha256=stable[0], parityExcludedFields=["/assessment/files/*/policy/evaluatedAt"], invocations=6, results=len(snapshot["results"]), backendRequests=len(snapshot["requests"]))
    except Exception as error:
        evidence.update(status="failed", failure=str(error))
        raise
    finally:
        for name in (worker, mock):
            logs = docker("logs", name, check=False)
            (output / ("worker.log" if name == worker else "mock.log")).write_text(logs, encoding="utf-8")
            docker("rm", "-f", name, check=False)
        docker("network", "rm", network, check=False)
        (output / "summary.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(evidence, indent=2))

if __name__ == "__main__":
    main()
