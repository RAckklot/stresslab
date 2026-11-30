"""Baseline: a conventional workflow: spec-based fuzzing (Schemathesis) + a load test (Locust),
against 2 app instances on one database. Findings are 5xx / transport failures grouped by endpoint.

  python3 bench/conventional.py <app_dir> <out_dir> [--name NAME]

Disclosed advantage: for apps without their own OpenAPI document, the spec is generated from the
ASL `init` profile (a conventional team would have to write one by hand).
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import httpx  # noqa: E402

from asl import init as INIT  # noqa: E402
from asl.cli import cmd_openapi  # noqa: E402
from asl.profile import Profile  # noqa: E402
from asl.sandbox import Sandbox  # noqa: E402
from asl.search import mutating_ops  # noqa: E402
from asl.world import World  # noqa: E402
from bench.baselines import LOCUSTFILE  # noqa: E402


def run(app_dir, out, name, st_seconds=300, lo_seconds=60, users=100):
    t0 = time.time()
    os.makedirs(out, exist_ok=True)
    prof_path = os.path.join(out, "profile.yaml")
    INIT.build(app_dir, prof_path, name=name, log=lambda *a: None)
    p = Profile(prof_path)
    sb = Sandbox(p, instances=2, tag=f"_conv_{os.getpid()}")
    sb.start_stub()
    findings, notes = [], {}
    try:
        sb.fresh()
        w = World(p, sb)
        w.setup()
        tok = w.ctx["actors"]["c1"]["token"]
        base = sb.base_urls[0]
        spec = os.path.join(out, "openapi.json")
        try:
            r = httpx.get(base + "/openapi.json", timeout=5)
            if r.status_code == 200 and "paths" in r.json():
                open(spec, "w").write(r.text)
                notes["spec"] = "served by the app"
            else:
                raise ValueError
        except Exception:
            class A:
                pass
            a = A(); a.profile = prof_path; a.out = spec
            cmd_openapi(a)
            notes["spec"] = "generated from the asl init profile (advantage, disclosed)"
        cmd = ["schemathesis", "run", spec, "--url", base, "-H", f"Authorization: Bearer {tok}",
               "--checks", "not_a_server_error", "--max-examples", "50", "--no-color"]
        try:
            rr = subprocess.run(cmd, capture_output=True, text=True, timeout=st_seconds)
            text = rr.stdout + rr.stderr
        except subprocess.TimeoutExpired as e:
            text = (e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")) + "\n[timeout]"
        open(os.path.join(out, "schemathesis.txt"), "w").write(text)
        # each failure block starts with "___ METHOD /path ___"; keep those mentioning a server error
        blocks = re.split(r"\n_{3,}\s*(?=(?:GET|POST|PUT|PATCH|DELETE)\s)", text)
        for b in blocks:
            m = re.match(r"(GET|POST|PUT|PATCH|DELETE)\s+(\S+)", b)
            if m and re.search(r"Server error|500 Internal|Connection|Response timed out", b):
                curl = re.search(r"(curl -X [^\n]+)", b)
                findings.append({"tool": "schemathesis", "endpoint": f"{m.group(1)} {m.group(2)}",
                                 "kind": "5xx", "repro": curl.group(1)[:400] if curl else None,
                                 "excerpt": b[:600]})
        # load test on instance 0 (a load balancer URL in a real setup)
        sb.fresh()
        w = World(p, sb)
        w.setup()
        globals_ = {k: v for k, v in w.ctx.items() if k not in ("actors", "my") and not isinstance(v, dict)}
        actors = [{"token": w.ctx["actors"][n]["token"], "ctx": {"actor.email": w.ctx["actors"][n]["email"]}}
                  for n in p.users()]
        flows = []
        for op in mutating_ops(p) + [n for n, s in p.operations.items() if s.get("method") == "GET" and not s.get("skip")]:
            o = p.operations[op]
            if o.get("skip"):
                continue
            steps = []
            for s in o.get("pre", []):
                so = p.operations[s["op"]]
                steps.append({"name": s["op"], "method": so.get("method", "GET"), "path": so["path"],
                              "body": so.get("body"), "save": so.get("save")})
            steps.append({"name": op, "method": o.get("method", "GET"), "path": o["path"], "body": o.get("body"),
                          "save": o.get("save")})
            flows.append(steps)
        plan = os.path.join(out, "locust_plan.json")
        json.dump({"actors": actors, "globals": globals_, "flows": flows}, open(plan, "w"), default=str)
        lf = os.path.join(out, "locustfile.py")
        open(lf, "w").write(LOCUSTFILE)
        env = dict(os.environ, ASL_PLAN=plan)
        subprocess.run(["locust", "-f", lf, "--headless", "-u", str(users), "-r", "20", "-t", f"{lo_seconds}s",
                        "-H", base, "--csv", os.path.join(out, "locust"), "--only-summary"],
                       capture_output=True, text=True, env=env, timeout=lo_seconds + 90)
        fpath = os.path.join(out, "locust_failures.csv")
        if os.path.exists(fpath):
            for line in open(fpath).read().splitlines()[1:]:
                parts = line.split(",", 3)
                if len(parts) >= 3:
                    findings.append({"tool": "locust", "endpoint": f"{parts[0]} {parts[1]}", "kind": "5xx-under-load",
                                     "excerpt": line[:300]})
        notes["alive_after_load"] = sb.alive()
        if not sb.alive():
            findings.append({"tool": "locust", "endpoint": "process", "kind": "crash-under-load"})
    finally:
        sb.close()
        sb.drop_db()
    rep = {"app": os.path.abspath(app_dir), "arm": "conventional", "seconds": round(time.time() - t0, 1),
           "llm_tokens": 0, "findings": findings, "notes": notes}
    json.dump(rep, open(os.path.join(out, "conventional.json"), "w"), indent=1, default=str)
    print(json.dumps({"app": app_dir, "seconds": rep["seconds"], "findings": len(findings)}))
    return rep


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("app_dir"); ap.add_argument("out"); ap.add_argument("--name", default=None)
    a = ap.parse_args()
    run(a.app_dir, a.out, a.name or "conv_" + os.path.basename(a.app_dir.rstrip("/")))
