"""Baselines run against exactly the same app, profile operations and sandbox.

  python -m bench.baselines schemathesis PROFILE OUT
  python -m bench.baselines locust PROFILE OUT          (load test; then the same rule oracle as an ablation)
  python -m bench.baselines sequential PROFILE OUT      (Playwright APIRequestContext, ASL attacks one at a time)
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from asl.cli import cmd_openapi  # noqa: E402
from asl.oracle import check_rules, health  # noqa: E402
from asl.profile import Profile  # noqa: E402
from asl.search import Engine, generate, mutating_ops  # noqa: E402
from asl.world import World, jpath, redact  # noqa: E402


def _engine(p, tag):
    eng = Engine(p, tag=tag)
    w = eng._world()
    return eng, w


# ---------------- Schemathesis ----------------
def run_schemathesis(profile, out, max_examples=50, seconds=240):
    p = Profile(profile)
    os.makedirs(out, exist_ok=True)

    class A:  # reuse the ASL exporter so Schemathesis gets the same operation knowledge
        pass
    a = A(); a.profile = profile; a.out = os.path.join(out, "openapi.json")
    cmd_openapi(a)
    eng, w = _engine(p, "_st")
    t0 = time.time()
    try:
        tok = w.ctx["actors"][p.users()[0]]["token"]
        cmd = ["schemathesis", "run", a.out, "--url", eng.sb.base_urls[0],
               "-H", f"Authorization: Bearer {tok}", "--checks", "not_a_server_error",
               "--max-examples", str(max_examples), "--no-color"]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=seconds)
            text = r.stdout + r.stderr
        except subprocess.TimeoutExpired as e:
            text = (e.stdout or b"").decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
            text += "\n[timeout]"
        # Schemathesis' own verdicts
        failures = re.findall(r"_{3,}\s*(GET|POST|PUT|PATCH|DELETE)\s+(\S+)\s*_{3,}", text)
        server_errors = len(re.findall(r"Server error", text))
        summary_errors = re.findall(r"🚫 ([^:\n]+): (\d+)", text.split("SUMMARY")[-1])
        summary_failures = re.findall(r"❌ ([^:\n]+): (\d+)", text.split("SUMMARY")[-1])
        after = check_rules(eng.sb, p)  # ablation only: what the ASL oracle sees afterwards
    finally:
        eng.close()
    res = {"tool": "schemathesis", "seconds": round(time.time() - t0, 1),
           "failing_operations": sorted({f"{m} {pth}" for m, pth in failures}),
           "server_error_mentions": server_errors,
           "summary_errors": summary_errors, "summary_failures": summary_failures, "app_alive_after": None,
           "asl_oracle_after": [v["rule"] for v in after], "tail": text[-3000:]}
    json.dump(res, open(os.path.join(out, "schemathesis.json"), "w"), indent=1)
    return res


# ---------------- Locust load test ----------------
LOCUSTFILE = r'''
import json, os, random, re
from locust import HttpUser, task, constant
PLAN = json.load(open(os.environ["ASL_PLAN"]))
ACT = iter(PLAN["actors"] * 100)
PH = re.compile(r"\{([\w.]+)\}")

def sub(v, ctx):
    if isinstance(v, str):
        m = PH.fullmatch(v)
        if m:
            return ctx.get(m.group(1), v)
        return PH.sub(lambda mm: str(ctx.get(mm.group(1), mm.group(0))), v)
    if isinstance(v, dict):
        return {k: sub(x, ctx) for k, x in v.items()}
    if isinstance(v, list):
        return [sub(x, ctx) for x in v]
    return v

def jp(d, p):
    for part in p.split("."):
        d = d[int(part)] if isinstance(d, list) else d[part]
    return d

class U(HttpUser):
    wait_time = constant(0)
    def on_start(self):
        a = next(ACT)
        self.tok = a["token"]; self.ctx = dict(PLAN["globals"]); self.ctx.update(a["ctx"])
    @task
    def flow(self):
        for st in random.choice(PLAN["flows"]):
            path = sub(st["path"], self.ctx)
            if "{" in path:
                return
            with self.client.request(st["method"], path, json=sub(st.get("body"), self.ctx),
                                     headers={"authorization": "Bearer " + self.tok},
                                     name=st["name"], catch_response=True) as r:
                if r.status_code >= 500:
                    r.failure(f"server error {r.status_code}")
                else:
                    r.success()
                try:
                    data = r.json()
                    for k, p in (st.get("save") or {}).items():
                        self.ctx[k] = jp(data, p)
                except Exception:
                    pass
'''


def run_locust(profile, out, seconds=30, users=8):
    p = Profile(profile)
    os.makedirs(out, exist_ok=True)
    eng, w = _engine(p, "_lo")
    t0 = time.time()
    try:
        globals_ = {k: v for k, v in w.ctx.items() if k not in ("actors", "my") and not isinstance(v, dict)}
        actors = []
        for name in p.users()[:users]:
            a = w.ctx["actors"][name]
            actors.append({"token": a["token"], "ctx": {"actor.email": a["email"]}})
        flows = []
        for op in mutating_ops(p):
            o = p.operations[op]
            steps = []
            for s in o.get("pre", []):
                so = p.operations[s["op"]]
                if s.get("as") and s["as"] != "{target}":
                    steps = None
                    break
                steps.append({"name": s["op"], "method": so.get("method", "GET"), "path": so["path"],
                              "body": so.get("body"), "save": so.get("save")})
            if steps is None:
                continue
            steps.append({"name": op, "method": o.get("method", "GET"), "path": o["path"],
                          "body": o.get("body"), "save": o.get("save")})
            flows.append(steps)
        plan = os.path.join(out, "locust_plan.json")
        json.dump({"actors": actors, "globals": globals_, "flows": flows}, open(plan, "w"), default=str)
        lf = os.path.join(out, "locustfile.py")
        open(lf, "w").write(LOCUSTFILE)
        env = dict(os.environ, ASL_PLAN=plan)
        r = subprocess.run(["locust", "-f", lf, "--headless", "-u", str(users), "-r", str(users),
                            "-t", f"{seconds}s", "-H", eng.sb.base_urls[0], "--csv", os.path.join(out, "locust"),
                            "--only-summary"], capture_output=True, text=True, env=env, timeout=seconds + 60)
        stats = open(os.path.join(out, "locust_stats.csv")).read()
        fails = open(os.path.join(out, "locust_failures.csv")).read() if os.path.exists(
            os.path.join(out, "locust_failures.csv")) else ""
        time.sleep(0.5)
        after = check_rules(eng.sb, p)  # ablation: random load + ASL rule oracle
        alive = eng.sb.alive()
    finally:
        eng.close()
    n_fail_lines = max(0, len([l for l in fails.splitlines() if l.strip()]) - 1)
    res = {"tool": "locust", "seconds": round(time.time() - t0, 1), "flows": len(flows),
           "failure_kinds": n_fail_lines, "failures_csv": fails[-1500:], "stats_tail": stats[-1200:],
           "app_alive": alive, "asl_oracle_after": [{"rule": v["rule"], "evidence": v.get("evidence")} for v in after]}
    json.dump(res, open(os.path.join(out, "locust.json"), "w"), indent=1, default=str)
    return res


# ---------------- Playwright sequential suite ----------------
class SeqWorld(World):
    """Same operations, but every request is made one at a time through Playwright."""
    pw = None
    ctx_req = None

    def _req(self, method, url, body, actor, query=None):
        from playwright.sync_api import Error as PWError
        try:
            r = self.ctx_req.fetch(url, method=method, data=body if body is not None else None,
                                   headers=self._headers(actor), params=query, timeout=self.timeout * 1000)
            return r.status, r.text()
        except PWError as e:
            return (-1 if "Timeout" in str(e) else -2), str(e)[:100]

    def call(self, name, spec, actor, overlay_actor=None, extra=None, tag="", instance=None):
        self._budget()
        method, path, body, query = self.build(spec, actor, overlay_actor, extra)
        t0 = time.time()
        who = actor or (extra or {}).get("actor", {}).get("name")
        status, text = self._req(method, self._url(path, instance, who), body, actor, query)
        self._record(actor, name, method, path, body, status, text, t0, time.time(), tag)
        try:
            data = json.loads(text)
        except Exception:
            data = None
        if 200 <= status < 300 and data is not None:
            self._save(spec, actor, data)
        return status, data

    def burst(self, calls, tag="burst"):
        out = []
        for (n, s, a, o, e) in calls:
            st, data = self.call(n, s, a, o, e, tag=tag)
            out.append((n, a, st, data))
        return out


def run_sequential(profile, out, max_seconds=900):
    from playwright.sync_api import sync_playwright
    import asl.search as S
    p = Profile(profile)
    os.makedirs(out, exist_ok=True)
    with sync_playwright() as pw:
        SeqWorld.ctx_req = pw.request.new_context()
        S.World = SeqWorld  # the engine builds worlds from this name
        eng = Engine(p, tag="_seq", log=lambda m: None)
        t0 = time.time()
        try:
            res = eng.search(generate(p), max_seconds=max_seconds, shrink=False, repro_tries=3)
        finally:
            eng.close()
            S.World = World
        res["tool"] = "playwright_sequential"
        res["wall_seconds"] = round(time.time() - t0, 1)
    for f in res["findings"]:
        f.pop("trace", None)
    json.dump(res, open(os.path.join(out, "sequential.json"), "w"), indent=1, default=str)
    return res


if __name__ == "__main__":
    kind, profile, out = sys.argv[1:4]
    fn = {"schemathesis": run_schemathesis, "locust": run_locust, "sequential": run_sequential}[kind]
    r = fn(profile, out)
    summary = {k: v for k, v in r.items() if k not in ("tail", "failures_csv", "stats_tail", "executed")}
    if "findings" in summary:
        summary["findings"] = [(f["rule"], f["attack"]["family"], f["attack"].get("op") or f["attack"].get("ops"),
                                f["reproduction_rate"]) for f in summary["findings"]]
    print(json.dumps(summary, default=str)[:1500])
