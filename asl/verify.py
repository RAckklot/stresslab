"""Independent repair verification.

For a candidate repair of an app with known findings:
  1. functional check: every write endpoint that worked single-user before still works
  2. targeted replay: each counterexample is replayed many times (races are probabilistic)
  3. full re-exploration with the same rules: catches regressions and the same bug via another path
Verdict per finding: FIXED / NOT_FIXED. Overall: BROKE_FUNCTIONALITY > NOT_FIXED > FIXED_WITH_REGRESSION > FIXED.
Zero hits in n replays bounds the residual reproduction probability below 3/n (95%, rule of three).
"""
import json
import os
import time

from . import discover as D, explore as E, rules as R
from .net import Req, send
from .sandbox import Sandbox


def _load(run_dir):
    with open(os.path.join(run_dir, "results.json")) as f:
        return json.load(f)


def _replay_sequential(ex, f):
    ex.sb.reset()
    snaps = R.snapshots(ex.sb, ex.rules)
    fam = f["family"]
    if fam.startswith("authz:"):
        tr = f["trial"]
        op = ex.op_index.get(fam.split(":", 1)[1])
        rule = ex.rule_by_id.get(f["rule"])
        if not op or not rule:
            return None
        before = len(ex.findings)
        ex.findings.pop((rule["id"], fam), None)
        if rule["kind"] == "role_required":
            ex._role_probe(rule)
        else:
            col = rule.get("owner_col") or rule.get("tenant_col")
            ex._probe(rule, op, rule["table"], col, tr.get("victim", 0), tr.get("attacker"))
        hit = (rule["id"], fam) in ex.findings
        ex.findings.pop((rule["id"], fam), None)
        return 1 if hit else 0
    for e in f["trial"]["record"]:
        rq = Req.from_dict(e["req"])
        send(ex.sb.base_url, rq)
    viol = R.evaluate(ex.sb, ex.rules, snaps)
    return 1 if any(v["rule"] == f["rule"] and not v.get("check_error") for v in viol) else 0


def replay_one(ex, f, attempts):
    if f["family"] == "liveness":
        return None, 0
    if f["trial"].get("sequential"):
        hits = 0
        n = min(attempts, 5)
        for _ in range(n):
            h = _replay_sequential(ex, f)
            if h is None:
                return None, 0
            hits += h
        return hits, n
    burst = f.get("minimal_burst") or f["trial"]["burst"]
    saved = dict(ex.findings)
    hits = ex.reproduce(f, [tuple(x) for x in burst], attempts=attempts)
    ex.findings = saved
    return hits, attempts


def verify(run_dir, candidate, replays=60, budget=180, out=None, log=print, instances=2):
    orig = _load(run_dir)
    out = out or os.path.join(run_dir, "verify_" + os.path.basename(os.path.abspath(candidate)))
    os.makedirs(out, exist_ok=True)
    spec = {"rules": [r for r in orig["rules"] if r["id"] != "LIVENESS"]}
    model = D.discover(candidate)
    t0 = time.time()
    sb = Sandbox(candidate, os.path.join(out, "sandbox"), log=log, instances=instances)
    sb.start()
    try:
        ex = E.Explorer(sb, model, spec, budget_s=budget + replays * 3, seed=orig.get("seed", 1) + 101, log=log)
        ex.learn()
        lost = [k for k in orig.get("recipes", {}) if k not in ex.recipes]
        per = []
        for f in orig["findings"]:
            hits, n = replay_one(ex, f, replays)
            per.append({"finding": f["id"], "rule": f["rule"], "family": f["family"], "replay_hits": hits, "replays": n})
        ex.findings = {}
        ex.deadline = time.time() + budget
        full = ex.run()
    finally:
        sb.stop()
    G = E.Explorer.group
    refound = {(x["rule"], G(x["family"])) for x in full["findings"] if x["status"] == "confirmed"}
    refound_rules = {k[0] for k in refound}
    orig_rules = {(f["rule"], G(f["family"])) for f in orig["findings"] if f["status"] == "confirmed"}
    for p in per:
        k = (p["rule"], G(p["family"]))
        p["refound_in_full_run"] = k in refound or (not p["family"].startswith("authz:") and p["rule"] in refound_rules)
        p["verdict"] = "NOT_FIXED" if (p["replay_hits"] or p["refound_in_full_run"]) else "FIXED"
        if p["replay_hits"] == 0 and p["replays"]:
            p["residual_rate_upper95"] = round(min(1.0, 3.0 / p["replays"]), 3)
    new = sorted(f"{a} via {b}" for a, b in refound - orig_rules
                 if not (not b.startswith("authz:") and a in {x[0] for x in orig_rules}))
    if ex.app_down or full.get("app_down_events"):
        overall = "INCONCLUSIVE"
    elif lost:
        overall = "BROKE_FUNCTIONALITY"
    elif any(p["verdict"] == "NOT_FIXED" for p in per if p["family"] != "liveness"):
        overall = "NOT_FIXED"
    elif new:
        overall = "FIXED_WITH_REGRESSION"
    else:
        overall = "FIXED"
    v = {"summary": {"verdict": overall, "lost_endpoints": lost, "new_violations": new, "per_finding": per, "app_down_events": ex.app_down,
                     "wall_s": round(time.time() - t0, 1)}, "full_run": full}
    with open(os.path.join(out, "verify.json"), "w") as fh:
        json.dump(v, fh, indent=1, default=str)
    return v


def replay_finding(run_dir, fid, attempts=10):
    orig = _load(run_dir)
    f = next(x for x in orig["findings"] if x["id"] == fid)
    spec = {"rules": orig["rules"]}
    model = D.discover(orig["app_dir"])
    sb = Sandbox(orig["app_dir"], os.path.join(run_dir, "replay_sandbox"))
    sb.start()
    try:
        ex = E.Explorer(sb, model, spec, budget_s=attempts * 20)
        ex.recipes = orig.get("recipes", {})
        hits, n = replay_one(ex, f, attempts)
    finally:
        sb.stop()
    return {"finding": fid, "hits": hits, "attempts": n}
