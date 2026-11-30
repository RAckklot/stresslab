"""AI Stress Lab command line.

  asl discover PROFILE            routes, dependencies, schema, proposed rules
  asl run PROFILE [--instances N] search for confirmed-rule violations
  asl repro FINDINGS --index I    replay one counterexample in fresh worlds
  asl verify-fix PROFILE --baseline FINDINGS   is the original defect gone? any regressions?
  asl openapi PROFILE             export the operation catalogue as OpenAPI (for other tools)
"""
import argparse
import json
import os
import sys
import time

from . import discover as disc
from .profile import Profile
from .report import write_pack
from .search import Engine, generate


def log(msg):
    print(msg, flush=True)


def cmd_discover(a):
    p = Profile(a.profile)
    out = disc.routes(p.app_dir)
    eng = Engine(p, tag="_disc")
    try:
        eng.sb.fresh()
        conn = eng.sb.ro_conn()
        sch = disc.schema(conn)
        conn.close()
    finally:
        eng.close()
    out["schema"] = {k: v for k, v in sch["tables"].items()}
    out["constraints"] = [list(x) for x in sch["checks"]]
    out["unique"] = [list(x) for x in sch["uniques"]]
    out["proposed_rules"] = disc.propose(sch)
    path = a.out or os.path.join("results", p.name, "discovery.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(out, f, indent=1, default=str)
    log(f"{len(out['routes'])} routes, {len(out['dependencies'])} dependencies, "
        f"{len(out['proposed_rules'])} proposed rules -> {path}")


def cmd_run(a):
    p = Profile(a.profile)
    p.set_vars(a.set)
    fams = a.families.split(",") if a.families else None
    attacks = generate(p, fams)
    log(f"[{p.name}] {len(attacks)} attacks, {a.instances} instance(s), profile {p.dump_hash()}")
    eng = Engine(p, instances=a.instances, log=log, tag=a.tag or "", serial=a.serial)
    t0 = time.time()
    try:
        res = eng.search(attacks, max_seconds=a.max_seconds, shrink=not a.no_shrink, repro_tries=a.repro)
    finally:
        eng.close()
    res["profile_hash"] = p.dump_hash()
    res["wall_seconds"] = round(time.time() - t0, 1)
    res["requests"] = eng.requests
    out = a.out or os.path.join("results", p.name, f"run_i{a.instances}")
    brief = write_pack(res, p, out)
    log(f"[{p.name}] {len(res['findings'])} findings in {res['wall_seconds']} s -> {brief}")


def cmd_init(a):
    from .init import build
    out = a.out or os.path.join("profiles_auto", os.path.basename(os.path.abspath(a.app_dir)) + ".yaml")
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    build(a.app_dir, out, name=a.name)


def cmd_scenario(a):
    from . import scenario as SC
    inst = [int(x) for x in a.instances.split(",")] if a.instances else None
    if a.action == "run":
        res = SC.run(a.profile, a.target, instances=inst, tries=a.tries, out_dir=a.out, sets=a.set)
    else:
        res = SC.verify_fix(a.profile, a.target, tries=a.tries or 20, instances=inst or (1, 2), out_dir=a.out)
    slim = {k: v for k, v in res.items() if k not in ("runs", "scenarios")}
    slim["runs"] = [{k: v for k, v in x.items() if k not in ("evidence", "serial_outcomes")}
                    for x in res.get("runs", res.get("scenarios", []))]
    print(json.dumps(slim if not a.json else res, indent=1, default=str))


def cmd_battery(a):
    from .battery import run, MODULES
    out = a.out or os.path.join(os.path.abspath(a.app_dir), ".asl", "battery")
    mods = [m.strip() for m in a.modules.split(",")] if a.modules else MODULES
    rep = run(a.app_dir, out, name=a.name, budget_s=a.budget_seconds, max_requests=a.max_requests, modules=mods,
              baseline=a.baseline, save_regressions=a.save_regressions)
    if a.fail_on_findings and rep["findings"]:
        sys.exit(1)


def cmd_console(a):
    from .console import main as cm
    print(cm(a.reports, a.out))


def cmd_agent_rules(a):
    print("""## Verification (AI Stress Lab)
Before you declare a backend ready, run the zero-token stress battery and fix or report every confirmed finding:
    asl battery . --out .asl/battery --fail-on-findings
- Findings are re-confirmed on a fresh database; treat them as real.
- After fixing, re-run with --baseline .asl/battery/battery.json to show what is fixed and that nothing regressed.
- The battery cannot check business rules or authorization logic: spend your own effort there.""")


def cmd_check(a):
    """Configuration check: set up the world and call each operation once (after its pre-steps)."""
    p = Profile(a.profile)
    eng = Engine(p, tag="_chk")
    ok = True
    try:
        from .world import World
        for op in p.operations:
            w = eng._world()
            actor = "admin" if p.operations[op].get("admin_only") else p.users()[0]
            good, note = eng._pre(w, op, actor, target=actor)
            if not good:
                log(f"  {op:22s} PRE FAILED  {note}"); ok = False; continue
            st, data = w.call(op, p.operations[op], actor, extra={"target": w.ctx["actors"][actor]})
            flag = "ok " if 200 <= st < 300 else "!! "
            ok &= 200 <= st < 300 or p.operations[op].get("expect_fail", False)
            log(f"  {flag}{op:20s} as {actor:6s} -> {st} {str(data)[:90]}")
    finally:
        eng.close()
    log("profile OK" if ok else "profile needs attention")


def cmd_repro(a):
    data = json.load(open(a.findings))
    f = data["findings"][a.index]
    p = Profile(a.profile)
    eng = Engine(p, instances=a.instances)
    try:
        rate = eng.reproduce(f.get("minimal_attack", f["attack"]), {f["rule"]}, tries=a.tries)
    finally:
        eng.close()
    log(json.dumps({"rule": f["rule"], "attack": f.get("minimal_attack"), "instances": a.instances,
                    "reproduction_rate": rate}))


def verify_fix(profile, baseline, tries=20, instances=(1, 2), full_search=True, log=log, max_seconds=900, sets=None, serial=True):
    base = json.load(open(baseline))
    p = Profile(profile)
    p.set_vars(sets)
    per = []
    for f in base["findings"]:
        atk = f.get("minimal_attack", f["attack"])
        rates = {}
        for n in instances:
            eng = Engine(p, instances=n, tag=f"_vf{n}", serial=serial)
            try:
                rates[n] = eng.reproduce(atk, {f["rule"]}, tries=tries)
            except Exception as e:
                rates[n] = f"error: {e}"[:200]
            finally:
                eng.close()
        ok = all(r == 0 for r in rates.values())
        per.append({"rule": f["rule"], "attack": atk, "still_fails_rate": rates,
                    "verdict": "FIXED" if ok else "NOT FIXED"})
        log(f"  {f['rule']} {atk['family']} -> {per[-1]['verdict']} {rates}")
    regress = []
    if full_search:
        for n in instances:
            eng = Engine(p, instances=n, tag=f"_vfs{n}", log=lambda m: None, serial=serial)
            try:
                res = eng.search(generate(p), max_seconds=max_seconds, shrink=False, repro_tries=3)
            finally:
                eng.close()
            old = {(x["rule"], x["attack"]["family"], x["attack"].get("op") or tuple(x["attack"].get("ops", [])))
                   for x in base["findings"]}
            for x in res["findings"]:
                k = (x["rule"], x["attack"]["family"], x["attack"].get("op") or tuple(x["attack"].get("ops", [])))
                if k not in old and x["reproduction_rate"] > 0:
                    regress.append({"instances": n, "rule": x["rule"], "attack": x["attack"],
                                    "rate": x["reproduction_rate"], "evidence": x.get("evidence")})
    all_fixed = all(x["verdict"] == "FIXED" for x in per)
    verdict = "ACCEPT" if all_fixed and not regress else "REJECT"
    return {"verdict": verdict, "per_finding": per, "new_findings": regress}


def cmd_verify(a):
    res = verify_fix(a.profile, a.baseline, tries=a.tries, max_seconds=a.max_seconds, sets=a.set)
    out = a.out or "verify_fix.json"
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    json.dump(res, open(out, "w"), indent=1, default=str)
    log(f"verdict {res['verdict']}: {sum(x['verdict']=='FIXED' for x in res['per_finding'])}/"
        f"{len(res['per_finding'])} fixed, {len(res['new_findings'])} new -> {out}")


def cmd_openapi(a):
    p = Profile(a.profile)
    paths = {}
    for name, o in p.operations.items():
        path = o["path"]
        params = []
        import re
        for m in re.findall(r"\{([\w.]+)\}", path):
            pname = m.split(".")[-1]
            path = path.replace("{" + m + "}", "{" + pname + "}")
            params.append({"name": pname, "in": "path", "required": True, "schema": {"type": "string"}})
        op = {"operationId": name, "parameters": params, "responses": {"200": {"description": "ok"}}}
        body = o.get("body")
        if body:
            props = {}
            for k, v in body.items():
                t = "integer" if isinstance(v, int) else "number" if isinstance(v, float) else "string"
                if isinstance(v, str) and v.startswith("{") and k.endswith(("id", "_id")):
                    t = "integer"
                props[k] = {"type": t}
            op["requestBody"] = {"required": True, "content": {"application/json": {
                "schema": {"type": "object", "properties": props, "required": list(props)}}}}
        paths.setdefault(path, {})[o.get("method", "GET").lower()] = op
    doc = {"openapi": "3.0.3", "info": {"title": p.name, "version": "asl-export"}, "paths": paths,
           "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
           "security": [{"bearer": []}]}
    out = a.out or os.path.join("results", p.name, "openapi.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    json.dump(doc, open(out, "w"), indent=1)
    log(out)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="asl")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("discover"); s.add_argument("profile"); s.add_argument("--out"); s.set_defaults(fn=cmd_discover)
    s = sub.add_parser("run"); s.add_argument("profile"); s.add_argument("--instances", type=int, default=1)
    s.add_argument("--families"); s.add_argument("--out"); s.add_argument("--max-seconds", type=int, default=900)
    s.add_argument("--no-shrink", action="store_true"); s.add_argument("--repro", type=int, default=10)
    s.add_argument("--tag"); s.add_argument("--set", action="append")
    s.add_argument("--serial", action="store_true", help="v0.2: serial-equivalence oracle (no rules needed)")
    s.set_defaults(fn=cmd_run)
    s = sub.add_parser("init"); s.add_argument("app_dir"); s.add_argument("--out"); s.add_argument("--name")
    s.set_defaults(fn=cmd_init)
    s = sub.add_parser("scenario"); s.add_argument("action", choices=["run", "verify-fix"])
    s.add_argument("profile"); s.add_argument("target"); s.add_argument("--instances"); s.add_argument("--tries", type=int)
    s.add_argument("--out"); s.add_argument("--set", action="append"); s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_scenario)
    s = sub.add_parser("battery"); s.add_argument("app_dir"); s.add_argument("--out"); s.add_argument("--name")
    s.add_argument("--modules", help="comma list; default all"); s.add_argument("--budget-seconds", type=int, default=600)
    s.add_argument("--max-requests", type=int, default=20000); s.add_argument("--baseline")
    s.add_argument("--save-regressions"); s.add_argument("--fail-on-findings", action="store_true")
    s.set_defaults(fn=cmd_battery)
    s = sub.add_parser("console"); s.add_argument("reports", nargs="+"); s.add_argument("--out", default="asl_console.html")
    s.set_defaults(fn=cmd_console)
    s = sub.add_parser("agent-rules"); s.set_defaults(fn=cmd_agent_rules)
    s = sub.add_parser("check"); s.add_argument("profile"); s.set_defaults(fn=cmd_check)
    s = sub.add_parser("repro"); s.add_argument("profile"); s.add_argument("findings")
    s.add_argument("--index", type=int, default=0); s.add_argument("--tries", type=int, default=10)
    s.add_argument("--instances", type=int, default=1); s.set_defaults(fn=cmd_repro)
    s = sub.add_parser("verify-fix"); s.add_argument("profile"); s.add_argument("--baseline", required=True)
    s.add_argument("--tries", type=int, default=20); s.add_argument("--out"); s.add_argument("--max-seconds", type=int, default=900)
    s.add_argument("--set", action="append"); s.set_defaults(fn=cmd_verify)
    s = sub.add_parser("openapi"); s.add_argument("profile"); s.add_argument("--out"); s.set_defaults(fn=cmd_openapi)
    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
