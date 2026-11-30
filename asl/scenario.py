"""Agent-authored scenarios: the coding agent states a hypothesis, ASL executes it under control.

A scenario is JSON (see docs/scenario.md):
{
  "id": "oversell", "claim": "capacity is never exceeded",
  "crowd": 8,                                   # ordinary users c1..cN (default: profile crowd)
  "setup": [ {"as": "admin", "method": "POST", "path": "/events",
              "body": {"name": "Gig", "starts_at": "2027-05-01T09:00:00Z", "capacity": 3},
              "save": {"event": "id"}} ],
  "stub": "ok",                                 # payment stub mode during the burst (optional)
  "burst": [ {"as": "crowd", "method": "POST", "path": "/events/{event}/purchases", "body": {"quantity": 1}} ],
  "after": [ {"as": "admin", "method": "GET", "path": "/events/{event}", "save": {"sold": "sold"}} ],
  "oracles": [ {"sql": "select count(*) from tickets where event_id = {event}", "expect": "<= 3"},
               {"no_5xx": true}, {"max_success": 3}, {"serial": true} ],
  "instances": [1, 2], "tries": 10
}
"as": "crowd" expands to every crowd user; "copies": k repeats a request k times for one actor.
Oracles are evaluated by ASL, never by the app: SQL runs on a read-only connection to a
throwaway database; "serial" compares the concurrent outcome with every tried serial order.
"""
import copy
import json
import os
import random
import re
import time

from . import search as S
from .profile import Profile, render
from .sandbox import Sandbox
from .world import World, redact

OPS = {"<=": lambda a, b: a <= b, "<": lambda a, b: a < b, ">=": lambda a, b: a >= b,
       ">": lambda a, b: a > b, "==": lambda a, b: a == b, "!=": lambda a, b: a != b}


def load(path_or_obj):
    if isinstance(path_or_obj, dict):
        return path_or_obj
    return json.load(open(path_or_obj))


def _expand(world, reqs, crowd):
    calls = []
    for i, r in enumerate(reqs):
        who = r.get("as", "c1")
        actors = crowd if who == "crowd" else (who if isinstance(who, list) else [who])
        for a in actors:
            for _ in range(int(r.get("copies", 1))):
                calls.append((r.get("name", f"burst{i}"), r, a, None, None))
    return calls


def _scalar(rows):
    if not rows:
        return None
    if len(rows) == 1 and len(rows[0]) == 1:
        v = rows[0][0]
        try:
            return float(v) if v is not None and not isinstance(v, (int, float)) else v
        except (TypeError, ValueError):
            return v
    return [list(map(lambda x: x if isinstance(x, (int, float, str, type(None))) else str(x), r)) for r in rows]


def _expect(expr, value, ctx):
    m = re.fullmatch(r"\s*(<=|>=|==|!=|<|>)\s*(.+)", str(expr))
    if not m:
        return value == expr
    rhs = render(m.group(2).strip(), ctx)
    try:
        rhs = float(rhs)
        value = float(value) if value is not None else 0.0
    except (TypeError, ValueError):
        pass
    return OPS[m.group(1)](value, rhs)


class Runner:
    def __init__(self, profile, instances=1, tag="", log=print):
        self.p = profile if isinstance(profile, Profile) else Profile(profile)
        self.instances = instances
        self.tag = tag
        self.log = log
        # pid in the database name: two scenario runs on the same profile must never share (and drop) a database
        self.sb = Sandbox(self.p, instances=instances, tag=(tag or f"_sc{instances}") + f"_{os.getpid()}")
        self.sb.concurrent_start = False
        self.sb.start_stub()

    def close(self):
        self.sb.close()
        self.sb.drop_db()

    def _crowd(self, sc):
        n = int(sc.get("crowd", 0)) or len(self.p.users())
        users = [a for a in self.p.users()]
        for i in range(len(users) + 1, n + 1):  # extend the profile crowd if the scenario wants more
            self.p.actors[f"c{i}"] = {"email": f"crowd{i}@asl-check.com", "password": "Passw0rd!x",
                                      "extra": dict(self.p.raw.get("crowd_extra", {}))}
            users.append(f"c{i}")
        return users[:n]

    def observe(self, w, sc):
        """Outcome of one run: status classes of the burst and every SQL probe's value."""
        conn = self.sb.ro_conn()
        vals = {}
        try:
            for k, o in enumerate(sc.get("oracles", [])):
                if "sql" in o:
                    q = render(o["sql"], {**w.ctx, **{k2: v for k2, v in w.ctx.items()}})
                    try:
                        vals[f"sql{k}"] = _scalar(conn.execute(q).fetchall())
                    except Exception as e:
                        vals[f"sql{k}"] = f"error: {str(e)[:120]}"
            for k, q in enumerate(sc.get("observe", [])):
                try:
                    vals[f"obs{k}"] = _scalar(conn.execute(render(q, w.ctx)).fetchall())
                except Exception as e:
                    vals[f"obs{k}"] = f"error: {str(e)[:120]}"
        finally:
            conn.close()
        return vals

    def run_once(self, sc, serial=False, order=None):
        """One fresh world: setup, burst, after, observe. Returns (outcome, statuses, world)."""
        self.sb.concurrent_start = sc.get("start") == "concurrent"
        if self.sb.concurrent_start:
            try:
                self.sb.fresh()
            except RuntimeError as e:  # an instance died during a cold start: that is the finding, not a harness error
                return {"startup": str(e)[:200]}, [], World(self.p, self.sb), False
        else:
            self.sb.fresh()
        S.SERIAL_MODE, S.ORDER = serial, order
        try:
            w = World(self.p, self.sb)
            crowd = self._crowd(sc)
            w.setup()
            for st in sc.get("setup", []):
                w.run_step(dict(st, expect_ok=st.get("expect_ok", True)), tag="attack-setup")
            if sc.get("stub"):
                self.sb.stub_mode(sc["stub"], delay=sc.get("stub_delay", 0))
            calls = _expand(w, sc.get("burst", []), crowd)
            res = w.burst(calls, tag="burst") if calls else []
            if sc.get("stub"):
                self.sb.stub_mode("ok")
            for st in sc.get("after", []):
                w.run_step(dict(st, expect_ok=False), tag="after")
            statuses = [r[2] for r in res]
            self._bodies = [(c[1], r[3]) for c, r in zip(calls, res)]
            alive = all(p.poll() is None for p in self.sb.procs if p)
            out = self.observe(w, sc)
            return out, statuses, w, alive
        finally:
            S.SERIAL_MODE, S.ORDER = False, None

    def check(self, sc, out, statuses, w, alive, serial_refs=None):
        fails = []
        for k, o in enumerate(sc.get("oracles", [])):
            if "sql" in o and "expect" in o:
                v = out.get(f"sql{k}")
                if isinstance(v, str) and v.startswith("error"):
                    fails.append({"oracle": k, "kind": "sql_error", "value": v})
                elif not _expect(o["expect"], v, w.ctx):
                    fails.append({"oracle": k, "kind": "sql", "sql": o["sql"], "expect": o["expect"], "value": v})
            if o.get("starts") and not alive:
                fails.append({"oracle": k, "kind": "startup", "detail": out.get("startup")})
            if o.get("no_5xx"):
                bad = [s for s in statuses if s >= 500 or s < 0]
                if bad or not alive:
                    fails.append({"oracle": k, "kind": "health", "statuses": bad, "crashed": not alive})
            if "responses_equal" in o:
                # every 2xx response of the burst requests whose path contains `path` must have equal fields
                spec = o["responses_equal"]
                bad = []
                for req, data in getattr(self, "_bodies", []):
                    if spec.get("path", "") in str(req.get("path", "")) and isinstance(data, dict):
                        vals = [data.get(f) for f in spec["fields"]]
                        if len(set(map(str, vals))) > 1:
                            bad.append(vals)
                if bad:
                    fails.append({"oracle": k, "kind": "responses_equal", "mismatches": len(bad), "examples": bad[:3]})
            if "max_success" in o:
                n = sum(1 for s in statuses if 200 <= s < 300)
                if n > int(render(o["max_success"], w.ctx)):
                    fails.append({"oracle": k, "kind": "max_success", "successes": n, "max": o["max_success"]})
            if "min_success" in o:
                n = sum(1 for s in statuses if 200 <= s < 300)
                if n < int(render(o["min_success"], w.ctx)):
                    fails.append({"oracle": k, "kind": "min_success", "successes": n, "min": o["min_success"]})
            if o.get("serial") and serial_refs is not None:
                key = _outcome_key(out, statuses)
                if key not in serial_refs:
                    fails.append({"oracle": k, "kind": "serial", "concurrent": key,
                                  "serial_examples": sorted(serial_refs)[:3]})
        return fails

    def serial_refs(self, sc, shuffles=4, seed=7):
        refs = set()
        rng = random.Random(seed)
        orders = [None, lambda c: list(reversed(c))]
        for _ in range(shuffles):
            orders.append(lambda c, r=random.Random(rng.random()): r.sample(c, len(c)))
        for o in orders:
            out, statuses, _, _ = self.run_once(sc, serial=True, order=o)
            refs.add(_outcome_key(out, statuses))
        return refs


def _outcome_key(out, statuses):
    ok = sum(1 for s in statuses if 200 <= s < 300)
    vals = json.dumps({k: v for k, v in sorted(out.items())}, sort_keys=True, default=str)
    return f"ok={ok}|{vals}"


def run(profile_path, scenario, instances=None, tries=None, log=print, out_dir=None, sets=None):
    """Run a scenario on each instance count; return a machine-readable verdict."""
    sc = load(scenario)
    t0 = time.time()
    insts = instances or sc.get("instances", [1, 2])
    tries = tries or int(sc.get("tries", 10))
    wants_serial = any(o.get("serial") for o in sc.get("oracles", []))
    result = {"scenario": sc.get("id"), "claim": sc.get("claim"), "runs": [], "verdict": "PASS"}
    for n in insts:
        p = Profile(profile_path)
        p.set_vars(sets)
        r = Runner(p, instances=n, tag=f"_sc{n}", log=log)
        try:
            refs = r.serial_refs(sc) if wants_serial else None
            fails_by_try, evidence = [], None
            for i in range(tries):
                out, statuses, w, alive = r.run_once(sc)
                f = r.check(sc, out, statuses, w, alive, refs)
                fails_by_try.append(bool(f))
                if f and evidence is None:
                    evidence = {"failures": f, "observed": out, "statuses": statuses,
                                "trace": [t for t in w.trace if t["tag"] in ("burst", "after")][-40:]}
            k = sum(fails_by_try)
            run_ = {"instances": n, "tries": tries, "failed": k, "rate": round(k / tries, 3),
                    "serial_outcomes": sorted(refs) if refs else None, "evidence": redact(evidence) if evidence else None}
            result["runs"].append(run_)
            log(f"[{sc.get('id')}] {n} instance(s): {k}/{tries} runs violated an oracle")
        except Exception as e:
            result["runs"].append({"instances": n, "error": str(e)[:400]})
            result["verdict"] = "ERROR"
            log(f"[{sc.get('id')}] {n} instance(s): error {str(e)[:200]}")
        finally:
            r.close()
    if result["verdict"] != "ERROR":
        result["verdict"] = "FAIL" if any(x.get("failed") for x in result["runs"]) else "PASS"
    result["seconds"] = round(time.time() - t0, 1)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        json.dump(result, open(os.path.join(out_dir, f"{sc.get('id', 'scenario')}.json"), "w"), indent=1, default=str)
    return result


def verify_fix(profile_path, scenario_dir, tries=20, instances=(1, 2), log=print, out_dir=None):
    """Replay every saved scenario against a candidate fix. ACCEPT only if each one passes on every
    instance count. A scenario that cannot run (setup error) counts against the fix: a fix that breaks
    the route it was meant to repair is not a fix."""
    files = sorted(f for f in os.listdir(scenario_dir) if f.endswith(".json"))
    rep = {"scenarios": [], "verdict": "ACCEPT"}
    t0 = time.time()
    for f in files:
        res = run(profile_path, os.path.join(scenario_dir, f), instances=list(instances), tries=tries, log=log)
        rep["scenarios"].append({"file": f, "verdict": res["verdict"],
                                 "runs": [{k: v for k, v in x.items() if k != "evidence"} for x in res["runs"]],
                                 "evidence": next((x.get("evidence") for x in res["runs"] if x.get("evidence")), None)})
        if res["verdict"] != "PASS":
            rep["verdict"] = "REJECT"
    rep["seconds"] = round(time.time() - t0, 1)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        json.dump(rep, open(os.path.join(out_dir, "verify_fix.json"), "w"), indent=1, default=str)
    return rep
