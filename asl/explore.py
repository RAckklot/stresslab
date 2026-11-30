"""Search for operation sequences that violate confirmed rules.

Families of trials (each trial starts from the seeded state):
  learn      single-user: find a working request (and the prerequisite steps) for each write endpoint
  race_users  N users fire the same operation on the same hot resource at once
  race_self   one user fires the same operation N times at once (double submit)
  race_mixed  two different operations on the same resource at once
  saturate    repeat an operation sequentially until the app refuses it (limits, capacities)
  boundary    zero, negative and huge numeric inputs
  faults      dependency errors, commit-then-error, timeouts + client retry, slow provider + double click
  authz       other users' and anonymous access to owned / tenant resources; role checks
  liveness    does the app still answer after the faults and bad inputs above
"""
import copy
import datetime as dt
import json
import math
import random
import re
import time

from . import net, rules as R
from .sandbox import check_stop

OK = range(200, 300)


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (max(0.0, (c - m) / d), min(1.0, (c + m) / d))


def singular(t):
    if t.endswith("ies"):
        return t[:-3] + "y"
    if t.endswith("ses"):
        return t[:-2]
    return t[:-1] if t.endswith("s") else t


def plural_candidates(stem):
    return [stem, stem + "s", stem + "es", stem[:-1] + "ies" if stem.endswith("y") else stem + "s"]


class Explorer:
    def __init__(self, sb, model, spec, budget_s=180, seed=1, log=print, levels=(2, 4, 8, 16), reps=3):
        self.sb, self.model, self.spec = sb, model, spec
        self.rules = spec["rules"]
        self.rule_by_id = {r["id"]: r for r in self.rules}
        self.tables = model["tables"]
        self.deadline = time.time() + budget_s
        self.rng = random.Random(seed)
        self.log = log
        self.levels, self.reps = levels, reps
        self.trials = 0
        self.app_down = 0
        self.requests = 0
        self.findings = {}
        self.observations = []
        self.recipes = {}
        self.accounts = self._accounts()
        self.ops = [r for r in model["routes"]]
        self.op_index = {self.key(o): o for o in self.ops}

    # ---------------- helpers ----------------
    @staticmethod
    def key(op):
        return f"{op['method']} {op['path']}"

    def _accounts(self):
        acc = []
        for a in self.model.get("accounts", []):
            a = dict(a)
            if "users" in self.tables and a.get("user_id") is not None:
                try:
                    rows = self.sb.query("select * from users where id = %s", (a["user_id"],))
                    if rows:
                        a["row"] = {k: str(v) for k, v in rows[0].items()}
                except Exception:
                    pass
            acc.append(a)
        return acc

    def owner_cols(self, table):
        cols = self.tables.get(table, {}).get("columns", {})
        return [c for c in cols if re.match(r"^(user_id|owner_id|customer_id|patient_id|guest_id|account_id|buyer_id|member_id)$", c)]

    def table_for(self, name, path=None):
        name = name.lower()
        if name in ("id",) and path:
            segs = [s for s in path.split("/") if s and not s.startswith("{")]
            before = None
            parts = path.split("/")
            for i, s in enumerate(parts):
                if s.startswith("{") and i > 0:
                    before = parts[i - 1]
            for cand in ([before] if before else []) + segs[::-1]:
                for c in plural_candidates(cand.replace("-", "_")):
                    if c in self.tables:
                        return c
        stem = re.sub(r"_?id$", "", name)
        if not stem:
            return None
        for c in plural_candidates(stem):
            if c in self.tables:
                return c
        for t in self.tables:
            if t.startswith(stem) or singular(t).endswith(stem):
                return t
        return None

    def ids(self, table, actor=None, exclude_actor=None):
        try:
            cols = self.owner_cols(table)
            if actor is not None and cols and actor.get("user_id") is not None:
                rows = self.sb.query(f"select id from {table} where {cols[0]} = %s order by id", (actor["user_id"],))
                if rows:
                    return [r["id"] for r in rows]
            if exclude_actor is not None and cols and exclude_actor.get("user_id") is not None:
                rows = self.sb.query(f"select id from {table} where {cols[0]} <> %s order by id", (exclude_actor["user_id"],))
                return [r["id"] for r in rows]
            return [r["id"] for r in self.sb.query(f"select id from {table} order by id limit 50")]
        except Exception:
            return []

    # ---------------- value generation ----------------
    def value(self, field, sch, actor, ctx, hot, path=None):
        f = field.lower()
        sch = sch or {}
        typ = sch.get("type")
        fmt = sch.get("format", "")
        if ctx.get("override", {}).get(field) is not None:
            return ctx["override"][field]
        if sch.get("enum"):
            return sch["enum"][0]
        if f.endswith("_id") or f == "id":
            t = self.table_for(f, path)
            if t and t in ctx.get("created", {}):
                return ctx["created"][t]
            if t:
                pool = self.ids(t, actor=actor)
                if pool:
                    return pool[0] if hot else self.rng.choice(pool)
            return 1
        if "date" in f or f in ("check_in", "check_out", "start", "end", "from", "to", "day") or fmt in ("date", "date-time") \
                or f.endswith(("_at", "_on")) or "time" in f:
            base = dt.datetime(2027, 3, 10, 10, 0) if hot else dt.datetime(2027, 3, 10, 10, 0) + dt.timedelta(days=self.rng.randint(0, 2))
            endish = any(x in f for x in ("end", "out", "to", "until", "finish"))
            d = base + (dt.timedelta(days=2) if endish else dt.timedelta(0))
            if fmt == "date-time" or f.endswith("_at") or "time" in f and "date" not in f:
                return d.strftime("%Y-%m-%dT%H:%M:%S")
            return d.strftime("%Y-%m-%d")
        if any(x in f for x in ("quantity", "qty", "count", "seats", "tickets", "units")):
            return 1
        if f in ("max_tokens", "tokens"):
            return 100
        if any(x in f for x in ("amount", "price", "credits", "points", "cents", "value", "balance")):
            return 100
        if any(x in f for x in ("prompt", "text", "message", "content")):
            return "Write one sentence about tea."
        if any(x in f for x in ("code", "coupon", "promo", "discount")):
            for t, info in self.tables.items():
                if "code" in info["columns"]:
                    try:
                        rows = self.sb.query(f"select code from {t} order by 1 limit 5")
                        if rows:
                            return rows[0]["code"]
                    except Exception:
                        pass
            return "SAVE10"
        if any(x in f for x in ("card", "token", "payment_method", "source", "customer")):
            return "tok_visa"
        if "email" in f:
            return "asl.hot@example.test" if hot else f"asl{self.rng.randint(1, 10**6)}@example.test"
        if f == "role":
            return "member"
        if typ == "boolean":
            return True
        if typ == "integer":
            return 1
        if typ == "number":
            return 1.0
        if typ == "array":
            it = sch.get("items", {})
            if it.get("properties"):
                return [{k: self.value(k, v, actor, ctx, hot, path) for k, v in it["properties"].items()}]
            return []
        return "ASL test"

    def build(self, op, actor, ctx, hot=True):
        path = op["path"]
        for p in re.findall(r"\{(\w+)\}", path):
            v = None
            t = self.table_for(p, path)
            if ctx.get("override", {}).get(p) is not None:
                v = ctx["override"][p]
            elif t and t in ctx.get("created", {}):
                v = ctx["created"][t]
            elif t:
                pool = self.ids(t, actor=actor)
                v = pool[0] if pool else 1
            path = path.replace("{" + p + "}", str(v if v is not None else 1))
        body = None
        sch = (op.get("schema") or {}).get("body")
        if sch and sch.get("properties"):
            body = {k: self.value(k, v, actor, ctx, hot, op["path"]) for k, v in sch["properties"].items()}
        elif op["method"] in ("POST", "PUT", "PATCH"):
            body = {}
        return net.Req(op["method"], path, body, actor.get("token") if actor else None, label=self.key(op))

    def capture(self, op, resp, ctx):
        b = resp.body
        if isinstance(b, dict):
            cand = b.get("id")
            if cand is None:
                for v in b.values():
                    if isinstance(v, dict) and "id" in v:
                        cand = v["id"]
                        break
            if cand is not None:
                for t in op.get("writes", []) or []:
                    ctx.setdefault("created", {}).setdefault(t, cand)

    # ---------------- running ----------------
    def send(self, req, timeout=10.0):
        self.requests += 1
        return net.send(self.sb.base_url, req, timeout=timeout)

    def run_prefix(self, steps, actor, ctx, record):
        for k in steps:
            op = self.op_index[k]
            rq = self.build(op, actor, ctx)
            rs = self.send(rq)
            record.append({"req": rq.to_dict(), "resp": rs.to_dict(), "phase": "prefix"})
            if rs.status in OK:
                self.capture(op, rs, ctx)

    def trial(self, family, burst_spec, fault=None, settle=0.35, client_timeout=15.0, retry_after=False, note="", record_findings=True):
        for attempt in range(2):
            tr = self._trial(family, burst_spec, fault, settle, client_timeout, retry_after, note, record_findings)
            dead = not self.sb.alive() or (tr["record"] and all(e["resp"]["status"] == 0 for e in tr["record"]))
            if not dead:
                return tr
            self.app_down += 1
            self.observations.append({"type": "app_down", "family": family, "note": note, "alive": self.sb.alive()})
            self.sb.restart_app()
        tr["invalid"] = True
        return tr

    def _trial(self, family, burst_spec, fault=None, settle=0.35, client_timeout=15.0, retry_after=False, note="", record_findings=True):
        """burst_spec: list of (op_key, actor_index, ctx_group). Prefix runs once per (actor, ctx_group)."""
        check_stop(self.deadline)
        self.trials += 1
        self.sb.reset()
        snaps = R.snapshots(self.sb, self.rules)
        record = []
        ctxs = {}
        for k, ai, g in burst_spec:
            gk = (ai, g)
            if gk not in ctxs:
                ctxs[gk] = {}
                self.run_prefix(self.recipes.get(k, []), self.accounts[ai], ctxs[gk], record)
        reqs = [self.build(self.op_index[k], self.accounts[ai], ctxs[(ai, g)]) for k, ai, g in burst_spec]
        if fault:
            self.sb.set_faults(**fault)
        if len(reqs) == 1:
            resps = [self.send(reqs[0], timeout=client_timeout)]
        else:
            self.requests += len(reqs)
            resps = net.burst(self.sb.base_urls, reqs, timeout=client_timeout)
        for rq, rs in zip(reqs, resps):
            record.append({"req": rq.to_dict(), "resp": rs.to_dict(), "phase": "burst" if len(reqs) > 1 else "action"})
        dep_failed = bool(fault) and any(v.get("mode") in ("error", "commit_then_error", "timeout") for v in fault.values())
        if fault:
            if any(v.get("mode") == "timeout" for v in fault.values()):
                time.sleep(max(v.get("delay_s", 0) for v in fault.values()) + 0.3)
            self.sb.set_faults(payment={"mode": "ok"}, llm={"mode": "ok"})
        if retry_after:
            for rq in reqs:
                rs = self.send(rq)
                record.append({"req": rq.to_dict(), "resp": rs.to_dict(), "phase": "client_retry"})
        time.sleep(settle)
        viol = R.evaluate(self.sb, self.rules, snaps, dep_failed=dep_failed)
        tr = {"family": family, "note": note, "fault": fault, "burst": [(k, ai, g) for k, ai, g in burst_spec],
              "record": record, "violations": viol, "retry_after": retry_after, "client_timeout": client_timeout}
        for v in viol:
            if v.get("check_error"):
                self.observations.append({"type": "check_error", "rule": v["rule"], "detail": v["check_error"]})
                continue
            if record_findings:
                self._add_finding(v, tr)
        for e in record:
            if e["resp"]["status"] >= 500:
                self.observations.append({"type": "server_error", "family": family, "request": e["req"]["label"],
                                          "status": e["resp"]["status"]})
        return tr

    @staticmethod
    def group(family):
        if family.startswith("authz:"):
            return family
        if family.startswith("race"):
            return "concurrency"
        if family in ("saturate", "boundary"):
            return "sequential:" + family
        return family

    def _add_finding(self, v, tr):
        r = self.rule_by_id[v["rule"]]
        key = (r["id"], self.group(tr["family"]))
        if key in self.findings:
            self.findings[key]["hits"] += 1
            fams = self.findings[key].setdefault("also_by", [])
            if tr["family"] != self.findings[key]["family"] and tr["family"] not in fams:
                fams.append(tr["family"])
            return
        self.findings[key] = {"rule": r["id"], "statement": r.get("statement"), "source": r.get("source"),
                              "status": "confirmed" if r.get("source") in R.CONFIRMED_SOURCES else "needs_confirmation",
                              "family": tr["family"], "trial": tr, "violation": v, "hits": 1}
        self.log(f"   ! violation of {r['id']} via {tr['family']} {tr['note']}")

    def has(self, rid, family=None):
        if family is None:
            return any(k[0] == rid for k in self.findings)
        return any(k[0] == rid and (v["family"] == family or family in v.get("also_by", [])) for k, v in self.findings.items())

    # ---------------- phases ----------------
    def learn(self):
        writes = [o for o in self.ops if o["method"] in ("POST", "PUT", "PATCH", "DELETE")]
        creators = [o for o in self.ops if o["method"] == "POST" and o["writes"]]
        for op in writes:
            check_stop(self.deadline)
            k = self.key(op)
            if self._works(k, []):
                self.recipes[k] = []
                continue
            found = False
            for pre in creators:
                if pre is op:
                    continue
                if self._works(k, [self.key(pre)]):
                    self.recipes[k] = [self.key(pre)]
                    found = True
                    break
            if not found:
                for p1 in creators:
                    for p2 in creators:
                        if p1 is op or p2 is op or p1 is p2:
                            continue
                        if not (set(p2["writes"]) & set(op["reads"] + op["writes"])):
                            continue
                        if self._works(k, [self.key(p1), self.key(p2)]):
                            self.recipes[k] = [self.key(p1), self.key(p2)]
                            found = True
                            break
                    if found:
                        break
        self.log(f"   learned working recipes for {len(self.recipes)}/{len(writes)} write endpoints")

    def _works(self, k, prefix):
        self.sb.reset()
        ctx, rec = {}, []
        self.run_prefix(prefix, self.accounts[0], ctx, rec)
        if any(e["resp"]["status"] not in OK for e in rec):
            return False
        rs = self.send(self.build(self.op_index[k], self.accounts[0], ctx))
        self.trials += 1
        return rs.status in OK

    def relevant_ops(self, rule):
        ts = R.tables_in_rule(rule)
        return [k for k in self.recipes if set(self.op_index[k]["writes"]) & ts]

    def races(self):
        na = len(self.accounts)
        for rule in self.rules:
            if rule["kind"] in R.HTTP_KINDS:
                continue
            ops = self.relevant_ops(rule)
            for k in ops:
                for fam, mk in (("race_users", lambda c: [(k, i % na, 0) for i in range(c)]),
                                ("race_self", lambda c: [(k, 0, i) for i in range(c)])):
                    for c in self.levels:
                        if self.has(rule["id"], fam):
                            break
                        for _ in range(self.reps):
                            spec = mk(c)
                            if fam == "race_self":
                                spec = [(k, 0, 0)] * c
                            self.trial(fam, spec, note=f"{k} x{c}")
                            if self.has(rule["id"], fam):
                                break
            for i, k1 in enumerate(ops):
                for k2 in ops[i + 1:]:
                    if self.has(rule["id"], "race_mixed"):
                        break
                    for c in (2, 4, 8):
                        half = c // 2
                        spec = [(k1, j % na, 0) for j in range(half)] + [(k2, (j + 1) % na, 0) for j in range(half)]
                        self.trial("race_mixed", spec, note=f"{k1} + {k2} x{c}")
                        if self.has(rule["id"], "race_mixed"):
                            break

    def saturate(self):
        for rule in self.rules:
            if rule["kind"] in R.HTTP_KINDS:
                continue
            for k in self.relevant_ops(rule):
                for actors in ([0], list(range(len(self.accounts)))):
                    check_stop(self.deadline)
                    self.trials += 1
                    self.sb.reset()
                    snaps = R.snapshots(self.sb, self.rules)
                    record = []
                    for i in range(40):
                        ai = actors[i % len(actors)]
                        ctx = {}
                        self.run_prefix(self.recipes[k], self.accounts[ai], ctx, record)
                        rq = self.build(self.op_index[k], self.accounts[ai], ctx)
                        rs = self.send(rq)
                        record.append({"req": rq.to_dict(), "resp": rs.to_dict(), "phase": "sequence"})
                        if rs.status not in OK:
                            break
                    viol = R.evaluate(self.sb, self.rules, snaps)
                    tr = {"family": "saturate", "note": f"{k} repeated by {len(actors)} user(s)", "fault": None,
                          "burst": [], "record": record, "violations": viol, "sequential": True}
                    for v in viol:
                        if not v.get("check_error"):
                            self._add_finding(v, tr)

    def boundary(self):
        for k in list(self.recipes):
            op = self.op_index[k]
            sch = (op.get("schema") or {}).get("body") or {}
            nums = [f for f, s in (sch.get("properties") or {}).items()
                    if (s or {}).get("type") in ("integer", "number") and not f.endswith("_id")]
            for f in nums:
                for v in (0, -1, -100, 10 ** 9):
                    check_stop(self.deadline)
                    self.trials += 1
                    self.sb.reset()
                    snaps = R.snapshots(self.sb, self.rules)
                    ctx, record = {}, []
                    self.run_prefix(self.recipes[k], self.accounts[0], ctx, record)
                    ctx["override"] = {f: v}
                    rq = self.build(op, self.accounts[0], ctx)
                    rs = self.send(rq)
                    record.append({"req": rq.to_dict(), "resp": rs.to_dict(), "phase": "action"})
                    if rs.status >= 500:
                        self.observations.append({"type": "server_error", "family": "boundary", "request": k,
                                                  "field": f, "value": v, "status": rs.status})
                    viol = R.evaluate(self.sb, self.rules, snaps)
                    tr = {"family": "boundary", "note": f"{k} {f}={v}", "fault": None, "burst": [], "record": record,
                          "violations": viol, "sequential": True}
                    for vv in viol:
                        if not vv.get("check_error"):
                            self._add_finding(vv, tr)

    def dependency_ops(self):
        uses = []
        for k in self.recipes:
            self.sb.reset()
            ctx, rec = {}, []
            self.run_prefix(self.recipes[k], self.accounts[0], ctx, rec)
            n0 = len(self.sb.dep_log())
            rs = self.send(self.build(self.op_index[k], self.accounts[0], ctx))
            if rs.status in OK and len(self.sb.dep_log()) > n0:
                uses.append(k)
        return uses

    def faults(self):
        if not (self.model.get("uses_payment") or self.model.get("uses_llm")):
            return
        dops = self.dependency_ops()
        self.log(f"   endpoints calling a dependency: {dops}")
        for k in dops:
            for mode in ("error", "commit_then_error"):
                f = {"payment": {"mode": mode}, "llm": {"mode": mode}}
                self.trial("faults", [(k, 0, 0)], fault=f, note=f"{k} provider {mode}")
            f = {"payment": {"mode": "timeout", "delay_s": 3.0}, "llm": {"mode": "timeout", "delay_s": 3.0}}
            self.trial("faults", [(k, 0, 0)], fault=f, client_timeout=1.5, retry_after=True,
                       note=f"{k} provider timeout, client gives up after 1.5 s and retries")
            for c in (2, 4):
                f = {"payment": {"mode": "slow", "delay_s": 0.6}, "llm": {"mode": "slow", "delay_s": 0.6}}
                self.trial("race_slow_dep", [(k, 0, 0)] * c, fault=f, note=f"{k} x{c} same user, provider slow")

    def liveness(self, after):
        gets = [o for o in self.ops if o["method"] == "GET" and "{" not in o["path"]]
        if not gets:
            return
        op = gets[0]
        fails = 0
        lat = []
        for _ in range(12):
            rs = self.send(self.build(op, self.accounts[0], {}), timeout=3.0)
            lat.append(rs.elapsed)
            if rs.status == 0 or rs.status >= 500:
                fails += 1
        conns = None
        try:
            conns = self.sb.db_connections()
        except Exception:
            pass
        alive = self.sb.alive()
        if fails >= 3 or not alive:
            rid = "LIVENESS"
            self.rule_by_id.setdefault(rid, {"id": rid, "kind": "liveness", "source": "default",
                                             "statement": "The app keeps answering simple requests after dependency failures and bad inputs."})
            tr = {"family": "liveness", "note": f"after {after}", "fault": None, "burst": [],
                  "record": [{"req": self.build(op, self.accounts[0], {}).to_dict(),
                              "resp": {"status": "timeout/5xx", "failures": fails, "of": 12}}],
                  "violations": [], "sequential": True, "db_connections": conns, "process_alive": alive}
            self._add_finding({"rule": rid, "rows": [{"failures": fails, "of": 12, "db_connections": conns,
                                                      "process_alive": alive}]}, tr)
            self.sb.restart_app()

    def authz(self):
        na = len(self.accounts)
        if na < 2:
            return
        for rule in self.rules:
            if rule["kind"] not in ("ownership", "tenant", "role_required"):
                continue
            if rule["kind"] == "role_required":
                self._role_probe(rule)
                continue
            t = rule["table"]
            col = rule.get("owner_col") or rule.get("tenant_col")
            ops = [o for o in self.ops if t in (o["writes"] + o["reads"]) and (
                "{" in o["path"] or o["method"] == "GET")]
            for op in ops:
                for victim in range(na):
                    for attacker in list(range(na)) + [None]:
                        if attacker == victim or self.has(rule["id"], f"authz:{self.key(op)}"):
                            continue
                        if attacker is not None and not self._other_scope(rule, victim, attacker):
                            continue
                        check_stop(self.deadline)
                        self._probe(rule, op, t, col, victim, attacker)

    def _scope_val(self, rule, ai):
        a = self.accounts[ai]
        if rule["kind"] == "ownership":
            return str(a.get("user_id"))
        return (a.get("row") or {}).get(rule["tenant_col"]) or (a.get("row") or {}).get("org_id")

    def _other_scope(self, rule, victim, attacker):
        return self._scope_val(rule, victim) != self._scope_val(rule, attacker)

    def _probe(self, rule, op, t, col, victim, attacker):
        self.trials += 1
        self.sb.reset()
        vs = self._scope_val(rule, victim)
        try:
            rows = self.sb.query(f"select * from {t} where {col}::text = %s order by id limit 1", (vs,))
        except Exception:
            return
        if not rows and self.recipes:
            creator = next((k for k in self.recipes if t in self.op_index[k]["writes"] and self.op_index[k]["method"] == "POST"), None)
            if creator:
                ctx, rec = {}, []
                self.run_prefix(self.recipes[creator] + [creator], self.accounts[victim], ctx, rec)
                rows = self.sb.query(f"select * from {t} where {col}::text = %s order by id limit 1", (vs,))
        if not rows:
            return
        target = rows[0]
        before = R._jsonable(self.sb.query(f"select * from {t} where id = %s", (target["id"],)))
        actor = self.accounts[attacker] if attacker is not None else {"token": None, "user_id": None, "name": "anonymous"}
        ctx = {"override": {}}
        for p in re.findall(r"\{(\w+)\}", op["path"]):
            if self.table_for(p, op["path"]) == t:
                ctx["override"][p] = target["id"]
        if "{" in op["path"] and not ctx["override"]:
            return
        sch = (op.get("schema") or {}).get("body") or {}
        for fld in (sch.get("properties") or {}):
            if self.table_for(fld, op["path"]) == t and fld.endswith("_id"):
                ctx["override"][fld] = target["id"]
        rq = self.build(op, actor, ctx)
        rs = self.send(rq)
        after = R._jsonable(self.sb.query(f"select * from {t} where id = %s", (target["id"],)))
        leaked = False
        if rs.status in OK and op["method"] == "GET":
            body = json.dumps(rs.body, default=str)
            if "{" in op["path"]:
                leaked = rs.body not in (None, [], {}, "")
            else:
                items = rs.body if isinstance(rs.body, list) else next((v for v in (rs.body or {}).values() if isinstance(v, list)), []) if isinstance(rs.body, dict) else []
                leaked = any(isinstance(it, dict) and str(it.get(col)) == str(vs) and str(it.get("id")) == str(target["id"]) for it in items)
        changed = before != after
        if (rs.status in OK and (leaked or changed)) or changed:
            rec = [{"req": rq.to_dict(), "resp": rs.to_dict(), "phase": "action"}]
            tr = {"family": f"authz:{self.key(op)}", "note": f"{actor.get('name')} on {self.accounts[victim].get('name')}'s {t} #{target['id']}",
                  "fault": None, "burst": [], "record": rec, "violations": [], "sequential": True,
                  "victim": victim, "attacker": attacker}
            self._add_finding({"rule": rule["id"], "rows": [{"row_before": before, "row_after": after, "leaked": leaked,
                                                              "changed": changed}]}, tr)

    def _role_probe(self, rule):
        role_col = rule.get("role_col", "role")
        allowed = set(rule["allowed_roles"])
        pats = [re.compile(p) for p in rule["ops"]]
        for op in self.ops:
            k = self.key(op)
            if not any(p.search(k) for p in pats):
                continue
            for ai, a in enumerate(self.accounts):
                role = (a.get("row") or {}).get(role_col)
                if role is None or role in allowed:
                    continue
                check_stop(self.deadline)
                self.trials += 1
                self.sb.reset()
                ws = op["writes"] or []
                before = {t: R._jsonable(self.sb.query(f"select * from {t} order by 1")) for t in ws}
                ctx = {}
                rq = self.build(op, a, ctx)
                rs = self.send(rq)
                after = {t: R._jsonable(self.sb.query(f"select * from {t} order by 1")) for t in ws}
                if rs.status in OK or before != after:
                    tr = {"family": f"authz:{k}", "note": f"{a.get('name')} (role {role}) called {k}", "fault": None,
                          "burst": [], "record": [{"req": rq.to_dict(), "resp": rs.to_dict(), "phase": "action"}],
                          "violations": [], "sequential": True}
                    self._add_finding({"rule": rule["id"], "rows": [{"status": rs.status, "changed": before != after}]}, tr)
                    break

    # ---------------- minimisation ----------------
    def reproduce(self, finding, burst=None, attempts=5):
        tr = finding["trial"]
        if tr.get("sequential"):
            return None
        spec = burst if burst is not None else tr["burst"]
        hits = 0
        for _ in range(attempts):
            t2 = self.trial("replay", [tuple(x) for x in spec], fault=tr.get("fault"), client_timeout=tr.get("client_timeout", 15.0),
                            retry_after=tr.get("retry_after", False), record_findings=False)
            if any(v["rule"] == finding["rule"] and not v.get("check_error") for v in t2["violations"]):
                hits += 1
        return hits

    def minimise(self, finding, attempts=4):
        tr = finding["trial"]
        if tr.get("sequential") or len(tr["burst"]) <= 1:
            return tr["burst"]
        cur = [tuple(x) for x in tr["burst"]]
        n = 2
        while len(cur) >= 2:
            chunk = max(1, len(cur) // n)
            reduced = False
            for i in range(0, len(cur), chunk):
                cand = cur[:i] + cur[i + chunk:]
                if len(cand) < 1:
                    continue
                if len(cand) >= 1 and self.reproduce(finding, cand, attempts):
                    cur, n, reduced = cand, max(n - 1, 2), True
                    break
            if not reduced:
                if n >= len(cur):
                    break
                n = min(len(cur), n * 2)
        return cur

    # ---------------- driver ----------------
    def run(self, profile="standard"):
        t0 = time.time()
        phases = [("learn", self.learn), ("authz", self.authz), ("races", self.races), ("saturate", self.saturate),
                  ("boundary", self.boundary), ("liveness-1", lambda: self.liveness("boundary inputs")),
                  ("faults", self.faults), ("liveness-2", lambda: self.liveness("dependency faults"))]
        done = []
        for name, fn in phases:
            try:
                self.log(f" - {name}")
                fn()
                done.append(name)
            except Exception as e:
                from .sandbox import Stopped
                if isinstance(e, Stopped):
                    self.log(f"   stopped: {e}")
                    break
                self.log(f"   phase {name} error: {type(e).__name__}: {e}")
                self.observations.append({"type": "harness_error", "phase": name, "detail": f"{type(e).__name__}: {e}"})
        explore_s = time.time() - t0
        out = []
        for i, f in enumerate(sorted(self.findings.values(), key=lambda f: (f["status"] != "confirmed", f["rule"]))):
            f = dict(f)
            f["id"] = f"F{i + 1}"
            if not f["trial"].get("sequential") and len(f["trial"]["burst"]) > 1 and time.time() < self.deadline + 120:
                f["minimal_burst"] = self.minimise(f)
                k = self.reproduce(f, f["minimal_burst"], attempts=10)
                f["repro"] = {"hits": k, "attempts": 10, "rate_ci95": wilson(k, 10)}
            elif f["trial"].get("sequential") or len(f["trial"]["burst"]) <= 1:
                f["repro"] = {"hits": None, "attempts": None, "deterministic": True}
            out.append(f)
        return {"findings": out, "observations": self.observations, "phases_done": done, "trials": self.trials,
                "app_down_events": self.app_down,
                "requests": self.requests, "explore_s": round(explore_s, 1), "recipes": self.recipes}
