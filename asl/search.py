"""Rule-violation search. Generates attack scenarios from the operation catalogue,
runs each in a fresh isolated world, checks confirmed rules and generic health,
then shrinks every violation to a small reproducible counterexample."""
import copy
import itertools
import json
import time

from .oracle import check_rules, health
from .sandbox import Sandbox, check_stop
from .world import World

BOUNDARY_VALUES = [-1, 0, 2147483648, 1.5, "1"]
FAULT_MODES = ["error500", "timeout", "slow", "reset", "flaky", "decline"]


def mutating_ops(p):
    return [n for n, o in p.operations.items()
            if o.get("mutating", o.get("method", "GET") != "GET") and not o.get("skip")]


def crowd(p, n):
    users = p.users()
    return users[:n]


def generate(p, families=None):
    """Attack catalogue derived from the profile. Deterministic order."""
    fam = set(families or ["burst_multi", "burst_same", "variants", "pairs", "authz", "boundary", "faults"])
    attacks = []
    muts = mutating_ops(p)
    n_crowd = min(8, len(p.users()))
    for op in muts:
        o = p.operations[op]
        if "burst_multi" in fam and n_crowd >= 2 and not o.get("no_burst"):
            attacks.append({"family": "burst_multi", "op": op, "n": n_crowd})
        if "burst_same" in fam and not o.get("no_burst"):
            attacks.append({"family": "burst_same", "op": op, "n": 8})
        if "variants" in fam and o.get("variants") and n_crowd >= 2:
            attacks.append({"family": "variants", "op": op, "n": min(n_crowd, max(2, len(o["variants"])))})
        if "authz" in fam and o.get("owner_only"):
            attacks.append({"family": "authz", "op": op})
        if "boundary" in fam:
            for field in o.get("numeric", []):
                for v in BOUNDARY_VALUES:
                    attacks.append({"family": "boundary", "op": op, "field": field, "value": v})
            for field, vals in (o.get("boundary") or {}).items():
                for v in vals:
                    attacks.append({"family": "boundary", "op": op, "field": field, "value": v})
        if "faults" in fam and o.get("uses"):
            for m in FAULT_MODES:
                attacks.append({"family": "faults", "op": op, "mode": m})
    for op, o in p.operations.items():  # read operations can leak data too
        if "authz" in fam and o.get("owner_only") and op not in muts:
            attacks.append({"family": "authz", "op": op})
        if "authz" in fam and o.get("admin_only"):
            attacks.append({"family": "role", "op": op})
    if "pairs" in fam:
        for a, b in itertools.combinations(muts, 2):
            oa, ob = p.operations[a], p.operations[b]
            if oa.get("no_burst") or ob.get("no_burst"):
                continue
            ta, tb = set(oa.get("touches", [])), set(ob.get("touches", []))
            if not (ta and tb) or (ta & tb):
                attacks.append({"family": "pairs", "ops": [a, b], "k": 4})
    for extra in p.attacks_extra:
        attacks.append(dict(extra, family=extra.get("family", "custom")))
    return attacks


SERIAL_MODE = False
ORDER = None  # adjudication hook: alternative serial order (None = listed order)


class Engine:
    def __init__(self, profile, instances=1, log=print, tag="", serial=False):
        self.serial = serial
        self._last_summary = None
        self.p = profile
        self.instances = instances
        self.sb = Sandbox(profile, instances=instances, tag=tag)
        self.sb.start_stub()
        self.log = log
        self.runs = 0
        self.requests = 0

    def close(self):
        self.sb.close()

    # one fresh world per trial
    def _world(self):
        self.sb.fresh()
        w = World(self.p, self.sb)
        w.setup()
        return w

    def _pre(self, w, op, actor, target=None):
        o = self.p.operations[op]
        for step in o.get("pre", []):
            as_ = step.get("as", actor)
            if as_ == "{target}":
                as_ = target or actor
            extra = dict(step.get("with") or {})
            extra["target"] = w.ctx["actors"][target or actor]
            spec = copy.deepcopy(self.p.operations[step["op"]]) if "op" in step else copy.deepcopy(step)
            if step.get("save"):
                spec["save"] = step["save"]
            st, data = w.call(step.get("op", "pre"), spec, as_, extra=extra, tag="pre")
            if not (200 <= st < 300):
                return False, f"pre-step {step.get('op')} as {as_} failed: {st} {json.dumps(data)[:150]}"
            # values produced for someone else (e.g. an invite token) belong to the target
            if target and as_ != target:
                for k in (spec.get("save") or {}):
                    if k in w.ctx["my"].get(as_, {}):
                        w.ctx["my"].setdefault(target, {})[k] = w.ctx["my"][as_][k]
        return True, None

    def run_attack(self, atk):
        """Execute one attack in a fresh world. Returns (violations, trace, note)."""
        check_stop()
        self.runs += 1
        w = self._world()
        base_conns = self.sb.db_connections()
        start_idx = len(w.trace)
        fam = atk["family"]
        note = None
        forbidden = []
        ops = self.p.operations
        if fam in ("burst_multi", "variants"):
            op = atk["op"]
            actors = crowd(self.p, atk["n"])
            calls = []
            for i, a in enumerate(actors):
                ok, note = self._pre(w, op, a, target=a)
                if not ok:
                    return [], w.trace, note
                extra = None
                if fam == "variants":
                    vs = ops[op]["variants"]
                    extra = vs[i % len(vs)]
                calls.append((op, ops[op], a, None, extra))
            w.burst(calls)
        elif fam == "burst_same":
            op = atk["op"]
            a = crowd(self.p, 1)[0]
            ok, note = self._pre(w, op, a, target=a)
            if not ok:
                return [], w.trace, note
            w.burst([(op, ops[op], a, None, None)] * atk["n"])
        elif fam == "pairs":
            a_op, b_op = atk["ops"]
            users = crowd(self.p, 2)
            x, y = users[0], users[1 % len(users)] if atk.get("cross", True) else users[0]
            calls = []
            for op, who in ((a_op, x), (b_op, y)):
                ok, note = self._pre(w, op, who, target=who)
                if not ok:
                    return [], w.trace, note
            for _ in range(atk.get("k", 4)):
                calls.append((a_op, ops[a_op], x, None, None))
                calls.append((b_op, ops[b_op], y, None, None))
            w.burst(calls)
        elif fam == "authz":
            op = atk["op"]
            owner, intruder = crowd(self.p, 2)
            ok, note = self._pre(w, op, owner, target=owner)
            if not ok:
                return [], w.trace, note
            before = self._snapshot()
            st, data = w.call(op, ops[op], intruder, overlay_actor=owner, tag="attack")
            after = self._snapshot()
            changed = before != after
            leaked = False
            marker = ops[op].get("leak_marker")
            if marker and data is not None:
                c = w._ctx_for(owner)
                try:
                    needle = str(c[marker])
                    leaked = needle in json.dumps(data)
                except KeyError:
                    leaked = False
            viol = []
            if 200 <= st < 300 and (changed or leaked or ops[op].get("success_is_violation")):
                viol.append({"rule": ops[op].get("authz_rule", "AUTHZ"),
                             "text": f"Only the owner may '{op}' their resource",
                             "kind": "authz",
                             "evidence": {"intruder": intruder, "owner": owner, "status": st,
                                          "state_changed": changed, "owner_data_in_response": leaked}})
            viol += health(w.trace, self.sb, start_idx, base_conns)
            return self._confirmed_only(viol), w.trace, note
        elif fam == "role":
            op = atk["op"]
            a = crowd(self.p, 1)[0]
            before = self._snapshot()
            st, data = w.call(op, ops[op], a, tag="attack")
            changed = before != self._snapshot()
            viol = []
            if 200 <= st < 300:
                viol.append({"rule": ops[op].get("role_rule", "ROLE"), "kind": "authz",
                             "text": f"Only admins may '{op}'",
                             "evidence": {"caller": a, "status": st, "state_changed": changed,
                                          "response": str(data)[:200]}})
            viol += health(w.trace, self.sb, start_idx, base_conns)
            return self._confirmed_only(viol), w.trace, note
        elif fam == "boundary":
            op = atk["op"]
            a = crowd(self.p, 1)[0]
            ok, note = self._pre(w, op, a, target=a)
            if not ok:
                return [], w.trace, note
            spec = copy.deepcopy(ops[op])
            body = spec.get("body") or {}
            body[atk["field"]] = atk["value"]
            spec["body"] = body
            w.call(op, spec, a, tag="attack")
        elif fam == "faults":
            op = atk["op"]
            a = crowd(self.p, 1)[0]
            ok, note = self._pre(w, op, a, target=a)
            if not ok:
                return [], w.trace, note
            self.sb.stub_mode(atk["mode"], delay=atk.get("delay", 6.0))
            w.timeout = 3.0
            w.call(op, ops[op], a, tag="fault")
            w.call(op, ops[op], a, tag="fault")  # the client retries, as real clients do
            self.sb.stub_mode("ok")
            w.timeout = 8.0
            time.sleep(atk.get("settle", 7.0) if atk["mode"] in ("slow", "timeout") else 0.3)
            w.call(op, ops[op], a, tag="attack")  # service must still work afterwards
        elif fam == "custom":
            for step in atk["steps"]:
                if step.get("stub"):
                    self.sb.stub_mode(step["stub"], delay=step.get("delay", 0))
                    continue
                if step.get("sleep"):
                    time.sleep(step["sleep"])
                    continue
                if "burst" in step:
                    calls = [(c["op"], ops[c["op"]], c["as"], c.get("overlay"), c.get("with"))
                             for c in step["burst"] for _ in range(c.get("times", 1))]
                    w.burst(calls)
                else:
                    st, data = w.run_step(dict(step, expect_ok=False), tag="attack")
                    if step.get("require") and not (200 <= st < 300):
                        return [], w.trace, f"custom setup step {step.get('op')} failed: {st} {str(data)[:120]}"
                    if step.get("forbid_text") and 200 <= st < 300 and step["forbid_text"]["text"] in json.dumps(data):
                        forbidden.append({"rule": step["forbid_text"]["rule"], "kind": "authz",
                                          "text": f"'{step.get('op')}' as {step.get('as')} must not reveal another user's data",
                                          "evidence": {"status": st, "found": step["forbid_text"]["text"]}})
                    if step.get("forbid") and 200 <= st < 300:
                        forbidden.append({"rule": step["forbid"], "kind": "authz",
                                          "text": f"'{step.get('op')}' as {step.get('as')} must be refused",
                                          "evidence": {"status": st, "response": str(data)[:200]}})
        time.sleep(0.2)
        self._last_summary = self._summary() if self.serial else None
        viol = forbidden + check_rules(self.sb, self.p) + health(w.trace, self.sb, start_idx, base_conns)
        if self.serial and not atk.get("_serial") and fam in ("burst_multi", "burst_same", "variants", "pairs", "custom") \
                and any(t["tag"] == "burst" for t in w.trace):
            sv = self.serial_check(atk, list(w.trace), self._last_summary)
            if sv:
                viol.append(sv)
        self.requests += len(w.trace)
        return self._confirmed_only(viol), w.trace, note

    def _confirmed_only(self, viol):
        ids = {r["id"] for r in self.p.confirmed_rules()}
        out = []
        for v in viol:
            if v["kind"] in ("health", "rule_error", "serial") or v["rule"] in ids or v["kind"] == "authz":
                out.append(v)
        return out

    def _summary(self):
        """Order-independent summary of state: rows per table and sums of non-id integer columns."""
        conn = self.sb.ro_conn()
        try:
            cols = conn.execute("""select table_name, column_name from information_schema.columns
                where table_schema='public' and data_type in ('integer','bigint','smallint','numeric')
                order by 1, 2""").fetchall()
            tables = [r[0] for r in conn.execute(
                "select tablename from pg_tables where schemaname='public' order by 1").fetchall()]
            out = {}
            for t in tables:
                if t in ("sessions",):
                    continue
                out[t + ".rows"] = conn.execute(f'select count(*) from "{t}"').fetchone()[0]
            for t, c in cols:
                if t == "sessions" or c == "id" or c.endswith("_id") or c.endswith("_at"):
                    continue
                out[f"{t}.{c}"] = int(conn.execute(f'select coalesce(sum("{c}"),0) from "{t}"').fetchone()[0])
            return out
        finally:
            conn.close()

    def serial_check(self, atk, conc_trace, conc_summary):
        """Replay the same calls one at a time in a fresh world. Identical requests have one
        serial outcome, so a concurrent run that succeeds more often, creates more rows or ends
        with different totals has broken serial equivalence."""
        global SERIAL_MODE
        SERIAL_MODE = True
        try:
            _, trace, _ = self.run_attack(dict(atk, _serial=True))
            ser_summary = self._last_summary
        finally:
            SERIAL_MODE = False
        ok = lambda tr: sum(1 for t in tr if t["tag"] == "burst" and 200 <= t["status"] < 300)
        sc, ss = ok(conc_trace), ok(trace)
        keys = set(conc_summary) | set(ser_summary)
        if atk["family"] not in ("burst_same", "burst_multi"):
            keys = {k for k in keys if k.endswith(".rows")}  # mixed operations: order changes totals
        diffs = {k: (conc_summary.get(k), ser_summary.get(k)) for k in sorted(keys)
                 if conc_summary.get(k) != ser_summary.get(k)}
        if sc > ss or (sc >= ss and diffs):
            return {"rule": "SERIAL", "kind": "serial",
                    "text": "Concurrent requests produced a result no one-at-a-time order produces",
                    "evidence": {"successes_concurrent": sc, "successes_serial": ss,
                                 "state_differences(concurrent, serial)": diffs}}
        return None

    def _snapshot(self):
        """Hash of every user table, to detect whether an operation changed state."""
        conn = self.sb.ro_conn()
        try:
            tables = [r[0] for r in conn.execute(
                "select tablename from pg_tables where schemaname='public' order by 1").fetchall()]
            snap = {}
            for t in tables:
                rows = conn.execute(f'select md5(coalesce(string_agg(x::text, \'|\' order by x::text), \'\')) from "{t}" x').fetchone()
                snap[t] = rows[0]
            return snap
        finally:
            conn.close()

    # ---------- shrinking and reproduction ----------
    def reproduce(self, atk, rule_ids, tries=10, keep=None):
        hits = 0
        for _ in range(tries):
            v, trace, _ = self.run_attack(atk)
            if any(x["rule"] in rule_ids for x in v):
                hits += 1
                if keep is not None and "trace" not in keep:
                    keep["trace"] = [t for t in trace if t["tag"] != "setup"][-40:]
                    keep["evidence"] = next(x.get("evidence") for x in v if x["rule"] in rule_ids)
        return hits / tries

    def shrink(self, atk, rule_ids):
        if atk["family"] in ("burst_multi", "burst_same", "variants"):
            for n in range(2, atk["n"]):
                smaller = dict(atk, n=n)
                for _ in range(3):
                    v, _, _ = self.run_attack(smaller)
                    if any(x["rule"] in rule_ids for x in v):
                        return smaller
        if atk["family"] == "pairs":
            for k in range(1, atk.get("k", 4)):
                smaller = dict(atk, k=k)
                for _ in range(3):
                    v, _, _ = self.run_attack(smaller)
                    if any(x["rule"] in rule_ids for x in v):
                        return smaller
        return atk

    def search(self, attacks, max_seconds=900, shrink=True, repro_tries=10):
        t0 = time.time()
        findings = {}
        executed = []
        for atk in attacks:
            if time.time() - t0 > max_seconds:
                self.log(f"  time budget reached after {len(executed)} attacks")
                break
            try:
                viol, trace, note = self.run_attack(atk)
            except Exception as e:  # an attack that cannot run is reported, not hidden
                executed.append({"attack": atk, "error": str(e)[:300]})
                self.log(f"  ! {atk} -> error {str(e)[:120]}")
                continue
            executed.append({"attack": atk, "violations": [v["rule"] for v in viol], "note": note})
            for v in viol:
                key = (v["rule"], atk["family"], atk.get("op") or tuple(atk.get("ops", [])))
                if key in findings:
                    continue
                findings[key] = {"rule": v["rule"], "text": v["text"], "kind": v["kind"],
                                 "attack": atk, "evidence": v.get("evidence"),
                                 "trace": [t for t in trace if t["tag"] != "setup"][-40:]}
                self.log(f"  + {v['rule']} via {atk['family']} {atk.get('op') or atk.get('ops')}")
        # shrink + reproduction rate for each distinct finding
        for key, f in findings.items():
            if shrink:
                f["minimal_attack"] = self.shrink(f["attack"], {f["rule"]})
            else:
                f["minimal_attack"] = f["attack"]
            keep = {}
            f["reproduction_rate"] = self.reproduce(f["minimal_attack"], {f["rule"]}, tries=repro_tries, keep=keep)
            if keep:
                f["trace"], f["evidence"] = keep["trace"], keep["evidence"]
        # a finding that never reproduces on a fresh world is not reported as a defect ;
        # it is kept separately as "unconfirmed" so nothing is hidden
        confirmed = [f for f in findings.values() if f.get("reproduction_rate", 1) > 0]
        unconfirmed = [f for f in findings.values() if f.get("reproduction_rate", 1) == 0]
        return {"findings": confirmed, "unconfirmed": unconfirmed, "executed": executed,
                "seconds": round(time.time() - t0, 1), "runs": self.runs, "instances": self.instances}
