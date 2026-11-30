"""Executable business rules. Every verdict comes from a deterministic check:
an SQL query that returns violating rows, a comparison with the sandbox providers' own
records, or an HTTP authorisation probe. No language model judges any verdict.

Rule provenance ("source") is always recorded:
  user_confirmed | contract | inferred | observed | ai_assumption | default
Only user_confirmed, contract and default rules can produce a 'confirmed' finding;
inferred and ai_assumption rules produce 'needs confirmation' findings.
"""
import json
import re

CONFIRMED_SOURCES = {"user_confirmed", "contract", "default"}
HTTP_KINDS = {"ownership", "tenant", "role_required", "liveness"}


def _sub(where, alias):
    return where.replace("{t}", alias) if where else None


def sql_for(rule):
    k = rule["kind"]
    t = rule.get("table")
    if k == "no_overlap":
        key = " and ".join(f"a.{c} = b.{c}" for c in rule["key"])
        w = ""
        if rule.get("where"):
            w = f" and {_sub(rule['where'], 'a')} and {_sub(rule['where'], 'b')}"
        return (f"select a.id as a_id, b.id as b_id, {', '.join('a.' + c for c in rule['key'])}, "
                f"a.{rule['start']} as a_start, a.{rule['end']} as a_end, b.{rule['start']} as b_start, b.{rule['end']} as b_end "
                f"from {t} a join {t} b on {key} and a.id < b.id "
                f"and a.{rule['start']} < b.{rule['end']} and b.{rule['start']} < a.{rule['end']}{w}")
    if k == "non_negative":
        return f"select * from {t} where {rule['column']} < 0"
    if k == "unique":
        cols = ", ".join(rule["columns"])
        w = f" where {_sub(rule['where'], t)}" if rule.get("where") else ""
        return f"select {cols}, count(*) as n from {t}{w} group by {cols} having count(*) > 1"
    if k == "max_count":
        g = ", ".join(rule["group"])
        w = f" where {_sub(rule['where'], t)}" if rule.get("where") else ""
        return f"select {g}, count(*) as n from {t}{w} group by {g} having count(*) > {int(rule['limit'])}"
    if k == "custom_sql":
        return rule["sql"]
    return None


def tables_in_rule(rule):
    s = set()
    if rule.get("table"):
        s.add(rule["table"])
    for k in ("sql", "snapshot_sql"):
        if rule.get(k):
            s.update(x.lower() for x in re.findall(r"\b(?:from|join)\s+\"?(\w+)", rule[k], re.I))
    for t in rule.get("tables", []):
        s.add(t)
    return s


def _jsonable(rows):
    return json.loads(json.dumps(rows, default=str))


def evaluate(sb, rules, before_snapshots=None, dep_failed=False):
    """Return list of violations [{rule, rows}] for SQL and provider-backed rules."""
    out = []
    log = None
    for r in rules:
        k = r["kind"]
        if k in HTTP_KINDS:
            continue
        try:
            if k == "payment_consistency":
                if log is None:
                    log = sb.dep_log()
                v = payment_consistency(sb, r, log)
                if v:
                    out.append({"rule": r["id"], "rows": _jsonable(v)})
                continue
            if k == "no_effect_on_dep_failure":
                if dep_failed and before_snapshots is not None:
                    now = sb.query(r["snapshot_sql"])
                    was = before_snapshots.get(r["id"])
                    if _jsonable(now) != was:
                        out.append({"rule": r["id"], "rows": [{"before": was, "after": _jsonable(now)}]})
                continue
            q = sql_for(r)
            if not q:
                continue
            rows = sb.query(q)
            if rows:
                out.append({"rule": r["id"], "rows": _jsonable(rows[:20]), "count": len(rows)})
        except Exception as e:
            out.append({"rule": r["id"], "rows": [], "check_error": str(e)[:300]})
    return out


def snapshots(sb, rules):
    snaps = {}
    for r in rules:
        if r["kind"] == "no_effect_on_dep_failure":
            snaps[r["id"]] = _jsonable(sb.query(r["snapshot_sql"]))
    return snaps


def payment_consistency(sb, r, log):
    charges = {e["id"]: e for e in log if e["type"] == "charge"}
    refunded = {e["charge_id"] for e in log if e["type"] == "refund"}
    live = {cid for cid in charges if cid not in refunded}
    w = f" and {_sub(r['where'], r['table'])}" if r.get("where") else ""
    rows = sb.query(f"select {r['charge_col']} as cid from {r['table']} where {r['charge_col']} is not null{w}")
    db_ids = [x["cid"] for x in rows]
    viol = []
    for cid in sorted(live - set(db_ids)):
        viol.append({"problem": "customer charged, nothing delivered", "charge_id": cid,
                     "amount_cents": charges[cid]["amount_cents"]})
    seen = {}
    for cid in db_ids:
        seen[cid] = seen.get(cid, 0) + 1
    for cid, n in seen.items():
        if cid not in charges:
            viol.append({"problem": "delivered with no matching charge at the provider", "charge_id": cid})
        elif cid in refunded:
            viol.append({"problem": "delivered although the charge was refunded", "charge_id": cid})
        if n > 1 and not r.get("allow_shared_charge"):
            viol.append({"problem": "one charge used for several deliveries", "charge_id": cid, "rows": n})
    if r.get("unpaid_sql"):
        for row in sb.query(r["unpaid_sql"]):
            viol.append({"problem": "delivered without payment", **{k: str(v) for k, v in row.items()}})
    return viol


def load(path):
    with open(path) as f:
        spec = json.load(f)
    for r in spec["rules"]:
        r.setdefault("source", "user_confirmed")
    return spec
