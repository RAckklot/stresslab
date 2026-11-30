"""Deterministic oracles. Verdicts come from read-only SQL over the app's own
database, the dependency stub's ledger, HTTP status codes and process state —
never from a language model."""
import json


def _jsonable(v):
    try:
        json.dumps(v)
        return v
    except TypeError:
        return str(v)


def check_rules(sandbox, profile, only=None):
    """Evaluate every confirmed state rule. Returns a list of violations."""
    out = []
    conn = sandbox.ro_conn()
    try:
        for r in profile.confirmed_rules():
            if only and r["id"] not in only:
                continue
            kind = r.get("kind", "sql")
            if kind == "sql":
                try:
                    cur = conn.execute(r["sql"])
                    rows = cur.fetchall()
                    cols = [d.name for d in cur.description] if cur.description else []
                except Exception as e:
                    out.append({"rule": r["id"], "text": r["text"], "kind": "rule_error",
                                "evidence": f"rule query failed: {e}"})
                    conn.rollback() if not conn.autocommit else None
                    continue
                if rows:
                    out.append({"rule": r["id"], "text": r["text"], "kind": "state",
                                "evidence": [dict(zip(cols, map(_jsonable, row))) for row in rows[:10]],
                                "n_rows": len(rows)})
            elif kind == "sql_eq_stub":
                val = conn.execute(r["sql"]).fetchone()[0] or 0
                led = sandbox.stub_ledger()
                want = led.get(r.get("stub", "total"), 0)
                rel = r.get("relation", "==")
                bad = float(val) > float(want) if rel == "<=" else float(val) != float(want)
                if bad:
                    out.append({"rule": r["id"], "text": r["text"], "kind": "state",
                                "evidence": {"app_value": _jsonable(val), "provider_value": want,
                                             "difference": float(val) - float(want)}})
    finally:
        conn.close()
    return out


def health(trace, sandbox, since=0, baseline_conns=None):
    """Generic failures that need no business rule: unhandled server errors,
    crashed processes, hung requests and leaked database connections."""
    out = []
    def handled(t):
        # a 502/503/504 with a JSON error body during an injected dependency fault is the app reporting the
        # dependency's failure, which is correct behaviour, not an unhandled error 
        return t["status"] in (502, 503, 504) and isinstance(t.get("resp"), dict) and t["tag"] in ("fault", "burst", "attack")
    errs = [t for t in trace[since:] if t["status"] >= 500 and t["tag"] != "setup" and not handled(t)]
    if errs:
        out.append({"rule": "H1", "text": "Server returns 5xx (unhandled error) under these operations",
                    "kind": "health", "evidence": errs[:5], "n": len(errs)})
    if not sandbox.alive():
        out.append({"rule": "H2", "text": "Application process crashed", "kind": "health", "evidence": None})
    hung = [t for t in trace[since:] if t["status"] == -1 and t["tag"] not in ("fault",)]
    if hung:
        out.append({"rule": "H3", "text": "Requests hang past the client timeout", "kind": "health",
                    "evidence": hung[:5], "n": len(hung)})
    if baseline_conns is not None:
        now = sandbox.db_connections()
        if now > baseline_conns + 20:
            out.append({"rule": "H4", "text": "Database connections grow after the workload ends (leak)",
                        "kind": "health", "evidence": {"before": baseline_conns, "after": now}})
    return out
