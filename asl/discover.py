"""Discovery: find HTTP routes and outbound dependencies in source, read the
database schema the app created, and propose candidate business rules for the
customer to confirm. Proposals are labelled 'inferred' until confirmed."""
import os
import re

ROUTE_JS = re.compile(r"\b(\w+)\.(get|post|put|patch|delete)\(\s*['\"`](/[^'\"`]*)['\"`]")
MOUNT_CALL_JS = re.compile(r"\bapp\.use\(\s*['\"`]([^'\"`]+)['\"`]\s*,\s*(\w+)\(")
MOUNT_JS = re.compile(r"\bapp\.use\(\s*['\"`]([^'\"`]+)['\"`]\s*,\s*(\w+)")
REQUIRE_JS = re.compile(r"(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['\"`](\.[^'\"`]+)['\"`]\s*\)")
ROUTE_PY = re.compile(r"@(\w+)\.(get|post|put|patch|delete)\(\s*['\"]([^'\"]+)['\"]")
PREFIX_PY = re.compile(r"(\w+)\s*=\s*APIRouter\([^)]*prefix\s*=\s*['\"]([^'\"]+)['\"]")
INCLUDE_PY = re.compile(r"include_router\(\s*(\w+)(?:\.router)?(?:\s*,\s*prefix\s*=\s*['\"]([^'\"]+)['\"])?")
BODY_JS = re.compile(r"(?:const|let)\s*\{([^}]+)\}\s*=\s*req\.body")
DEP_JS = re.compile(r"fetch\(\s*[`'\"]?\$?\{?(process\.env\.\w+|[A-Z_]+_URL)")
DEP_PY = re.compile(r"os\.(?:environ|getenv)\W+['\"](\w+_URL)['\"]")


def source_files(app_dir):
    for root, dirs, files in os.walk(app_dir):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__", "venv", ".venv")]
        for f in files:
            if f.endswith((".js", ".ts", ".mjs", ".py")):
                yield os.path.join(root, f)


def routes(app_dir):
    found, mounts, deps = [], {}, set()
    texts = {}
    for path in source_files(app_dir):
        try:
            texts[path] = open(path, errors="ignore").read()
        except OSError:
            continue
    # JS mounts: app.use('/api/x', xRouter) where xRouter = require('./routes/x')
    var_to_file = {}
    for path, t in texts.items():
        for var, rel in REQUIRE_JS.findall(t):
            base = os.path.normpath(os.path.join(os.path.dirname(path), rel))
            for cand in (base, base + ".js", os.path.join(base, "index.js")):
                if cand in texts:
                    var_to_file[var] = cand
        for prefix, var in MOUNT_JS.findall(t):
            if var in var_to_file:
                mounts[var_to_file[var]] = prefix.rstrip("/")
        for prefix, fn in MOUNT_CALL_JS.findall(t):
            for p2, t2 in texts.items():
                if re.search(r"function\s+" + fn + r"\s*\(|(?:const|let)\s+" + fn + r"\s*=", t2):
                    mounts[p2] = prefix.rstrip("/")
    py_prefix = {}
    for path, t in texts.items():
        for var, pre in PREFIX_PY.findall(t):
            py_prefix[(path, var)] = pre.rstrip("/")
    for path, t in texts.items():
        rel = os.path.relpath(path, app_dir)
        for line_no, line in enumerate(t.splitlines(), 1):
            for _, method, route in (ROUTE_JS.findall(line) if not path.endswith(".py") else []):
                full = mounts.get(path, "") + (route if route != "/" else "")
                found.append({"method": method.upper(), "path": full or "/", "file": rel, "line": line_no})
            for var, method, route in ROUTE_PY.findall(line):
                pre = py_prefix.get((path, var), "")
                found.append({"method": method.upper(), "path": pre + route, "file": rel, "line": line_no})
        for m in DEP_JS.findall(t) + DEP_PY.findall(t):
            deps.add(m.replace("process.env.", ""))
    seen, uniq = set(), []
    for r in found:
        if (r["method"], r["path"]) not in seen:
            seen.add((r["method"], r["path"]))
            uniq.append(r)
    found = uniq
    bodies = {}
    for path, t in texts.items():
        for m in BODY_JS.findall(t):
            for k in m.split(","):
                k = k.split("=")[0].split(":")[0].strip()
                if k:
                    bodies.setdefault(os.path.relpath(path, app_dir), set()).add(k)
    return {"routes": found, "dependencies": sorted(deps),
            "body_fields": {k: sorted(v) for k, v in bodies.items()}}


COUNTER = re.compile(r"(stock|quantity|qty|capacity|seats?|seat_limit|balance|remaining|available|max_uses|uses|used_count|times_used|credits)", re.I)
START = re.compile(r"(check_in|start|starts_at|start_time|from|begin)", re.I)
END = re.compile(r"(check_out|end|ends_at|end_time|to|until)", re.I)


def schema(conn):
    cols = conn.execute(
        """select table_name, column_name, data_type from information_schema.columns
           where table_schema='public' order by table_name, ordinal_position""").fetchall()
    fks = conn.execute(
        """select tc.table_name, kcu.column_name, ccu.table_name
           from information_schema.table_constraints tc
           join information_schema.key_column_usage kcu on tc.constraint_name=kcu.constraint_name
           join information_schema.constraint_column_usage ccu on tc.constraint_name=ccu.constraint_name
           where tc.constraint_type='FOREIGN KEY' and tc.table_schema='public'""").fetchall()
    uniques = conn.execute(
        """select tc.table_name, string_agg(kcu.column_name, ',')
           from information_schema.table_constraints tc
           join information_schema.key_column_usage kcu on tc.constraint_name=kcu.constraint_name
           where tc.constraint_type in ('UNIQUE','PRIMARY KEY') and tc.table_schema='public'
           group by tc.constraint_name, tc.table_name""").fetchall()
    checks = conn.execute(
        """select conrelid::regclass::text, pg_get_constraintdef(oid) from pg_constraint
           where contype in ('c','x') and connamespace='public'::regnamespace""").fetchall()
    tables = {}
    for t, c, dt in cols:
        tables.setdefault(t, []).append((c, dt))
    return {"tables": tables, "fks": fks, "uniques": uniques, "checks": checks}


def propose(sch):
    """Heuristic rule candidates. Every one needs customer confirmation."""
    props = []
    tables, fks = sch["tables"], sch["fks"]
    for t, cols in tables.items():
        names = [c for c, _ in cols]
        for c, dt in cols:
            if COUNTER.fullmatch(c) or COUNTER.search(c) and dt in ("integer", "bigint", "numeric", "smallint"):
                if dt in ("integer", "bigint", "numeric", "smallint", "double precision", "real"):
                    props.append({"kind": "non_negative", "table": t, "column": c,
                                  "sql": f'select * from "{t}" where "{c}" < 0',
                                  "text": f"{t}.{c} never goes below zero"})
        starts = [c for c in names if START.fullmatch(c) or START.search(c)]
        ends = [c for c in names if END.fullmatch(c) or END.search(c)]
        parent = [(col, pt) for (tt, col, pt) in fks if tt == t]
        if starts and ends and parent:
            s, e = starts[0], ends[0]
            for col, pt in parent:
                if "user" in col or pt in ("users", "patients", "guests"):
                    continue
                props.append({"kind": "no_overlap", "table": t, "resource": col,
                              "sql": f'select a.*, b.id as other from "{t}" a join "{t}" b on a."{col}"=b."{col}" '
                                     f'and a.id<b.id and a."{s}"<b."{e}" and b."{s}"<a."{e}"',
                              "text": f"two {t} rows for the same {col} never overlap in time "
                                      "(confirm which statuses count as active)"})
        for col, pt in parent:
            if "user" in col or pt in ("users",):
                continue
            # one active child per parent? (slot booked once, seat taken once)
            if any(x in t for x in ("appointment", "booking", "reservation", "assignment")):
                props.append({"kind": "unique_child", "table": t, "column": col,
                              "sql": f'select "{col}", count(*) from "{t}" group by 1 having count(*) > 1',
                              "text": f"at most one {t} row per {col} (confirm statuses)"})
    # capacity vs sum of children
    for (child, col, parent) in fks:
        pcols = [c for c, _ in tables.get(parent, [])]
        ccols = [c for c, _ in tables.get(child, [])]
        cap = [c for c in pcols if re.search(r"capacity|stock|seat_limit|max_uses|limit", c, re.I)]
        qty = [c for c in ccols if re.search(r"quantity|qty|count|seats|tickets", c, re.I)]
        if cap:
            agg = f'sum(c."{qty[0]}")' if qty else "count(*)"
            props.append({"kind": "within_capacity", "table": parent, "child": child,
                          "sql": f'select p.id, p."{cap[0]}", {agg} as used from "{parent}" p join "{child}" c '
                                 f'on c."{col}"=p.id group by p.id, p."{cap[0]}" having {agg} > p."{cap[0]}"',
                          "text": f"{child} for one {parent} never exceed {parent}.{cap[0]} "
                                  "(confirm which statuses count)"})
    return props
