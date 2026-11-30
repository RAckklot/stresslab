"""asl init — draft a verification profile with no human input.

Supported: Node/Express or Python/FastAPI apps on PostgreSQL that read PORT and DATABASE_URL.
Steps: detect the start command and environment, find routes and request-body fields in source,
boot the app in a sandbox, discover roles from the schema, sign up one actor per role plus a crowd,
then probe each route to learn which role can call it, which resource ids it needs and what it returns.
The result is a profile with generic oracles only (no business rules): health, ownership and role
checks, boundary inputs and the serial-equivalence oracle. Business rules can be added later.
"""
import json
import os
import re
import secrets
import time

import httpx
import yaml

from . import discover as disc
from .profile import Profile
from .sandbox import Sandbox

PW = "Passw0rd!x"
SINGULAR = lambda s: re.sub(r"(ies)$", "y", re.sub(r"(?<!s)s$", "", s))


# ---------------------------------------------------------------- static analysis
def detect_start(app_dir):
    pj = os.path.join(app_dir, "package.json")
    if os.path.exists(pj):
        p = json.load(open(pj))
        start = (p.get("scripts") or {}).get("start", "")
        m = re.search(r"node\s+(\S+)", start)
        if m:
            return ["node", m.group(1)], "node"
        main = p.get("main", "index.js")
        if not os.path.exists(os.path.join(app_dir, main)):
            for cand in ("server.js", "app.js", "index.js", "src/server.js", "src/index.js", "src/app.js", "main.js"):
                if os.path.exists(os.path.join(app_dir, cand)):
                    main = cand
                    break
        return ["node", main], "node"
    for cand in ("main.py", "app.py", "server.py"):
        f = os.path.join(app_dir, cand)
        if os.path.exists(f):
            t = open(f).read()
            if "__main__" in t and "uvicorn" in t:
                return ["python3", cand], "python"
            mod = cand[:-3]
            return ["python3", "-m", "uvicorn", f"{mod}:app", "--host", "127.0.0.1", "--port", "{port}"], "python"
    raise RuntimeError("unsupported app: no package.json or main.py/app.py")


def env_vars(app_dir):
    names = set()
    for f in disc.source_files(app_dir):
        t = open(f, errors="ignore").read()
        names |= set(re.findall(r"process\.env\.([A-Z][A-Z0-9_]+)", t))
        names |= set(re.findall(r"os\.(?:environ\.get|getenv|environ\[)\(?\s*['\"]([A-Z][A-Z0-9_]+)", t))
    return sorted(names)


def body_fields(app_dir):
    """Map (METHOD, path) -> list of (field, type hint) from handler code or pydantic models."""
    out = {}
    models = {}
    texts = {f: open(f, errors="ignore").read() for f in disc.source_files(app_dir)}
    for f, t in texts.items():
        for m in re.finditer(r"class (\w+)\((?:BaseModel|\w*Model)\):\n((?:[ \t]+.*\n|\n)+?)(?=\S)", t):
            fields = re.findall(r"^\s{4}(\w+)\s*:\s*([^=\n]+)", m.group(2), re.M)
            models[m.group(1)] = [(n, ty.strip()) for n, ty in fields]
    for f, t in texts.items():
        lines = t.splitlines()
        idx = []
        is_py = f.endswith(".py")
        for i, line in enumerate(lines):
            if not is_py:
                for _, method, route in disc.ROUTE_JS.findall(line):
                    idx.append((i, method.upper(), route, "js"))
            else:
                for _, method, route in disc.ROUTE_PY.findall(line):
                    idx.append((i, method.upper(), route, "py"))
        for k, (i, method, route, kind) in enumerate(idx):
            end = idx[k + 1][0] if k + 1 < len(idx) else len(lines)
            block = "\n".join(lines[i:end])
            fields = []
            if kind == "js":
                for grp in re.findall(r"\{([^{}]*)\}\s*=\s*(?:req\.body|body\(req\)|\w+\(req\))", block):
                    for x in grp.split(","):
                        x = x.split("=")[0].split(":")[0].strip()
                        if re.fullmatch(r"\w+", x or ""):
                            fields.append((x, ""))
                fields += [(x, "") for x in re.findall(r"req\.body\.(\w+)", block)]
                for alias in re.findall(r"(?:const|let|var)\s+(\w+)\s*=\s*(?:\w+\(req\)|req\.body)", block):
                    fields += [(x, "") for x in re.findall(r"\b" + alias + r"\.(\w+)", block)]
                fields += [(x, "") for x in re.findall(r"\bbody\.(\w+)", block)]
            else:
                sig = re.search(r"def \w+\(([^)]*)\)", block, re.S)
                if sig:
                    for mname in re.findall(r":\s*(\w+)", sig.group(1)):
                        fields += models.get(mname, [])
            seen, uniq = set(), []
            for n, ty in fields:
                if n not in seen:
                    seen.add(n)
                    uniq.append((n, ty))
            out.setdefault((method, route), uniq)
    return out, models


def role_literals(app_dir):
    roles = set()
    for f in disc.source_files(app_dir):
        t = open(f, errors="ignore").read()
        for m in re.findall(r"Literal\[([^\]]+)\]", t):
            roles |= set(re.findall(r"['\"](\w+)['\"]", m))
        for m in re.findall(r"role\s*(?:===|==|!==|!=)\s*['\"](\w+)['\"]", t):
            roles.add(m)
        for m in re.findall(r"roles?\s*[:=]\s*\[([^\]]+)\]", t):
            roles |= set(re.findall(r"['\"](\w+)['\"]", m))
        for m in re.findall(r"CHECK\s*\(\s*role\s+IN\s*\(([^)]+)\)", t, re.I):
            roles |= set(re.findall(r"'(\w+)'", m))
    return sorted(r for r in roles if len(r) < 20)


# ---------------------------------------------------------------- value synthesis
FUTURE = "2027-03-10"


def value_for(name, ty, ctx, role=None, actor=None):
    n = name.lower()
    t = (ty or "").lower()
    if n == "email":
        return actor["email"] if actor else f"x{secrets.token_hex(3)}@asl-check.com"
    if n == "password":
        return PW
    if n == "role":
        return role
    if n.endswith("_id") or n in ("id",):
        res = n[:-3]
        for k in (res, res + "s"):
            if k in ctx:
                return ctx[k]
        return 1
    if "email" in n:
        return ctx.get("_other_email", "crowd2@asl-check.com")
    if n in ("token", "invite_token", "code") and n in ctx:
        return ctx[n]
    if n == "code":
        return "ASL" + secrets.token_hex(3).upper()
    if re.search(r"(check_?in|start|from|begin)", n) and re.search(r"(date|in$|_on$)", n) and "time" not in n:
        return FUTURE
    if re.search(r"(check_?out|end|until|to_date)", n) and re.search(r"(date|out$|_on$)", n) and "time" not in n:
        return "2027-03-12"
    if re.search(r"(deadline|expires|expiry|due|closing|closes|ends?_on|until)", n) and "time" not in n:
        return "2027-06-01T12:00:00Z"
    if re.search(r"(_at|time|datetime)$", n) or "datetime" in t:
        if re.search(r"(end|close|until)", n):
            return "2027-06-01T12:00:00Z"
        return "2027-05-01T09:00:00Z"
    if n in ("date", "day") or t.startswith("date"):
        return FUTURE
    if n in ("hour", "start_hour"):
        return 19
    if re.search(r"(quantity|qty|count|seats|party|guests|tickets|people|size|copies_count)$", n) and "max" not in n:
        return 1 if not re.search(r"seats$", n) else 4
    if re.search(r"(capacity|stock|copies|seat_limit|max_uses|limit|total)", n):
        return 5
    if re.search(r"(price|amount|balance|cents|cost|bid|value)", n):
        return 100
    if "percent" in n:
        return 10
    if n == "plan":
        return "free"
    if "int" in t:
        return 1
    if "bool" in t:
        return False
    return f"asl {name}"


# ---------------------------------------------------------------- probing
def _req(base, method, path, body, token):
    h = {"content-type": "application/json"}
    if token:
        h["authorization"] = "Bearer " + token
    try:
        r = httpx.request(method, base + path, json=body, headers=h, timeout=8)
        try:
            return r.status_code, r.json()
        except Exception:
            return r.status_code, r.text[:200]
    except httpx.HTTPError as e:
        return -2, str(e)


def learn(body, data, ctx):
    """Adjust a request body from a 400/422 error message (field named in the error)."""
    msg = json.dumps(data) if not isinstance(data, str) else data
    b = dict(body)
    # custom error lists: [{field, message}]
    if isinstance(data, dict):
        for key in ("details", "errors", "fields"):
            if isinstance(data.get(key), list) and data[key] and isinstance(data[key][0], dict):
                for d in data[key]:
                    f = d.get("field") or d.get("path") or d.get("param")
                    if isinstance(f, list):
                        f = f[-1]
                    m = str(d.get("message") or d.get("msg") or "")
                    if not isinstance(f, str):
                        continue
                    nums = re.findall(r"-?\d+(?:\.\d+)?", m)
                    if re.search(r"greater than or equal|at least|>=|minimum", m) and nums:
                        b[f] = int(float(nums[0]))
                    elif re.search(r"greater than|> ", m) and nums:
                        b[f] = int(float(nums[0])) + 1
                    elif re.search(r"less than or equal|at most|<=|maximum", m) and nums:
                        b[f] = int(float(nums[0]))
                    elif re.search(r"less than", m) and nums:
                        b[f] = int(float(nums[0])) - 1
                    elif re.search(r"at least \d+ char|min.*length", m) and nums:
                        b[f] = "x" * int(nums[0])
                    elif f not in b:
                        b[f] = value_for(f, m, ctx)
                    elif re.search(r"integer|number", m):
                        b[f] = 1
                    elif re.search(r"date|time", m):
                        b[f] = "2027-05-01T09:00:00Z"
                    else:
                        lits = re.findall(r"'(\w+)'", m)
                        if lits:
                            b[f] = lits[0]
                return b
    # pydantic 422: detail[].loc[-1]
    if isinstance(data, dict) and isinstance(data.get("detail"), list):
        for d in data["detail"]:
            loc = d.get("loc") or []
            f = loc[-1] if loc else None
            if isinstance(f, str):
                typ = d.get("type", "")
                c = d.get("ctx") or {}
                if any(k in c for k in ("ge", "gt", "le", "lt")) and "length" not in typ:
                    lo = c.get("ge", (c["gt"] + 1) if "gt" in c else None)
                    hi = c.get("le", (c["lt"] - 1) if "lt" in c else None)
                    b[f] = lo if lo is not None else hi
                    continue
                if "length" in typ and "min_length" in c:
                    b[f] = "x" * int(c["min_length"])
                    continue
                if f not in b:
                    b[f] = value_for(f, typ, ctx)
                elif "int" in typ:
                    b[f] = 1
                elif "date" in typ:
                    b[f] = "2027-05-01T09:00:00Z" if "time" in typ else FUTURE
                elif "string" in typ:
                    b[f] = str(b[f])
                elif "literal" in typ or "enum" in typ:
                    m = re.findall(r"'(\w+)'", d.get("msg", ""))
                    if m:
                        b[f] = m[0]
        return b
    for f in re.findall(r"[`'\"]?(\b[a-z][a-z0-9_]*)[`'\"]?\s+(?:is required|must|are required|is missing|is invalid|required)", msg):
        if f in ("body", "request", "it", "value", "this", "field", "error"):
            continue
        if f not in b:
            b[f] = value_for(f, "", ctx)
        else:
            v = b[f]
            if isinstance(v, int) and "positive" not in msg:
                b[f] = 2
            elif isinstance(v, str) and re.search(r"integer|number", msg):
                b[f] = 1
            elif isinstance(v, str) and re.search(r"date|ISO|time", msg) and not re.match(r"\d{4}-", v):
                b[f] = "2027-06-01T12:00:00Z" if re.search(r"time|ISO", msg) else FUTURE
            elif isinstance(v, str) and re.search(r"date", msg) and "T" not in v:
                b[f] = v + "T10:00:00Z"
    for f in re.findall(r"one of[^\w]*((?:\w+[, |/or]*)+)", msg)[:1]:
        pass
    return b


def find_key(data, pred, path=""):
    if isinstance(data, dict):
        for k, v in data.items():
            p = f"{path}.{k}" if path else k
            if pred(k, v):
                return p
        for k, v in data.items():
            r = find_key(v, pred, f"{path}.{k}" if path else k)
            if r:
                return r
    return None


def build(app_dir, out_path, name=None, log=print):
    t0 = time.time()
    app_dir = os.path.abspath(app_dir)
    name = name or os.path.basename(app_dir.rstrip("/"))
    start, kind = detect_start(app_dir)
    envs = env_vars(app_dir)
    routes = disc.routes(app_dir)["routes"]
    bodies, models = body_fields(app_dir)
    roles_src = role_literals(app_dir)
    dep_envs = [e for e in envs if e.endswith("_URL") and e != "DATABASE_URL"]
    health = next((r["path"] for r in routes if r["method"] == "GET" and r["path"] in ("/health", "/healthz", "/api/health")), "/")
    env = {"PORT": "{port}", "DATABASE_URL": "{db_url}"}
    # secrets the code reads get a random test value, like a real deployment would provide
    secret_envs = [e for e in envs if re.search(r"(SECRET|(^|_)KEY$|PRIVATE_KEY|SALT|PEPPER)", e)
                   and not re.search(r"(TTL|EXPIR|LIFETIME|HOURS|MINUTES|SECONDS|DAYS|MAX|MIN|COUNT|LIMIT|SIZE|PORT|URL|HOST|ROUNDS)", e)
                   and e not in env]
    for e in secret_envs:
        env[e] = secrets.token_hex(24)
    if kind == "node":
        env["NODE_ENV"] = "production"
    prof = {
        "name": name,
        "app": {"dir": os.path.relpath(app_dir, os.path.dirname(os.path.abspath(out_path))), "start": start,
                "env": env, "ready": {"method": "GET", "path": health}},
        "secret_envs": secret_envs,
        "crowd": 8, "actors": {}, "auth": {}, "fixtures": [], "operations": {}, "rules": [],
        "generated_by": "asl init", "notes": [],
    }
    if dep_envs:
        prof["deps"] = {e.lower(): {"env": e} for e in dep_envs}
    yaml.safe_dump(prof, open(out_path, "w"), sort_keys=False)  # bootstrap file for the sandbox
    p = Profile(out_path)
    sb = Sandbox(p, tag="_init")
    sb.start_stub()
    probes = []
    try:
        sb.fresh()
        base = sb.base_urls[0]
        # roles: from the schema's CHECK constraint, else from source
        conn = sb.ro_conn()
        cons = conn.execute("""select pg_get_constraintdef(c.oid) from pg_constraint c join pg_class t on t.oid=c.conrelid
                               where c.contype='c' and pg_get_constraintdef(c.oid) ilike '%role%'""").fetchall()
        conn.close()
        roles = sorted({r for (d,) in cons for r in re.findall(r"'(\w+)'", d)}) or roles_src
        # auth routes
        reg = next((r for r in routes if r["method"] == "POST" and re.search(r"(register|signup|sign-up|users$)", r["path"])), None)
        login = next((r for r in routes if r["method"] == "POST" and re.search(r"(login|signin|sign-in|token|session)", r["path"])), None)
        if not reg or not login:
            raise RuntimeError("no register/login route found")
        reg_fields = bodies.get((reg["method"], reg["path"].split("/")[-1] and reg["path"]), []) or \
            next((v for (m, pth), v in bodies.items() if m == "POST" and pth.endswith(reg["path"].split("/")[-1])), [])
        extra_names = [n for n, _ in reg_fields if n not in ("email", "password", "role")]
        # pick the default role: the one a plain signup gets
        email = f"probe{secrets.token_hex(2)}@asl-check.com"
        body = {"email": email, "password": PW, **{n: value_for(n, ty, {}) for n, ty in reg_fields if n not in ("email", "password", "role")}}
        st, data = _req(base, "POST", reg["path"], body, None)
        probes.append(("register", st))
        if not 200 <= st < 300:
            # try common extra fields
            for extra in ({"name": "Asl Test"}, {"full_name": "Asl Test"}, {"username": email.split("@")[0]}):
                st, data = _req(base, "POST", reg["path"], {**body, **extra}, None)
                if 200 <= st < 300:
                    extra_names += list(extra)
                    break
        if st == 409:
            st = 201   # the account was created by an earlier attempt; login below decides
        if not 200 <= st < 300:
            raise RuntimeError(f"cannot register: {st} {str(data)[:120]}")
        default_role = None
        rk = find_key(data, lambda k, v: k == "role" and isinstance(v, str))
        if rk:
            cur = data
            for part in rk.split("."):
                cur = cur[part]
            default_role = cur
        st, ldata = _req(base, "POST", login["path"], {"email": email, "password": PW}, None)
        tok_path = find_key(ldata, lambda k, v: k in ("token", "access_token", "accessToken", "jwt") and isinstance(v, str))
        if not tok_path:
            raise RuntimeError(f"login gave no token: {st} {str(ldata)[:120]}")
        id_path = find_key(ldata, lambda k, v: k == "id" and isinstance(v, int))
        extras = {n: value_for(n, "", {}) for n in extra_names}
        privileged = [r for r in roles if r != default_role]
        actors = {}
        for r in privileged:
            actors[r] = {"email": f"{r}@asl-check.com", "password": PW, "admin": True, "extra": {"role": r, **extras}}
        prof["actors"] = actors
        prof["crowd_extra"] = extras
        prof["auth"] = {"register": {"method": "POST", "path": reg["path"],
                                     "body": {"email": "{actor.email}", "password": "{actor.password}", "...": "{actor.extra}"}},
                        "login": {"method": "POST", "path": login["path"],
                                  "body": {"email": "{actor.email}", "password": "{actor.password}"}, "token": tok_path}}
        if id_path:
            prof["auth"]["login"]["save"] = {"id": id_path}
        # sign up the cast on the running app
        cast = {}
        users_table = None
        conn = sb.ro_conn()
        row = conn.execute("""select table_name from information_schema.columns where column_name='email'
                              and table_schema='public' and table_name in
                              (select table_name from information_schema.columns where column_name='role')""").fetchone()
        conn.close()
        users_table = row[0] if row else None
        for aname, a in list(actors.items()) + [(f"c{i}", {"email": f"crowd{i}@asl-check.com", "password": PW, "extra": extras}) for i in (1, 2)]:
            b = {"email": a["email"], "password": PW, **a["extra"]}
            st, rd = _req(base, "POST", reg["path"], b, None)
            if not 200 <= st < 300 and "role" in b:
                b.pop("role")
                st, rd = _req(base, "POST", reg["path"], b, None)
                a["extra"] = {k: v for k, v in a["extra"].items() if k != "role"}
            want = a.get("extra", {}).get("role") or (aname if aname in actors else None)
            got = None
            rk2 = find_key(rd, lambda k, v: k == "role" and isinstance(v, str)) if isinstance(rd, dict) else None
            if rk2:
                cur = rd
                for part in rk2.split("."):
                    cur = cur[part]
                got = cur
            if aname in actors and got != aname and users_table:
                a["promote"] = {"table": users_table, "column": "role", "value": aname}
                import psycopg
                try:
                    with psycopg.connect(sb.db_url, autocommit=True) as c:
                        c.execute(f"update {users_table} set role=%s where lower(email)=lower(%s)", (aname, a["email"]))
                    prof["notes"].append(f"actor {aname}: role set in sandbox DB (app has no self-service role)")
                except psycopg.Error:
                    a.pop("promote", None)
                    a["extra"].pop("role", None)
                    a.pop("admin", None)
                    prof["notes"].append(f"actor {aname}: '{aname}' is not an account role here (kept as a plain second user)")
            st, ld = _req(base, "POST", login["path"], {"email": a["email"], "password": PW}, None)
            cur = ld
            for part in tok_path.split("."):
                cur = cur.get(part) if isinstance(cur, dict) else None
            cast[aname] = {"token": cur, "role": want or default_role, "email": a["email"]}
        # probe routes: resolve creators first, repeat while progress is made
        ctx = {"_other_email": "crowd2@asl-check.com"}
        creators, ops, fixtures = {}, {}, []
        skip = {reg["path"], login["path"]}
        pending = [r for r in routes if r["path"] not in skip and r["path"] != health
                   and not re.search(r"(logout|signout|health)", r["path"])]
        param_re = re.compile(r"[:{](\w+)\}?")
        # state-ending actions (close, cancel, delete, ...) are probed last so they do not block the others
        ending = re.compile(r"(close|cancel|delete|remove|lock|end|finish|archive|return|refund|complete|resolve|withdraw|settle|release)", re.I)
        pending.sort(key=lambda r: (1 if (r["method"] == "DELETE" or ending.search(r["path"])) else 0))
        for _ in range(4):
            progress = False
            for r in list(pending):
                segs = [s for s in r["path"].split("/") if s]
                params = param_re.findall(r["path"])
                tmpl, ok = r["path"], True
                for i, s in enumerate(segs):
                    m = param_re.fullmatch(s)
                    if m:
                        res = SINGULAR(segs[i - 1]) if i else m.group(1)
                        if res not in ctx:
                            ok = False
                            break
                        tmpl = tmpl.replace(s, "{" + res + "}", 1)
                if not ok:
                    continue
                fields = bodies.get((r["method"], r["path"].split("?")[0])) or \
                    next((v for (m, pth), v in bodies.items() if m == r["method"] and pth and r["path"].endswith(pth)), [])
                body = {n: value_for(n, ty, ctx) for n, ty in fields} if r["method"] in ("POST", "PUT", "PATCH") else None
                path = re.sub(r"\{(\w+)\}", lambda mm: str(ctx[mm.group(1)]), tmpl)
                results = {}
                for who in ["c1"] + list(actors) + ["c2"]:
                    st, data = _req(base, r["method"], path, body, cast[who]["token"])
                    tries = 0
                    while st in (400, 422) and body is not None and tries < 4:
                        tries += 1
                        nb = learn(body, data, ctx)
                        if nb == body:
                            break
                        body = nb
                        st, data = _req(base, r["method"], path, body, cast[who]["token"])
                    results[who] = st
                    if 200 <= st < 300:
                        break
                ok_by = next((w for w, st in results.items() if 200 <= st < 300), None)
                pending.remove(r)
                progress = True
                op_name = (r["method"].lower() + "_" + "_".join(s if not param_re.fullmatch(s) else "x" for s in segs))[:48]
                spec = {"method": r["method"], "path": tmpl}
                if body is not None:
                    spec["body"] = {k: ("{" + k[:-3] + "}" if k.endswith("_id") and k[:-3] in ctx else v) for k, v in body.items()}
                if ok_by is None:
                    prof["notes"].append(f"{r['method']} {r['path']}: no role succeeded {results}")
                    spec["skip"] = True
                    ops[op_name] = spec
                    continue
                # remember created resource id
                if r["method"] == "POST" and isinstance(data, dict):
                    # remember codes/tokens a later route may need (e.g. a voucher code to redeem)
                    flat = dict(data)
                    for v in list(data.values()):
                        if isinstance(v, dict):
                            flat.update({k: x for k, x in v.items() if k not in flat})
                    for k, v in flat.items():
                        if re.search(r"(code|token|sku|slug|invite)", k, re.I) and isinstance(v, (str, int)) and k not in ctx:
                            ctx[k] = v
                            short = re.sub(r"^.*_", "", k)
                            ctx.setdefault(short, v)
                    res = SINGULAR(segs[-1]) if not param_re.fullmatch(segs[-1]) else None
                    idp = None
                    if res:
                        idp = find_key(data, lambda k, v: k == "id" and isinstance(v, (int, str))) \
                            or find_key(data, lambda k, v: k in (f"{res}_id", "token") and isinstance(v, (int, str)))
                    if res and idp:
                        cur = data
                        for part in idp.split("."):
                            cur = cur[part]
                        ctx[res] = cur
                        spec["save"] = {res: idp}
                        if res not in creators:
                            creators[res] = (op_name, ok_by)
                            if ok_by != "c1":
                                fixtures.append({"op": op_name, "as": ok_by})
                if ok_by == "c2":
                    spec["as_other_user"] = True   # an ordinary user, but not the resource's creator
                elif ok_by != "c1":
                    spec["admin_only"] = True
                    spec["role_rule"] = "ROLE"
                    spec["no_burst"] = r["method"] == "POST" and segs and not param_re.fullmatch(segs[-1])
                spec["_ok_by"] = ok_by
                ops[op_name] = spec
            if not progress:
                break
        for r in pending:
            prof["notes"].append(f"{r['method']} {r['path']}: unresolved path parameter")
        # owner-only: user operations on a resource the same user created
        for name_, spec in ops.items():
            res = re.findall(r"\{(\w+)\}", spec["path"])
            ok_by = spec.pop("_ok_by", None)
            if ok_by == "c1" and res and creators.get(res[-1], (None, None))[1] == "c1":
                spec["owner_only"] = True
                spec["authz_rule"] = "OWNER"
                spec["pre"] = [{"op": creators[res[-1]][0]}]
                if spec["method"] == "GET":
                    spec["leak_marker"] = res[-1]
            elif ok_by == "c1" and res:
                pass
            # numeric / date boundary inputs
            if spec.get("body"):
                nums = [k for k, v in spec["body"].items() if isinstance(v, int) and not k.endswith("_id")]
                if nums:
                    spec["numeric"] = nums
                dates = [k for k, v in spec["body"].items() if isinstance(v, str) and re.match(r"\d{4}-\d\d-\d\d", v)]
                if dates:
                    spec["boundary"] = {k: ["2027-02-30" if len(spec["body"][k]) == 10 else "2027-02-30T10:00:00Z",
                                            "9999-12-31T23:59:59-05:00", "0000-01-01"] for k in dates}
                ids = [k for k, v in spec["body"].items() if k.endswith("_id")]
                for k in ids:
                    spec.setdefault("boundary", {})[k] = [99999999999, -1]
        # creators used by user-level operations become fixtures if a privileged role made them
        prof["fixtures"] = fixtures
        prof["operations"] = ops
        prof["rules"] = [
            {"id": "OWNER", "origin": "generic", "confirmed": True, "kind": "authz",
             "text": "A user cannot act on or read another user's resource"},
            {"id": "ROLE", "origin": "generic", "confirmed": True, "kind": "authz",
             "text": "Routes only a privileged role can use refuse ordinary users"}]
        prof["init_seconds"] = round(time.time() - t0, 1)
        prof["probes"] = {"roles": roles, "default_role": default_role, "routes": len(routes),
                          "operations": len(ops), "working": sum(1 for o in ops.values() if not o.get("skip")),
                          "fixtures": len(fixtures)}
    finally:
        sb.close()
    yaml.safe_dump(prof, open(out_path, "w"), sort_keys=False)
    log(json.dumps({"profile": out_path, **prof.get("probes", {}), "seconds": prof.get("init_seconds")}))
    return prof
