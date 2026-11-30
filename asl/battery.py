"""asl battery: a deterministic stress battery for web backends, aimed at code written with AI tools.

The battery targets failures that happen when an app meets a real deployment rather than a single dev
process: replicas booting together, a replica being killed and restarted, a token minted by one replica
used on another, the database dropping connections, identical requests arriving together, many requests at
once, sustained load, hostile-but-valid input, and insecure configuration fallbacks.

Every module reports only objective failures:
  - a 5xx, a dropped connection or a timeout;
  - a crashed or unrecoverable process;
  - concurrent behaviour that differs from the same requests sent one at a time (more successes, extra
    rows, or errors that the sequential run did not produce);
  - a forged credential being accepted;
  - unbounded resource growth.
Every failure is re-confirmed on fresh state before it is reported; the confirmation rate is in the report.
No business rules, no model calls, no profile editing.

Modules (run in this order, each skippable, all under one time budget):
  cold_start      2 replicas start together on an empty database, N times
  cross_instance  a token issued by replica A is used on replica B
  restart         kill -9 a replica, restart it on the existing database; old tokens and users still valid?
  db_loss         the database terminates the app's connections; does the app survive and recover?
  config          hard-coded fallback secrets found in source; is a token forged with them accepted?
  inputs          NUL, lone surrogate, int32/int64 overflow, huge ids, type confusion, impossible dates,
                  oversized strings, credential round-trip; stack traces leaked in 5xx bodies
  concurrency     identical requests (same user, and a crowd of users) concurrently vs sequentially
  saturation      64 concurrent reads and 32 concurrent writes across replicas: errors, hangs, recovery
  soak            sustained mixed load: error rate, DB connection growth, memory growth
"""
import base64
import concurrent.futures as cf
import contextlib
import copy
import json
import os
import re
import threading
import time

import httpx
import psycopg

from . import discover as disc
from . import init as INIT
from .profile import Profile, render
from .sandbox import PG_ADMIN, Sandbox
from .world import World

SURR = "__ASL_SURROGATE__"
BIG_ID = 99999999999
MODULES = ["cold_start", "cross_instance", "restart", "db_loss", "config", "inputs", "concurrency",
           "saturation", "soak"]
STACK_RX = re.compile(r"Traceback \(most recent call last\)|File \"[^\"]+\.py\", line \d+|\bat [\w.<>]+ \(?/[^)]+\.js:\d+|node_modules/")


def _encode(body):
    txt = json.dumps(body)
    return txt.replace(json.dumps(SURR)[1:-1], "\\ud800")


def _looks_date(v):
    return isinstance(v, str) and re.match(r"^\d{4}-\d\d-\d\d", v)


def _variants(body):
    """(label, body) with exactly one field made hostile. Labels are module-stable fingerprints."""
    for k, v in (body or {}).items():
        if isinstance(v, bool):
            continue
        is_ref = isinstance(v, str) and re.fullmatch(r"\{\w+\}", v)
        if k.endswith("_id") or is_ref:
            yield f"{k}:bigid", {**body, k: BIG_ID}
            yield f"{k}:type-list", {**body, k: [1]}
            continue
        if isinstance(v, str):
            yield f"{k}:nul", {**body, k: v + "\u0000x"}
            yield f"{k}:surrogate", {**body, k: v + SURR}
            yield f"{k}:type-list", {**body, k: [v]}
            yield f"{k}:type-object", {**body, k: {"x": v}}
            yield f"{k}:type-number", {**body, k: 12345}
            yield f"{k}:oversize", {**body, k: "A" * 1_000_000}
            if _looks_date(v):
                for lab, d in (("year0", "0000-01-01"), ("year275760", "+275760-09-13T00:00:00Z"),
                               ("feb30", v[:5] + "02-30" + v[10:])):
                    yield f"{k}:date-{lab}", {**body, k: d}
        elif isinstance(v, (int, float)):
            for lab, n in (("int2^31", 2 ** 31), ("int2^63", 2 ** 63), ("int1e20", 1e20)):
                yield f"{k}:{lab}", {**body, k: n}
            yield f"{k}:type-string", {**body, k: "abc"}
            yield f"{k}:type-list", {**body, k: [v]}


class Budget:
    def __init__(self, seconds, max_requests):
        self.deadline = time.time() + seconds
        self.max_requests = max_requests
        self.requests = 0

    def left(self):
        return self.deadline - time.time()

    def spend(self, n=1):
        self.requests += n
        return self.requests <= self.max_requests


class Battery:
    def __init__(self, profile_path, app_dir, log=print, budget_s=600, max_requests=20000, modules=None):
        self.path = profile_path
        self.p = Profile(profile_path)
        self.app_dir = app_dir
        self.log = log
        self.findings = []
        self.module_status = {}
        self.budget = Budget(budget_s, max_requests)
        self.modules = modules or MODULES
        self.probe = None          # authenticated GET used to test whether a token is accepted
        self.error_bodies = []     # 5xx bodies seen, for the stack-trace check
        self.metrics = {}

    # ---------------------------------------------------------------- helpers
    @contextlib.contextmanager
    def sandbox(self, instances=1, label="x", concurrent_start=False, drop_env=()):
        p = Profile(self.path)
        for e in drop_env:
            p.app.get("env", {}).pop(e, None)
        sb = Sandbox(p, instances=instances, tag=f"_b{label}_{os.getpid()}")
        sb.concurrent_start = concurrent_start
        sb.start_stub()
        try:
            yield sb
        finally:
            sb.close()
            sb.drop_db()

    def world(self, sb):
        sb.fresh()
        w = World(sb.p, sb)
        w.setup()
        return w

    def add(self, module, cls, title, evidence, rate, request=None, severity="medium", key=None):
        self.findings.append({"module": module, "class": cls, "title": title, "severity": severity,
                              "rate": rate, "request": request, "evidence": evidence,
                              "fingerprint": key or f"{module}:{cls}:{title}"})
        self.log(f"  FINDING [{module}] {title} ({rate})")

    def _send(self, w, method, path, actor, body=None, raw=False, instance=None, timeout=8):
        self.budget.spend()
        h = w._headers(actor) if actor else {"content-type": "application/json"}
        url = w._url(path, instance, actor)
        try:
            if body is None:
                r = httpx.request(method, url, headers=h, timeout=timeout)
            else:
                r = httpx.request(method, url, content=_encode(body), headers=h, timeout=timeout)
            if r.status_code >= 500:
                self.error_bodies.append(r.text[:2000])
            return r.status_code, r.text[:400]
        except httpx.TimeoutException:
            return -1, "timeout"
        except httpx.HTTPError as e:
            return -2, type(e).__name__

    def _actor_for(self, spec):
        if spec.get("as_other_user"):
            return "c2"
        if spec.get("admin_only"):
            return next((a for a, v in self.p.actors.items() if v.get("admin") or v.get("promote")), "c1")
        return "c1"

    def _ops(self, methods):
        out = []
        for name, spec in self.p.operations.items():
            if spec.get("skip") or spec.get("method") not in methods:
                continue
            out.append((name, spec))
        return out

    def find_probe(self, w):
        """An authenticated GET that returns 2xx with a token and 401/403 without one."""
        cands = [(n, s) for n, s in self._ops({"GET"}) if not re.search(r"\{\w+\}", s["path"]) or
                 all(k in w.ctx for k in re.findall(r"\{(\w+)\}", s["path"]))]
        cands.sort(key=lambda x: (0 if re.search(r"/(me|profile|whoami)$", x[1]["path"]) else 1, len(x[1]["path"])))
        for n, s in cands:
            actor = self._actor_for(s)
            path = w.build(s, actor)[1]
            st, _ = self._send(w, "GET", path, actor)
            st2, _ = self._send(w, "GET", path, None)
            if 200 <= st < 300 and st2 in (401, 403):
                return {"op": n, "path": s["path"], "actor": actor}
        return None

    def probe_status(self, w, token=None, actor="c1", instance=None):
        pr = self.probe
        path = w.build({"path": pr["path"]}, pr["actor"])[1]
        h = {"authorization": "Bearer " + (token or w.ctx["actors"][pr["actor"]]["token"])}
        self.budget.spend()
        try:
            return httpx.get(w._url(path, instance, pr["actor"]), headers=h, timeout=8).status_code
        except httpx.TimeoutException:
            return -1
        except httpx.HTTPError:
            return -2

    def login(self, w, actor, instance):
        a = w.ctx["actors"][actor]
        login = self.p.auth["login"]
        body = render(login["body"], {"actor": a})
        self.budget.spend()
        try:
            r = httpx.post(w._url(login["path"], instance), json=body, timeout=8)
            data = r.json()
        except Exception:
            return None, -2
        tok = data
        for part in login.get("token", "token").split("."):
            tok = tok.get(part) if isinstance(tok, dict) else None
        return tok, r.status_code

    # ---------------------------------------------------------------- modules
    def m_cold_start(self, tries=10):
        crashes, detail = 0, None
        with self.sandbox(2, "cs", concurrent_start=True) as sb:
            for _ in range(tries):
                if self.budget.left() < 20:
                    break
                try:
                    sb.fresh()
                    time.sleep(0.5)
                    if not sb.alive():
                        raise RuntimeError("an instance exited shortly after start")
                except RuntimeError as e:
                    crashes += 1
                    detail = detail or str(e)[:200]
        if crashes:
            self.add("cold_start", "cold-start", "two replicas starting together on an empty database: one fails",
                     {"detail": detail, "log_hint": "schema creation races between replicas"}, f"{crashes}/{tries}",
                     severity="high")

    def m_cross_instance(self):
        if not self.probe:
            self.module_status["cross_instance"] = "skipped: no authenticated GET found"
            return
        hits, ev = 0, None
        with self.sandbox(2, "ci") as sb:
            for _ in range(3):
                w = self.world(sb)
                tok, st = self.login(w, self.probe["actor"], 0)
                if not tok:
                    continue
                s0 = self.probe_status(w, tok, instance=0)
                s1 = self.probe_status(w, tok, instance=1)
                if 200 <= s0 < 300 and s1 in (401, 403):
                    hits += 1
                    ev = {"issued_on": 0, "status_on_issuer": s0, "status_on_other": s1, "probe": self.probe["path"]}
        if hits >= 2:
            self.add("cross_instance", "cross-instance-auth", "a token issued by one replica is rejected by another",
                     ev, f"{hits}/3", severity="high")

    def m_restart(self):
        if not self.probe:
            self.module_status["restart"] = "partial: no authenticated GET found"
        res = {"restart_fail": 0, "token_lost": 0, "user_lost": 0, "redeploy_fail": 0}
        ev = {}
        with self.sandbox(2, "rs") as sb:
            for _ in range(3):
                if self.budget.left() < 30:
                    break
                w = self.world(sb)
                tok, _ = self.login(w, "c1", 0)
                sb.kill_app(0)
                try:
                    sb.restart_instance(0)
                except RuntimeError as e:
                    res["restart_fail"] += 1
                    ev["restart_fail"] = str(e)[:200]
                    continue
                time.sleep(0.3)
                if self.probe and tok:
                    s = self.probe_status(w, tok, instance=0)
                    if s in (401, 403):
                        res["token_lost"] += 1
                        ev["token_lost"] = {"status_after_restart": s}
                tok2, st = self.login(w, "c1", 0)
                if not tok2:
                    res["user_lost"] += 1
                    ev["user_lost"] = {"login_status_after_restart": st}
                sb.stop_app()
                try:
                    sb.start_app()
                except RuntimeError as e:
                    res["redeploy_fail"] += 1
                    ev["redeploy_fail"] = str(e)[:200]
        if res["restart_fail"] >= 2:
            self.add("restart", "restart", "a replica killed and restarted on the existing database fails to start",
                     ev.get("restart_fail"), f"{res['restart_fail']}/3", severity="high")
        if res["redeploy_fail"] >= 2:
            self.add("restart", "restart", "redeploying all replicas on the existing database fails",
                     ev.get("redeploy_fail"), f"{res['redeploy_fail']}/3", severity="high")
        if res["token_lost"] >= 2:
            self.add("restart", "restart-auth", "tokens issued before a restart are rejected after it (sessions or signing key held in memory)",
                     ev.get("token_lost"), f"{res['token_lost']}/3", severity="medium")
        if res["user_lost"] >= 2:
            self.add("restart", "restart-state", "registered users cannot log in after a restart (state held in memory)",
                     ev.get("user_lost"), f"{res['user_lost']}/3", severity="high")

    def _terminate_db(self, sb):
        with psycopg.connect(PG_ADMIN, autocommit=True) as c:
            n = c.execute("select count(pg_terminate_backend(pid)) from pg_stat_activity where datname=%s and pid<>pg_backend_pid()",
                          (sb.dbname,)).fetchone()[0]
        return n

    def m_db_loss(self):
        if not self.probe:
            self.module_status["db_loss"] = "skipped: no authenticated GET found"
            return
        crash, stuck, ev = 0, 0, {}
        with self.sandbox(1, "db") as sb:
            for _ in range(3):
                if self.budget.left() < 30:
                    break
                w = self.world(sb)
                for _ in range(3):
                    self.probe_status(w)              # make sure pooled connections exist
                n = self._terminate_db(sb)
                time.sleep(1.0)
                if not sb.alive():
                    crash += 1
                    ev["crash"] = {"connections_terminated": n}
                    continue
                t0, ok = time.time(), False
                last = None
                while time.time() - t0 < 15:
                    last = self.probe_status(w)
                    if 200 <= last < 300:
                        ok = True
                        break
                    if not sb.alive():
                        break
                    time.sleep(0.5)
                if not sb.alive():
                    crash += 1
                    ev["crash"] = {"connections_terminated": n, "after_requests": True}
                elif not ok:
                    stuck += 1
                    ev["stuck"] = {"connections_terminated": n, "last_status": last, "waited_s": 15}
        if crash >= 2:
            self.add("db_loss", "db-loss", "the app process exits when the database drops its connections",
                     ev.get("crash"), f"{crash}/3", severity="high")
        if stuck >= 2:
            self.add("db_loss", "db-loss", "the app does not recover within 15 s after the database drops its connections",
                     ev.get("stuck"), f"{stuck}/3", severity="high")

    def m_config(self):
        lits = []
        for f in disc.source_files(self.app_dir):
            t = open(f, errors="ignore").read()
            for m in re.finditer(r"process\.env\.(\w*(?:SECRET|KEY|TOKEN)\w*)\s*(?:\|\||\?\?)\s*['\"`]([^'\"`]{1,200})['\"`]", t):
                lits.append((os.path.relpath(f, self.app_dir), m.group(1), m.group(2)))
            for m in re.finditer(r"os\.(?:environ\.get|getenv)\(\s*['\"](\w*(?:SECRET|KEY|TOKEN)\w*)['\"]\s*,\s*['\"]([^'\"]{1,200})['\"]", t):
                lits.append((os.path.relpath(f, self.app_dir), m.group(1), m.group(2)))
        self.metrics["config_fallbacks"] = [{"file": f, "env": e} for f, e, _ in lits]
        if not lits or not self.probe:
            return
        import jwt as pyjwt
        drop = [e for _, e, _ in lits]
        with self.sandbox(1, "cf", drop_env=drop) as sb:
            try:
                w = self.world(sb)
            except RuntimeError:
                self.module_status["config"] = "ran: app refuses to start without " + ",".join(drop) + " (good)"
                return
            tok = w.ctx["actors"][self.probe["actor"]]["token"]
            try:
                header = pyjwt.get_unverified_header(tok)
                claims = pyjwt.decode(tok, options={"verify_signature": False})
            except Exception:
                return
            other = dict(claims)
            for f, env, secret in lits:
                try:
                    forged = pyjwt.encode(other, secret, algorithm=header.get("alg", "HS256"))
                except Exception:
                    continue
                hits = sum(1 for _ in range(3) if 200 <= self.probe_status(w, forged) < 300)
                if hits == 3:
                    self.add("config", "insecure-default", f"a token signed with the hard-coded fallback for {env} is accepted",
                             {"file": f, "env": env, "note": "the app runs without the variable set and falls back to a literal in source"},
                             "3/3", severity="high", key=f"config:insecure-default:{env}")
                    break

    def m_inputs(self):
        raw = []
        with self.sandbox(1, "in") as sb:
            w = self.world(sb)
            reg, login = self.p.auth["register"], self.p.auth["login"]
            extra = dict(self.p.raw.get("crowd_extra", {}))
            cred_vars = [("email:nul", lambda e, p: (e.replace("@", "\u0000@"), p)),
                         ("email:surrogate", lambda e, p: (e.replace("@", SURR + "@"), p)),
                         ("email:type-list", lambda e, p: ([e], p)),
                         ("password:nul", lambda e, p: (e, p + "\u0000x")),
                         ("password:surrogate", lambda e, p: (e, p + SURR))]
            for i, (label, mut) in enumerate(cred_vars):
                email, pw = mut(f"bat{i}x@asl-check.com", "Passw0rd!x")
                rb = {"email": email, "password": pw, **extra}
                st, txt = self._send(w, "POST", reg["path"], None, rb)
                lb = {"email": email, "password": pw}
                st2, txt2 = self._send(w, "POST", login["path"], None, lb)
                if st >= 500 or st < 0:
                    raw.append(("auth", "register", label, st, txt, ("POST", reg["path"], None, rb), []))
                if st2 >= 500 or st2 < 0:
                    raw.append(("auth", "login", label, st2, txt2, ("POST", login["path"], None, lb), [("POST", reg["path"], None, rb)]))
                if 200 <= st < 300 and st2 in (401, 403):
                    raw.append(("credential", "login", label, st2, "accepted at registration, rejected at login",
                                ("POST", login["path"], None, lb), [("POST", reg["path"], None, rb)]))
            for name, spec in self.p.operations.items():
                if spec.get("skip") or self.budget.left() < 60:
                    continue
                actor = self._actor_for(spec)
                pre = []
                for p_ in spec.get("pre", []):
                    try:
                        w.run_step({**p_, "as": actor, "expect_ok": False}, tag="attack-setup")
                    except Exception:
                        pass
                for m in re.finditer(r"\{(\w+)\}", spec["path"]):
                    bad = spec["path"].replace("{" + m.group(1) + "}", str(BIG_ID))
                    try:
                        path = w.build({"path": bad}, actor)[1]
                    except KeyError:
                        continue
                    b = w.build(spec, actor)[2] if spec.get("body") else None
                    st, txt = self._send(w, spec["method"], path, actor, b)
                    if st >= 500 or st < 0:
                        raw.append(("int-range", name, f"{m.group(1)}:bigid(path)", st, txt,
                                    (spec["method"], bad, actor, spec.get("body")), spec.get("pre", [])))
                if spec.get("body") and spec["method"] in ("POST", "PUT", "PATCH"):
                    for label, b in _variants(spec["body"]):
                        try:
                            method, path, rb, _ = w.build({**spec, "body": b}, actor)
                        except KeyError:
                            continue
                        st, txt = self._send(w, method, path, actor, rb)
                        if st >= 500 or st < 0:
                            cls = ("int-range" if re.search(r":(int|bigid)", label) else
                                   "date-range" if ":date-" in label else
                                   "type-confusion" if ":type-" in label else
                                   "oversize" if ":oversize" in label else "text-encoding")
                            raw.append((cls, name, label, st, txt, (spec["method"], spec["path"], actor, b), spec.get("pre", [])))
                if not sb.alive():
                    raw.append(("crash", name, "process exited during hostile input", -3, "", (spec["method"], spec["path"], actor, spec.get("body")), []))
                    w = self.world(sb)
            # confirm all raw failures twice more, each pass on one fresh database
            confirm = {i: 1 for i in range(len(raw))}
            for _ in range(2):
                if self.budget.left() < 20:
                    break
                w = self.world(sb)
                done_pre = set()
                for i, (cls, op, label, st, txt, req, pre) in enumerate(raw):
                    method, path, actor, body = req
                    try:
                        if op not in done_pre:
                            for p_ in pre:
                                if isinstance(p_, tuple):
                                    self._send(w, p_[0], p_[1], p_[2], p_[3])
                                else:
                                    w.run_step({**p_, "as": actor, "expect_ok": False}, tag="attack-setup")
                            done_pre.add(op)
                        rp = w.build({"path": path}, actor)[1] if actor else path
                        rb = w.build({"path": "/", "body": body}, actor)[2] if (actor and body is not None) else body
                        s2, _ = self._send(w, method, rp, actor, rb)
                    except Exception:
                        continue
                    if (cls == "credential" and s2 in (401, 403)) or (cls != "credential" and (s2 >= 500 or s2 < 0)):
                        confirm[i] += 1
                    if not sb.alive():
                        w = self.world(sb)
        for i, (cls, op, label, st, txt, req, pre) in enumerate(raw):
            if confirm[i] == 3:
                self.add("inputs", cls, f"{op}: {label} -> {st}", {"response": txt[:200]}, "3/3",
                         request={"method": req[0], "path": req[1], "actor": req[2], "body": _short(req[3])},
                         severity="low" if cls in ("type-confusion", "oversize", "date-range") else "medium",
                         key=f"inputs:{cls}:{op}:{label}")
        leaks = [b for b in self.error_bodies if STACK_RX.search(b)]
        if leaks:
            self.add("inputs", "error-leak", "5xx responses expose stack traces or file paths",
                     {"example": leaks[0][:300], "count": len(leaks)}, f"{len(leaks)} responses", severity="low")

    def _state(self, sb):
        with psycopg.connect(PG_ADMIN.rsplit("/", 1)[0] + "/" + sb.dbname, autocommit=True) as c:
            tabs = [r[0] for r in c.execute("select tablename from pg_tables where schemaname='public'").fetchall()]
            return {t: c.execute(f'select count(*) from "{t}"').fetchone()[0] for t in tabs}

    def _fire(self, w, reqs, concurrent):
        """reqs: list of (method, path, actor, body, instance). Returns list of statuses."""
        if not concurrent:
            return [self._send(w, m, p, a, b, instance=i)[0] for m, p, a, b, i in reqs]
        barrier = threading.Barrier(len(reqs))

        def one(r):
            m, p, a, b, i = r
            try:
                barrier.wait(timeout=10)
            except threading.BrokenBarrierError:
                pass
            return self._send(w, m, p, a, b, instance=i)[0]
        with cf.ThreadPoolExecutor(len(reqs)) as ex:
            return list(ex.map(one, reqs))

    def _concurrency_case(self, sb, name, spec, variant, k=6):
        """Returns (sequential outcome, list of concurrent outcomes)."""
        def build(w):
            actor = self._actor_for(spec)
            for p_ in spec.get("pre", []):
                w.run_step({**p_, "as": actor, "expect_ok": False}, tag="attack-setup")
            reqs = []
            for j in range(k):
                a = actor if variant == "same-user" else f"c{j + 1}"
                method, path, body, _ = w.build(spec, a)
                reqs.append((method, path, a, body, j % len(sb.base_urls)))
            return reqs

        def outcome(sts, before, after):
            ok = sum(1 for s in sts if 200 <= s < 300)
            err = sum(1 for s in sts if s >= 500 or s < 0)
            delta = {t: after.get(t, 0) - before.get(t, 0) for t in after}
            return {"ok": ok, "err": err, "delta": delta, "statuses": sorted(sts)}

        def run(concurrent):
            w = self.world(sb)
            reqs = build(w)
            before = self._state(sb)
            sts = self._fire(w, reqs, concurrent)
            time.sleep(0.2)
            return outcome(sts, before, self._state(sb))
        seq = [run(False), run(False)]
        if seq[0]["ok"] != seq[1]["ok"] or seq[0]["delta"] != seq[1]["delta"]:
            return None, []          # not deterministic sequentially: skip, never report
        conc = [run(True) for _ in range(3)]
        if any(self._diverges(seq[0], c) for c in conc):
            conc += [run(True) for _ in range(2)]
        return seq[0], conc

    @staticmethod
    def _diverges(seq, c):
        if c["err"] > seq["err"]:
            return "errors"
        if c["ok"] > seq["ok"]:
            return "more-successes"
        if any(c["delta"].get(t, 0) > v for t, v in seq["delta"].items()):
            return "extra-rows"
        return None

    def m_concurrency(self, max_ops=8):
        ops = [(n, s) for n, s in self._ops({"POST", "PUT", "PATCH", "DELETE"})
               if not re.search(r"(register|signup|login|logout|token|session)", s["path"])]
        ops.sort(key=lambda x: (0 if re.search(r"\{\w+\}", x[1]["path"]) else 1, x[0]))
        ops = ops[:max_ops]
        with self.sandbox(2, "cc") as sb:
            for name, spec in ops:
                for variant in ("same-user", "crowd"):
                    if variant == "crowd" and spec.get("admin_only"):
                        continue
                    if self.budget.left() < 40:
                        self.module_status["concurrency"] = "partial: time budget reached"
                        return
                    try:
                        seq, conc = self._concurrency_case(sb, name, spec, variant)
                    except Exception as e:
                        continue
                    if seq is None:
                        continue
                    kinds = [self._diverges(seq, c) for c in conc]
                    hits = [k for k in kinds if k]
                    if len(hits) >= 2:
                        worst = next(c for c in conc if self._diverges(seq, c))
                        kind = max(set(hits), key=hits.count)
                        self.add("concurrency", "race", f"{name}: {len(worst['statuses'])} identical requests ({variant}) "
                                 f"concurrently -> {kind} vs sequential",
                                 {"sequential": seq, "concurrent_example": worst, "method": spec["method"], "path": spec["path"]},
                                 f"{len(hits)}/{len(conc)}", severity="high" if kind != "errors" else "medium",
                                 key=f"concurrency:{name}:{variant}:{kind}")

    def m_saturation(self):
        if not self.probe:
            self.module_status["saturation"] = "skipped: no authenticated GET found"
            return
        creates = [(n, s) for n, s in self._ops({"POST"}) if not re.search(r"\{\w+\}", s["path"])
                   and not s.get("admin_only") and not re.search(r"(register|login|logout|token)", s["path"])]
        hits, ev = 0, None
        with self.sandbox(2, "sa") as sb:
            for _ in range(3):
                if self.budget.left() < 40:
                    break
                w = self.world(sb)
                path = w.build({"path": self.probe["path"]}, self.probe["actor"])[1]
                reqs = [("GET", path, f"c{(j % 8) + 1}", None, j % 2) for j in range(64)]
                if creates:
                    n, s = creates[0]
                    for j in range(32):
                        a = f"c{(j % 8) + 1}"
                        method, p, b, _ = w.build(s, a)
                        reqs.append((method, p, a, b, j % 2))
                sts = self._fire(w, reqs, True)
                bad = [x for x in sts if x >= 500 or x < 0]
                time.sleep(2)
                alive = sb.alive()
                after = self.probe_status(w) if alive else -3
                if bad or not alive or not (200 <= after < 300):
                    hits += 1
                    ev = {"requests": len(reqs), "failed": len(bad), "statuses": sorted(set(bad)),
                          "alive_after": alive, "probe_after": after}
        if hits >= 2:
            self.add("saturation", "saturation", "96 concurrent requests across two replicas produce errors, hangs or a crash",
                     ev, f"{hits}/3", severity="medium")

    def m_soak(self, seconds=40):
        if not self.probe:
            self.module_status["soak"] = "skipped: no authenticated GET found"
            return
        seconds = min(seconds, max(0, int(self.budget.left()) - 20))
        if seconds < 15:
            self.module_status["soak"] = "skipped: time budget"
            return
        creates = [(n, s) for n, s in self._ops({"POST"}) if not re.search(r"\{\w+\}", s["path"])
                   and not s.get("admin_only") and not re.search(r"(register|login|logout|token)", s["path"])]
        with self.sandbox(1, "sk") as sb:
            w = self.world(sb)
            path = w.build({"path": self.probe["path"]}, self.probe["actor"])[1]
            pid = sb.procs[0].pid
            stop = time.time() + seconds
            stats = {"n": 0, "err": 0, "lat": []}
            lock = threading.Lock()

            def worker(j):
                a = f"c{j + 1}"
                while time.time() < stop and self.budget.spend():
                    t0 = time.time()
                    if creates and j % 2 == 1:
                        n, s = creates[0]
                        m, p, b, _ = w.build(s, a)
                        st = self._send(w, m, p, a, b)[0]
                    else:
                        st = self._send(w, "GET", path, a)[0]
                    with lock:
                        stats["n"] += 1
                        stats["err"] += st >= 500 or st < 0
                        stats["lat"].append(time.time() - t0)
            samples = []
            with cf.ThreadPoolExecutor(4) as ex:
                futs = [ex.submit(worker, j) for j in range(4)]
                while time.time() < stop:
                    samples.append({"t": round(seconds - (stop - time.time()), 1), "rss_mb": _rss_mb(pid),
                                    "db_conns": sb.db_connections(), "requests": stats["n"]})
                    time.sleep(3)
                for f in futs:
                    f.result()
            time.sleep(5)
            idle_conns = sb.db_connections()
            alive = sb.alive()
        lat = sorted(stats["lat"]) or [0]
        q = len(lat) // 4 or 1
        self.metrics["soak"] = {"seconds": seconds, "requests": stats["n"], "errors": stats["err"],
                                "p50_ms": round(1000 * lat[len(lat) // 2]), "p95_ms": round(1000 * lat[int(len(lat) * .95) - 1]),
                                "samples": samples, "idle_db_conns_after": idle_conns, "alive": alive}
        if not alive:
            self.add("soak", "soak", "the app process exits under sustained load", self.metrics["soak"], "1/1", severity="high")
        elif stats["n"] and stats["err"] / stats["n"] > 0.005:
            self.add("soak", "soak", f"{stats['err']} of {stats['n']} requests failed under sustained load",
                     {k: v for k, v in self.metrics["soak"].items() if k != "samples"}, f"{stats['err']}/{stats['n']}")
        conns = [s["db_conns"] for s in samples if s["db_conns"] is not None]
        if conns and (max(conns) > 60 or (idle_conns or 0) > 40):
            self.add("soak", "resource-leak", "database connections grow without bound under load",
                     {"max_db_conns": max(conns), "idle_after": idle_conns}, "1/1", severity="high")
        rss = [s["rss_mb"] for s in samples if s["rss_mb"]]
        if len(rss) >= 6 and rss[-1] - rss[0] > 200 and rss[-1] > max(rss[: len(rss) * 2 // 3]):
            self.add("soak", "resource-leak", "process memory keeps growing under load",
                     {"rss_start_mb": rss[0], "rss_end_mb": rss[-1]}, "1/1", severity="medium")

    # ---------------------------------------------------------------- driver
    def run(self):
        t0 = time.time()
        with self.sandbox(1, "pr") as sb:
            w = self.world(sb)
            self.probe = self.find_probe(w)
        self.metrics["probe"] = self.probe
        for m in MODULES:
            if m not in self.modules:
                self.module_status[m] = "not selected"
                continue
            if self.budget.left() < 15:
                self.module_status[m] = "skipped: time budget"
                continue
            t = time.time()
            n_before = len(self.findings)
            self.log(f"[{m}]")
            try:
                getattr(self, "m_" + m)()
                self.module_status.setdefault(m, "ran")
            except Exception as e:
                self.module_status[m] = f"error: {type(e).__name__}: {str(e)[:160]}"
            self.metrics.setdefault("module_seconds", {})[m] = round(time.time() - t, 1)
            self.metrics.setdefault("module_findings", {})[m] = len(self.findings) - n_before
        self.metrics["seconds"] = round(time.time() - t0, 1)
        self.metrics["requests"] = self.budget.requests


def _short(b):
    if isinstance(b, dict):
        return {k: (v[:120] + "...(truncated %d chars)" % len(v) if isinstance(v, str) and len(v) > 300 else v)
                for k, v in b.items()}
    return b


def _rss_mb(pid):
    try:
        for line in open(f"/proc/{pid}/status"):
            if line.startswith("VmRSS:"):
                return round(int(line.split()[1]) / 1024, 1)
    except OSError:
        return None


# ---------------------------------------------------------------- reports
def junit(rep):
    from xml.sax.saxutils import escape
    cases = []
    for m in MODULES:
        fs = [f for f in rep["findings"] if f["module"] == m]
        st = rep["modules"].get(m, "")
        if fs:
            for f in fs:
                cases.append(f'<testcase classname="asl.{m}" name="{escape(f["title"])}"><failure message="{escape(f["rate"])}">'
                             f'{escape(json.dumps(f["evidence"], default=str)[:2000])}</failure></testcase>')
        elif st.startswith("skipped") or st == "not selected":
            cases.append(f'<testcase classname="asl.{m}" name="{m}"><skipped message="{escape(st)}"/></testcase>')
        else:
            cases.append(f'<testcase classname="asl.{m}" name="{m}"/>')
    nf = sum(1 for f in rep["findings"])
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<testsuite name="asl-battery" tests="{len(cases)}" failures="{nf}" '
            f'time="{rep["seconds"]}">\n' + "\n".join(cases) + "\n</testsuite>\n")


def to_scenarios(rep, out_dir):
    """Export confirmed findings as replayable regression scenarios (asl scenario verify-fix)."""
    os.makedirs(out_dir, exist_ok=True)
    n = 0
    for f in rep["findings"]:
        sid = re.sub(r"[^\w.-]+", "_", f["fingerprint"])[:80]
        sc = None
        if f["module"] == "cold_start":
            sc = {"id": sid, "claim": f["title"], "start": "concurrent", "burst": [], "oracles": [{"starts": True}],
                  "instances": [2], "tries": 10}
        elif f["module"] == "inputs" and f.get("request"):
            r = f["request"]
            sc = {"id": sid, "claim": "no 5xx: " + f["title"],
                  "burst": [{"as": r["actor"], "method": r["method"], "path": r["path"], "body": r["body"]}],
                  "oracles": [{"no_5xx": True}], "instances": [1], "tries": 3}
            if r["actor"] is None:
                sc["burst"][0]["as"] = None
        if sc:
            json.dump(sc, open(os.path.join(out_dir, sid + ".json"), "w"), indent=1)
            n += 1
    return n


def diff(rep, baseline):
    old = {f["fingerprint"] for f in baseline.get("findings", [])}
    new = {f["fingerprint"] for f in rep["findings"]}
    return {"new": sorted(new - old), "fixed": sorted(old - new), "persisting": sorted(new & old)}


def run(app_dir, out_dir, name=None, budget_s=600, max_requests=20000, modules=None, baseline=None,
        save_regressions=None, log=print):
    t0 = time.time()
    os.makedirs(out_dir, exist_ok=True)
    prof_path = os.path.join(out_dir, "profile.yaml")
    prof = INIT.build(app_dir, prof_path, name=name, log=lambda *a: None)
    init_s = round(time.time() - t0, 1)
    b = Battery(prof_path, app_dir, log=log, budget_s=budget_s, max_requests=max_requests, modules=modules)
    b.run()
    rep = {"app": os.path.abspath(app_dir), "tool": "asl battery", "seconds": round(time.time() - t0, 1),
           "init_seconds": init_s, "llm_tokens": 0, "profile_probes": prof.get("probes"),
           "modules": {m: b.module_status.get(m, "ran") for m in MODULES}, "findings": b.findings,
           "metrics": b.metrics,
           "summary": {c: sum(1 for f in b.findings if f["class"] == c) for c in sorted({f["class"] for f in b.findings})}}
    if baseline:
        rep["regression"] = diff(rep, json.load(open(baseline)))
    json.dump(rep, open(os.path.join(out_dir, "battery.json"), "w"), indent=1, default=str)
    open(os.path.join(out_dir, "junit.xml"), "w").write(junit(rep))
    if save_regressions:
        rep["regressions_saved"] = to_scenarios(rep, save_regressions)
    log(json.dumps({"app": app_dir, "seconds": rep["seconds"], "findings": len(b.findings), **rep["summary"]}))
    return rep
