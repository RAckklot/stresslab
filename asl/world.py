"""Drives the app under test: actor sign-up/login, fixtures, operations, and
barrier-synchronised concurrent bursts. Every request is recorded in a trace
with secrets redacted."""
import asyncio
import copy
import json
import time

import httpx

from .profile import render

SECRET_KEYS = {"password", "token", "card_token", "access_token", "secret"}
MAX_REQUESTS = 5000  # hard per-run request budget (safety)


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("***" if k.lower() in SECRET_KEYS else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


def jpath(data, path):
    cur = data
    for part in str(path).split("."):
        if isinstance(cur, list):
            cur = cur[int(part)]
        elif isinstance(cur, dict):
            cur = cur[part]
        else:
            raise KeyError(path)
    return cur


class World:
    def __init__(self, profile, sandbox, timeout=8.0):
        self.p = profile
        self.sb = sandbox
        self.timeout = timeout
        self.ctx = {"actors": {}, "my": {}}
        self.trace = []
        self.n_requests = 0
        self.rr = 0

    # ---------- plumbing ----------
    def _inst(self, actor):
        """Each actor is pinned to one instance (like a load balancer with sticky
        sessions); different actors land on different instances."""
        names = list(self.p.actors)
        i = names.index(actor) if actor in names else 0
        return i % len(self.sb.base_urls)

    def _url(self, path, instance=None, actor=None):
        if instance is None:
            instance = self._inst(actor)
        return self.sb.base_urls[instance] + path

    def _ctx_for(self, actor, overlay_actor=None, extra=None):
        c = {k: v for k, v in self.ctx.items() if k not in ("actors", "my")}
        c["actors"] = self.ctx["actors"]
        if actor:
            c["actor"] = self.ctx["actors"][actor]
            c.update(self.ctx["my"].get(actor, {}))
        if overlay_actor:
            c.update(self.ctx["my"].get(overlay_actor, {}))
        if extra:
            c.update(render(extra, c))
        return c

    def _headers(self, actor):
        h = {"content-type": "application/json"}
        if actor and self.ctx["actors"].get(actor, {}).get("token"):
            h["authorization"] = "Bearer " + self.ctx["actors"][actor]["token"]
        return h

    def _record(self, actor, name, method, path, body, status, text, t0, t1, tag=""):
        try:
            parsed = json.loads(text) if text else None
        except Exception:
            parsed = None
        self.trace.append({
            "t0": round(t0, 4), "t1": round(t1, 4), "actor": actor, "op": name, "method": method,
            "path": path, "body": redact(body), "status": status,
            "resp": redact(parsed) if parsed is not None else (text or "")[:300], "tag": tag,
        })

    def _budget(self, n=1):
        self.n_requests += n
        if self.n_requests > MAX_REQUESTS:
            raise RuntimeError("request budget exceeded (safety limit)")

    def build(self, spec, actor, overlay_actor=None, extra=None):
        c = self._ctx_for(actor, overlay_actor, extra)
        method = spec.get("method", "GET")
        path = render(spec["path"], c)
        body = render(spec.get("body"), c) if spec.get("body") is not None else None
        query = render(spec.get("query"), c) if spec.get("query") else None
        return method, path, body, query

    def _save(self, spec, actor, data):
        for key, p in (spec.get("save") or {}).items():
            try:
                v = jpath(data, p)
            except Exception:
                continue
            self.ctx[key] = v
            if actor:
                self.ctx["my"].setdefault(actor, {})[key] = v

    # ---------- sequential calls ----------
    def call(self, name, spec, actor, overlay_actor=None, extra=None, tag="", instance=None):
        self._budget()
        method, path, body, query = self.build(spec, actor, overlay_actor, extra)
        t0 = time.time()
        try:
            who = actor or (extra or {}).get("actor", {}).get("name")
            r = httpx.request(method, self._url(path, instance, who), json=body, params=query,
                              headers=self._headers(actor), timeout=self.timeout)
            status, text = r.status_code, r.text
        except httpx.TimeoutException:
            status, text = -1, "client timeout"
        except httpx.HTTPError as e:
            status, text = -2, f"transport error: {type(e).__name__}"
        t1 = time.time()
        self._record(actor, name, method, path, body, status, text, t0, t1, tag)
        data = None
        try:
            data = json.loads(text)
        except Exception:
            pass
        if 200 <= status < 300 and data is not None:
            self._save(spec, actor, data)
        return status, data

    def setup(self):
        """Register and log in every actor, then run fixtures."""
        reg, login = self.p.auth["register"], self.p.auth["login"]
        for name, a in self.p.actors.items():
            self.ctx["actors"][name] = dict(a, name=name)
            st, data = self.call("register", reg, None, extra={"actor": self.ctx["actors"][name]}, tag="setup")
            if st >= 300 or st < 0:
                raise RuntimeError(f"register {name} failed: {st} {data}")
            if a.get("promote"):
                # sandbox-only: grant the role directly in the throwaway database when the app has no
                # public way to create a privileged account (the real app would use an operator tool)
                import psycopg
                pr = a["promote"]
                with psycopg.connect(self.sb.db_url, autocommit=True) as c:
                    c.execute(f"update {pr['table']} set {pr['column']} = %s where lower(email) = lower(%s)",
                              (pr["value"], a["email"]))
            st, data = self.call("login", login, None, extra={"actor": self.ctx["actors"][name]}, tag="setup")
            if st >= 300 or st < 0:
                raise RuntimeError(f"login {name} failed: {st} {data}")
            self.ctx["actors"][name]["token"] = jpath(data, login.get("token", "token"))
            for key, p in (login.get("save") or {}).items():
                try:
                    self.ctx["actors"][name][key] = jpath(data, p)
                except Exception:
                    pass
        for step in self.p.fixtures:
            self.run_step(step, tag="fixture")
        self.session_portable = None
        if len(self.sb.base_urls) > 1:
            # does a login made on one instance work on another? (stateless sessions)
            a = next(iter(self.p.actors))
            probe = self.p.auth.get("probe") or self.p.app.get("ready")
            other = (self._inst(a) + 1) % len(self.sb.base_urls)
            try:
                r = httpx.request(probe.get("method", "GET"), self.sb.base_urls[other] + probe["path"],
                                  headers=self._headers(a), timeout=self.timeout)
                self.session_portable = r.status_code not in (401, 403)
            except httpx.HTTPError:
                self.session_portable = False

    def run_step(self, step, tag="", actor=None):
        """A step is either {op: name, as: actor, with: {...}} or an inline request."""
        actor = step.get("as", actor)
        if "op" in step:
            spec = copy.deepcopy(self.p.operations[step["op"]])
            if step.get("save"):
                spec["save"] = step["save"]
            name = step["op"]
        else:
            spec, name = step, step.get("name", "fixture")
        st, data = self.call(name, spec, actor, extra=step.get("with"), tag=tag)
        if step.get("expect_ok", tag in ("fixture", "attack-setup")) and not (200 <= st < 300):
            raise RuntimeError(f"step {name} as {actor} failed: {st} {json.dumps(data)[:200]}")
        return st, data

    # ---------- concurrent burst ----------
    def burst(self, calls, tag="burst"):
        """calls: list of (name, spec, actor, overlay_actor, extra). Fired together."""
        from . import search as _s
        if _s.SERIAL_MODE:  # reference run: same calls, one at a time, in the listed order
            if _s.ORDER is not None:  # adjudication only: try another serial order
                calls = _s.ORDER(list(calls))
            out = []
            for (n, s, a, o, e) in calls:
                st, data = self.call(n, s, a, o, e, tag=tag)
                out.append((n, a, st, data))
            return out
        self._budget(len(calls))
        built = [(n, s, a, o, e, *self.build(s, a, o, e)) for (n, s, a, o, e) in calls]
        nurls = len(self.sb.base_urls)

        async def go():
            gate = asyncio.Event()
            clients = [httpx.AsyncClient(timeout=self.timeout) for _ in built]
            # warm connections so the gate releases requests, not TCP handshakes
            ready = self.p.app.get("ready", {"path": "/"})["path"]
            await asyncio.gather(*[c.get(self.sb.base_urls[self._inst(it[2])] + ready)
                                   for c, it in zip(clients, built)], return_exceptions=True)

            async def one(i, item):
                name, spec, actor, ov, ex, method, path, body, query = item
                await gate.wait()
                t0 = time.time()
                try:
                    r = await clients[i].request(method, self.sb.base_urls[self._inst(actor)] + path, json=body,
                                                 params=query, headers=self._headers(actor))
                    res = (r.status_code, r.text)
                except httpx.TimeoutException:
                    res = (-1, "client timeout")
                except httpx.HTTPError as e:
                    res = (-2, f"transport error: {type(e).__name__}")
                return item, res, t0, time.time()

            tasks = [asyncio.create_task(one(i, it)) for i, it in enumerate(built)]
            await asyncio.sleep(0.05)
            gate.set()
            out = await asyncio.gather(*tasks)
            await asyncio.gather(*[c.aclose() for c in clients])
            return out

        results = asyncio.run(go())
        out = []
        for item, (status, text), t0, t1 in results:
            name, spec, actor, ov, ex, method, path, body, query = item
            self._record(actor, name, method, path, body, status, text, t0, t1, tag)
            data = None
            try:
                data = json.loads(text)
            except Exception:
                pass
            if 200 <= status < 300 and data is not None:
                self._save(spec, actor, data)
            out.append((name, actor, status, data))
        return out
