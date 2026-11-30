"""Isolated test environment: throwaway database, app processes run as an
unprivileged user with resource limits, a controllable dependency stub, and a
hard stop. Only loopback targets are allowed.
"""
import os
import pwd
import resource
import signal
import socket
import subprocess
import sys
import time

import httpx
import psycopg

from .profile import render

PG_ADMIN = os.environ.get("ASL_PG_ADMIN", "postgres://postgres@127.0.0.1:5432/postgres")
PG_HOSTPORT = os.environ.get("ASL_PG_HOSTPORT", "127.0.0.1:5432")
RUN_USER = os.environ.get("ASL_RUN_USER", "aslrun")
STOP_FILE = os.environ.get("ASL_STOP_FILE", "/tmp/asl.STOP")
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}


class EmergencyStop(Exception):
    pass


def check_stop():
    if os.path.exists(STOP_FILE):
        raise EmergencyStop(f"emergency stop file present: {STOP_FILE}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _limits():
    # Run the customer's code with no privileges and bounded resources.
    def fn():
        try:
            pw = pwd.getpwnam(RUN_USER)
            os.setgid(pw.pw_gid)
            os.setuid(pw.pw_uid)
        except KeyError:
            pass
        os.setsid()
        gb = 1024 ** 3
        resource.setrlimit(resource.RLIMIT_AS, (48 * gb, 48 * gb))  # Node reserves large virtual ranges for Wasm
        resource.setrlimit(resource.RLIMIT_NOFILE, (4096, 4096))
        resource.setrlimit(resource.RLIMIT_CPU, (600, 600))
    return fn


class Sandbox:
    def __init__(self, profile, instances=1, log_dir="/tmp/asl_logs", tag=""):
        self.p = profile
        self.instances = instances
        self.dbname = f"asl_{profile.name}{tag}"
        self.db_url = f"postgres://postgres@{PG_HOSTPORT}/{self.dbname}"
        self.ports = [free_port() for _ in range(instances)]
        self.procs = []
        self.stub = None
        self.stub_port = None
        self.log_dir = log_dir
        os.makedirs(log_dir, exist_ok=True)
        self.base_urls = [f"http://127.0.0.1:{p}" for p in self.ports]

    # ---------- database ----------
    def reset_db(self):
        with psycopg.connect(PG_ADMIN, autocommit=True) as c:
            c.execute(
                "select pg_terminate_backend(pid) from pg_stat_activity where datname=%s and pid<>pg_backend_pid()",
                (self.dbname,),
            )
            c.execute(f'drop database if exists "{self.dbname}"')
            c.execute(f'create database "{self.dbname}" strategy file_copy')

    def ro_conn(self):
        """Read-only connection used by the oracle: it can never change customer data."""
        c = psycopg.connect(self.db_url, autocommit=True)
        c.execute("set default_transaction_read_only = on")
        return c

    def db_connections(self):
        with psycopg.connect(PG_ADMIN, autocommit=True) as c:
            return c.execute(
                "select count(*) from pg_stat_activity where datname=%s", (self.dbname,)
            ).fetchone()[0]

    # ---------- dependency stub ----------
    def start_stub(self):
        if not self.p.deps:
            return
        self.stub_port = free_port()
        log = open(os.path.join(self.log_dir, f"{self.p.name}_stub.log"), "w")
        self.stub = subprocess.Popen(
            [sys.executable, "-m", "asl.stub", str(self.stub_port)],
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            stdout=log, stderr=subprocess.STDOUT,
        )
        for _ in range(100):
            try:
                httpx.get(f"http://127.0.0.1:{self.stub_port}/__asl/ledger", timeout=0.5)
                return
            except Exception:
                time.sleep(0.05)
        raise RuntimeError("stub did not start")

    def stub_mode(self, mode="ok", delay=0, reset_ledger=False):
        if self.stub_port:
            httpx.post(f"http://127.0.0.1:{self.stub_port}/__asl/mode",
                       json={"mode": mode, "delay": delay, "reset_ledger": reset_ledger}, timeout=5)

    def stub_ledger(self):
        if not self.stub_port:
            return {"count": 0, "total": 0}
        return httpx.get(f"http://127.0.0.1:{self.stub_port}/__asl/ledger", timeout=5).json()

    # ---------- app processes ----------
    def _env(self, port):
        ctx = dict(self.p.vars)
        ctx.update({"port": port, "db_url": self.db_url})
        if self.stub_port:
            ctx["stub_url"] = f"http://127.0.0.1:{self.stub_port}"
        env = {"PATH": os.environ["PATH"], "HOME": "/tmp", "NODE_ENV": "production"}
        env.update({k: str(render(v, ctx)) for k, v in self.p.app.get("env", {}).items()})
        for dep in self.p.deps.values():
            if dep.get("env") and self.stub_port:
                env[dep["env"]] = f"http://127.0.0.1:{self.stub_port}"
        return env

    def _cmd(self, port):
        start = self.p.app["start"]
        if isinstance(start, list):
            return [str(x).replace("{port}", str(port)) for x in start]
        return ["/bin/sh", "-c", start.replace("{port}", str(port))]

    def drop_db(self):
        try:
            with psycopg.connect(PG_ADMIN, autocommit=True) as c:
                c.execute("select pg_terminate_backend(pid) from pg_stat_activity where datname=%s and pid<>pg_backend_pid()",
                          (self.dbname,))
                c.execute(f'drop database if exists "{self.dbname}"')
        except psycopg.Error:
            pass

    def start_app(self, timeout=25):
        self.procs = []
        if getattr(self, "concurrent_start", False):
            # every instance at once on an empty database, the way an orchestrator rolls out replicas
            for i, port in enumerate(self.ports):
                log = open(os.path.join(self.log_dir, f"{self.p.name}_app{i}.log"), "a")
                self.procs.append(subprocess.Popen(self._cmd(port), cwd=self.p.app_dir, env=self._env(port),
                                                   stdout=log, stderr=subprocess.STDOUT, preexec_fn=_limits()))
            for i in range(len(self.ports)):
                self.wait_ready(i, timeout)
            return
        for i, port in enumerate(self.ports):
            log = open(os.path.join(self.log_dir, f"{self.p.name}_app{i}.log"), "a")
            proc = subprocess.Popen(self._cmd(port), cwd=self.p.app_dir, env=self._env(port),
                                    stdout=log, stderr=subprocess.STDOUT, preexec_fn=_limits())
            self.procs.append(proc)
            # first instance creates the schema; wait for it before starting the next
            self.wait_ready(i, timeout)

    def wait_ready(self, i, timeout=25):
        ready = self.p.app.get("ready", {"method": "GET", "path": "/"})
        url = self.base_urls[i] + ready["path"]
        t0 = time.time()
        while time.time() - t0 < timeout:
            if self.procs[i].poll() is not None:
                raise RuntimeError(f"app exited with code {self.procs[i].returncode}; see logs")
            try:
                r = httpx.request(ready.get("method", "GET"), url, timeout=1)
                if r.status_code < 500:
                    return
            except Exception:
                pass
            time.sleep(0.1)
        raise RuntimeError("app not ready in time")

    def alive(self):
        return all(p.poll() is None for p in self.procs)

    def stop_app(self):
        for p in self.procs:
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
        for p in self.procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        self.procs = []

    def kill_app(self, i=0):
        p = self.procs[i]
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait()

    def restart_instance(self, i=0, timeout=25):
        log = open(os.path.join(self.log_dir, f"{self.p.name}_app{i}.log"), "a")
        self.procs[i] = subprocess.Popen(self._cmd(self.ports[i]), cwd=self.p.app_dir, env=self._env(self.ports[i]),
                                         stdout=log, stderr=subprocess.STDOUT, preexec_fn=_limits())
        self.wait_ready(i, timeout)

    def fresh(self):
        """Fresh world: stop app, recreate DB, reset stub, start app."""
        check_stop()
        self.stop_app()
        self.reset_db()
        self.stub_mode("ok", reset_ledger=True)
        self.start_app()

    def close(self):
        self.stop_app()
        if self.stub and self.stub.poll() is None:
            self.stub.terminate()
            self.stub.wait()
