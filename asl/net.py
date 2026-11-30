"""Minimal HTTP/1.1 client with synchronised bursts (last-byte sync).

Each request in a burst opens its own connection, sends everything except the
final byte, waits on a barrier, then all threads send their last byte together.
This removes most client-side jitter so the server sees the requests inside one
small window - the same idea PortSwigger uses for HTTP/1.1 race testing.
Only loopback targets are allowed (safety guard).
"""
import json
import socket
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}


class TargetNotAllowed(Exception):
    pass


def guard(base_url):
    host = urlsplit(base_url).hostname
    if host not in ALLOWED_HOSTS:
        raise TargetNotAllowed(f"AI Stress Lab only stresses sandboxed loopback targets, refused: {host}")


@dataclass
class Req:
    method: str
    path: str
    body: object = None
    token: str = None
    headers: dict = field(default_factory=dict)
    label: str = ""

    def to_dict(self):
        return {"method": self.method, "path": self.path, "body": self.body, "token": self.token,
                "headers": self.headers, "label": self.label}

    @staticmethod
    def from_dict(d):
        return Req(d["method"], d["path"], d.get("body"), d.get("token"), d.get("headers") or {}, d.get("label", ""))


@dataclass
class Resp:
    status: int
    body: object
    elapsed: float
    error: str = None

    def to_dict(self):
        b = self.body
        if isinstance(b, (bytes, bytearray)):
            b = b.decode("utf-8", "replace")
        return {"status": self.status, "body": b, "elapsed_ms": round(self.elapsed * 1000, 1), "error": self.error}


def _raw(req: Req, host, port):
    data = b""
    hdrs = {"Host": f"{host}:{port}", "Connection": "close", "Accept": "application/json"}
    if req.body is not None:
        data = json.dumps(req.body).encode()
        hdrs["Content-Type"] = "application/json"
    hdrs["Content-Length"] = str(len(data))
    if req.token:
        hdrs["Authorization"] = f"Bearer {req.token}"
    hdrs.update(req.headers or {})
    head = f"{req.method} {req.path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    return head.encode() + data


def _read(sock):
    chunks = []
    while True:
        try:
            c = sock.recv(65536)
        except socket.timeout:
            break
        if not c:
            break
        chunks.append(c)
    raw = b"".join(chunks)
    if not raw:
        return None, None
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    try:
        status = int(lines[0].split()[1])
    except Exception:
        return None, raw
    hd = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(b":")
        hd[k.strip().lower()] = v.strip()
    if hd.get(b"transfer-encoding", b"").lower() == b"chunked":
        out, rest = b"", body
        while rest:
            size_s, _, rest = rest.partition(b"\r\n")
            try:
                size = int(size_s.split(b";")[0], 16)
            except ValueError:
                break
            if size == 0:
                break
            out, rest = out + rest[:size], rest[size + 2:]
        body = out
    try:
        return status, json.loads(body) if body else None
    except Exception:
        return status, body.decode("utf-8", "replace")[:2000]


def send(base_url, req: Req, timeout=10.0):
    guard(base_url)
    u = urlsplit(base_url)
    t0 = time.perf_counter()
    try:
        s = socket.create_connection((u.hostname, u.port), timeout=timeout)
        s.sendall(_raw(req, u.hostname, u.port))
        st, b = _read(s)
        s.close()
        return Resp(st or 0, b, time.perf_counter() - t0, None if st else "no_response")
    except Exception as e:
        return Resp(0, None, time.perf_counter() - t0, type(e).__name__)


def burst(base_url, reqs, timeout=15.0):
    """Send all requests so they arrive together. Returns list of Resp in order.
    base_url may be a list: request i goes to base_url[i % len] (several app instances, one database)."""
    urls = base_url if isinstance(base_url, list) else [base_url]
    for b in urls:
        guard(b)
    us = [urlsplit(urls[i % len(urls)]) for i in range(len(reqs))]
    n = len(reqs)
    out = [None] * n
    socks = [None] * n
    payloads = [_raw(r, us[i].hostname, us[i].port) for i, r in enumerate(reqs)]
    barrier = threading.Barrier(n)

    def worker(i):
        t0 = time.perf_counter()
        try:
            s = socket.create_connection((us[i].hostname, us[i].port), timeout=timeout)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.sendall(payloads[i][:-1])
            socks[i] = s
        except Exception as e:
            out[i] = Resp(0, None, 0.0, type(e).__name__)
        try:
            barrier.wait(timeout=timeout)
        except threading.BrokenBarrierError:
            pass
        if socks[i] is None:
            return
        t0 = time.perf_counter()
        try:
            socks[i].sendall(payloads[i][-1:])
            st, b = _read(socks[i])
            out[i] = Resp(st or 0, b, time.perf_counter() - t0, None if st else "no_response")
        except Exception as e:
            out[i] = Resp(0, None, time.perf_counter() - t0, type(e).__name__)
        finally:
            try:
                socks[i].close()
            except Exception:
                pass

    th = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(n)]
    for t in th:
        t.start()
    for t in th:
        t.join(timeout + 5)
    return [o or Resp(0, None, 0.0, "thread_timeout") for o in out]
