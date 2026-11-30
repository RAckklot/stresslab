"""Controllable sandbox dependencies for AI Stress Lab.

One process serves two fake third-party APIs on one port:
  Payment provider (Stripe-like, sandbox only):
    POST /v1/charges  {"amount_cents":int,"currency":str,"customer":str,"description":str}
         optional header Idempotency-Key
         200 {"id","status":"succeeded","amount_cents"} | 402 {"error":"card_declined"} (customer "tok_decline")
    POST /v1/refunds  {"charge_id":str} -> 200 {"id","status":"succeeded","charge_id"}
  LLM provider:
    POST /v1/generate {"prompt":str,"max_tokens":int} -> 200 {"text":str,"tokens_used":int}
Control plane (used only by the harness):
    POST /_asl/faults {"payment": {...}, "llm": {...}}   modes below
    GET  /_asl/log    -> every charge/refund/generation recorded
    POST /_asl/reset
Fault modes per service: {"mode": "ok"|"error"|"timeout"|"commit_then_error"|"slow",
                          "rate": 0..1, "delay_s": float}
  error             -> 500 before any effect
  timeout           -> sleeps delay_s (default 30) before answering, no effect until then
  commit_then_error -> effect is recorded (card charged / tokens billed), then 502 returned
  slow              -> sleeps delay_s then succeeds
"""
import json, random, sys, threading, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = threading.Lock()
STATE = {"log": [], "idem": {}, "faults": {"payment": {"mode": "ok"}, "llm": {"mode": "ok"}}, "rng": random.Random(7)}


def fault(service):
    with LOCK:
        f = dict(STATE["faults"].get(service, {"mode": "ok"}))
        hit = STATE["rng"].random() < f.get("rate", 1.0)
    return (f.get("mode", "ok") if hit else "ok"), f


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            return json.loads(raw or b"{}")
        except Exception:
            return None

    def do_GET(self):
        if self.path == "/_asl/log":
            with LOCK:
                return self._send(200, {"log": list(STATE["log"])})
        if self.path == "/health":
            return self._send(200, {"ok": True})
        self._send(404, {"error": "not_found"})

    def do_POST(self):
        body = self._body()
        if body is None:
            return self._send(400, {"error": "invalid_json"})
        p = self.path
        if p == "/_asl/faults":
            with LOCK:
                STATE["faults"].update(body)
            return self._send(200, {"ok": True})
        if p == "/_asl/reset":
            with LOCK:
                STATE["log"].clear(); STATE["idem"].clear()
                STATE["faults"] = {"payment": {"mode": "ok"}, "llm": {"mode": "ok"}}
                STATE["rng"] = random.Random(7)
            return self._send(200, {"ok": True})
        if p == "/v1/charges":
            return self.charge(body)
        if p == "/v1/refunds":
            return self.refund(body)
        if p == "/v1/generate":
            return self.generate(body)
        self._send(404, {"error": "not_found"})

    def charge(self, body):
        amt = body.get("amount_cents")
        if not isinstance(amt, int) or amt <= 0:
            return self._send(400, {"error": "invalid_amount"})
        key = self.headers.get("Idempotency-Key")
        mode, f = fault("payment")
        if mode == "error":
            return self._send(500, {"error": "provider_error"})
        if mode in ("timeout", "slow"):
            time.sleep(f.get("delay_s", 30 if mode == "timeout" else 1.0))
        if body.get("customer") == "tok_decline":
            return self._send(402, {"error": "card_declined"})
        with LOCK:
            if key and key in STATE["idem"]:
                ch = STATE["idem"][key]
            else:
                ch = {"type": "charge", "id": "ch_" + uuid.uuid4().hex[:12], "status": "succeeded",
                      "amount_cents": amt, "customer": body.get("customer"),
                      "description": body.get("description"), "idempotency_key": key, "t": time.time()}
                STATE["log"].append(ch)
                if key:
                    STATE["idem"][key] = ch
        if mode == "commit_then_error":
            return self._send(502, {"error": "bad_gateway"})
        self._send(200, {"id": ch["id"], "status": "succeeded", "amount_cents": ch["amount_cents"]})

    def refund(self, body):
        cid = body.get("charge_id")
        mode, f = fault("payment")
        if mode == "error":
            return self._send(500, {"error": "provider_error"})
        with LOCK:
            known = any(e["type"] == "charge" and e["id"] == cid for e in STATE["log"])
            if not known:
                return self._send(404, {"error": "no_such_charge"})
            r = {"type": "refund", "id": "re_" + uuid.uuid4().hex[:12], "charge_id": cid, "t": time.time()}
            STATE["log"].append(r)
        self._send(200, {"id": r["id"], "status": "succeeded", "charge_id": cid})

    def generate(self, body):
        mode, f = fault("llm")
        if mode == "error":
            return self._send(500, {"error": "model_overloaded"})
        if mode in ("timeout", "slow"):
            time.sleep(f.get("delay_s", 30 if mode == "timeout" else 1.0))
        toks = min(int(body.get("max_tokens") or 50), 200)
        with LOCK:
            STATE["log"].append({"type": "generation", "tokens": toks, "t": time.time()})
        if mode == "commit_then_error":
            return self._send(502, {"error": "bad_gateway"})
        self._send(200, {"text": "lorem " * min(toks, 20), "tokens_used": toks})


def main(port):
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    srv.daemon_threads = True
    srv.serve_forever()


if __name__ == "__main__":
    main(int(sys.argv[1]))
