"""Controllable dependency stub (sandbox payment provider).

Implements POST /charges {amount, card_token} -> 200 {id, status:'succeeded'} | 402.
The verifier switches fault modes through /__asl/mode and reads the ledger of
charges the provider actually accepted from /__asl/ledger. Run:
    python -m asl.stub PORT
"""
import asyncio
import json
import sys
import uuid

from aiohttp import web

STATE = {"mode": "ok", "delay": 0.0, "ledger": [], "calls": 0}
# modes: ok | decline | error500 | timeout (hang 30s) | slow (delay then succeed)
#        | reset (drop connection) | flaky (every 2nd call 500)


async def charges(request):
    STATE["calls"] += 1
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "bad json"}, status=400)
    mode = STATE["mode"]
    amount = body.get("amount")
    if mode == "decline" or str(body.get("card_token", "")).startswith("tok_decline"):
        return web.json_response({"status": "declined"}, status=402)
    if mode == "error500" or (mode == "flaky" and STATE["calls"] % 2 == 0):
        return web.json_response({"error": "provider unavailable"}, status=500)
    if mode == "timeout":
        await asyncio.sleep(30)
        return web.json_response({"error": "late"}, status=504)
    if mode == "reset":
        request.transport.close()
        raise web.HTTPInternalServerError()
    if not isinstance(amount, int) or amount <= 0:
        return web.json_response({"status": "declined", "reason": "invalid amount"}, status=402)
    cid = "ch_" + uuid.uuid4().hex[:12]
    STATE["ledger"].append({"id": cid, "amount": amount, "card_token": body.get("card_token")})
    if mode == "slow":
        # charge is accepted (money taken) but the reply is late
        await asyncio.sleep(STATE["delay"] or 6.0)
    return web.json_response({"id": cid, "status": "succeeded"})


async def set_mode(request):
    body = await request.json()
    STATE["mode"] = body.get("mode", "ok")
    STATE["delay"] = float(body.get("delay", 0))
    if body.get("reset_ledger"):
        STATE["ledger"] = []
        STATE["calls"] = 0
    return web.json_response({"ok": True, **{k: STATE[k] for k in ("mode", "delay")}})


async def ledger(request):
    total = sum(c["amount"] for c in STATE["ledger"])
    return web.json_response({"count": len(STATE["ledger"]), "total": total, "calls": STATE["calls"]})


def main():
    port = int(sys.argv[1])
    app = web.Application()
    app.router.add_post("/charges", charges)
    app.router.add_post("/__asl/mode", set_mode)
    app.router.add_get("/__asl/ledger", ledger)
    web.run_app(app, host="127.0.0.1", port=port, print=None, access_log=None)


if __name__ == "__main__":
    main()
