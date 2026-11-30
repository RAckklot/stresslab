"""ASL as an MCP server (stdio): coding agents call it to execute and verify, not to reason.

  python3 -m asl.mcp_server            # register with an agent as a stdio MCP server

Tools: asl_init, asl_scenario_run, asl_verify_fix, asl_search, asl_scenario_format.
Everything runs locally against throwaway databases on loopback. Output stays machine-readable.
"""
import contextlib
import io
import json
import os

import logging
from mcp.server.mcpserver import MCPServer
logging.getLogger("httpx").setLevel(logging.WARNING)

from . import scenario as SC

server = MCPServer(name="ai-stress-lab", version="0.3.0", instructions=(
    "Independent execution and verification for web apps on PostgreSQL. You (the agent) form hypotheses "
    "about concurrency, authorization and integrity defects; ASL runs them in a sandbox under controlled "
    "concurrency on 1 and 2 app instances, judges them with oracles you cannot fake from inside the app "
    "(read-only SQL, serial-equivalence, health) and replays them to verify fixes. Start with asl_init."))


def _quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        res = fn(*a, **k)
    return res, buf.getvalue()[-2000:]


@server.tool()
def asl_init(app_dir: str, out: str = "") -> str:
    """Draft a verification profile for an Express or FastAPI app on Postgres (start command, auth,
    roles, operations, fixtures) by reading the code and probing a sandboxed copy. Returns the profile path
    and what was learned."""
    from .init import build
    out = out or os.path.join(os.path.abspath(app_dir), ".asl", "profile.yaml")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    prof, _ = _quiet(build, app_dir, out)
    ops = {k: {kk: v[kk] for kk in ("method", "path", "body") if kk in v} for k, v in prof["operations"].items()
           if not v.get("skip")}
    return json.dumps({"profile": out, "actors": list(prof["actors"]) + ["c1..c8 (ordinary users)"],
                       "auth": prof["auth"], "operations": ops, "fixtures": prof["fixtures"],
                       "notes": prof["notes"], **prof.get("probes", {})}, default=str)


@server.tool()
def asl_scenario_format() -> str:
    """The JSON format for scenarios, with an example."""
    return SC.__doc__


@server.tool()
def asl_scenario_run(profile: str, scenario_json: str, instances: str = "1,2", tries: int = 10,
                     save_to: str = "") -> str:
    """Execute one scenario (JSON text) under controlled concurrency. Returns verdict PASS/FAIL/ERROR, the
    violation rate per instance count, and evidence (failed oracle, observed values, request trace).
    If save_to is a directory, the scenario is saved there for later fix verification."""
    sc = json.loads(scenario_json)
    if save_to:
        os.makedirs(save_to, exist_ok=True)
        json.dump(sc, open(os.path.join(save_to, f"{sc.get('id', 'scenario')}.json"), "w"), indent=1)
    res, _ = _quiet(SC.run, profile, sc, instances=[int(x) for x in instances.split(",")], tries=tries)
    for r in res["runs"]:
        if r.get("evidence") and r["evidence"].get("trace"):
            r["evidence"]["trace"] = r["evidence"]["trace"][-12:]
    return json.dumps(res, default=str)[:20000]


@server.tool()
def asl_verify_fix(profile: str, scenario_dir: str, tries: int = 20) -> str:
    """Replay every saved scenario against the current code on 1 and 2 instances. ACCEPT only if all pass."""
    res, _ = _quiet(SC.verify_fix, profile, scenario_dir, tries=tries)
    return json.dumps(res, default=str)[:20000]


@server.tool()
def asl_battery(app_dir: str, budget_seconds: int = 600, modules: str = "") -> str:
    """Run the zero-LLM stress battery on an Express/FastAPI + Postgres app: cold start of 2 replicas,
    cross-replica tokens, kill/restart, database connection loss, fallback secrets, hostile input, concurrent
    duplicate requests, saturation, soak. Every finding is re-confirmed on a fresh database. Returns the
    machine-readable report (findings with evidence and fingerprints)."""
    from .battery import run as brun, MODULES
    out = os.path.join(os.path.abspath(app_dir), ".asl", "battery")
    mods = [x.strip() for x in modules.split(",")] if modules else MODULES
    rep, _ = _quiet(brun, app_dir, out, budget_s=budget_seconds, modules=mods)
    slim = {k: rep[k] for k in ("seconds", "modules", "summary", "findings")}
    return json.dumps(slim, default=str)[:30000]


@server.tool()
def asl_search(profile: str, max_seconds: int = 240) -> str:
    """Generic search with no business rules: concurrent bursts judged by serial equivalence, ownership and
    role checks, boundary inputs, dependency faults. Findings below 100% reproduction are reported as flaky."""
    from .cli import main
    out = os.path.join(os.path.dirname(os.path.abspath(profile)), "search")
    _, log = _quiet(main, ["run", profile, "--serial", "--instances", "2", "--max-seconds", str(max_seconds), "--out", out])
    f = os.path.join(out, "findings.json")
    return json.dumps({"log": log, "findings": json.load(open(f)) if os.path.exists(f) else []}, default=str)[:20000]


if __name__ == "__main__":
    server.run("stdio")
