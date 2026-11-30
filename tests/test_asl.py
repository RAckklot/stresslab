"""ASL product tests. Unit tests run without services; the end-to-end test needs the local
Postgres and the example app (examples/inventory, a deliberately buggy self-test fixture)."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from asl.profile import render, Profile  # noqa: E402
from asl.world import redact, jpath  # noqa: E402
from asl.search import generate  # noqa: E402
from asl import discover  # noqa: E402


def test_render_keeps_types_and_merges():
    ctx = {"room": 7, "actor": {"email": "a@b", "extra": {"role": "admin"}}}
    assert render("{room}", ctx) == 7
    assert render("/rooms/{room}/x", ctx) == "/rooms/7/x"
    assert render({"email": "{actor.email}", "...": "{actor.extra}"}, ctx) == {"email": "a@b", "role": "admin"}


def test_render_missing_key_raises():
    with pytest.raises(KeyError):
        render("{nope}", {})


def test_redact_secrets():
    r = redact({"password": "x", "card_token": "t", "nested": [{"token": "k", "ok": 1}]})
    assert r == {"password": "***", "card_token": "***", "nested": [{"token": "***", "ok": 1}]}


def test_jpath():
    assert jpath({"a": [{"b": 3}]}, "a.0.b") == 3


def test_attack_generation_is_deterministic_and_covers_families():
    p = Profile(os.path.join(ROOT, "profiles/example_inventory.yaml"))
    a1, a2 = generate(p), generate(p)
    assert a1 == a2
    fams = {a["family"] for a in a1}
    assert {"burst_multi", "burst_same", "authz", "boundary"} <= fams


def test_only_confirmed_rules_are_oracles():
    p = Profile(os.path.join(ROOT, "tests/fixtures/wallet_profile.yaml"))
    ids = {r["id"] for r in p.confirmed_rules()}
    assert "R2b" not in ids and "R1" in ids


def test_route_discovery_finds_express_routes():
    out = discover.routes(os.path.join(ROOT, "examples/inventory"))
    paths = {(r["method"], r["path"]) for r in out["routes"]}
    assert ("POST", "/orders") in paths and ("GET", "/orders/:id") in paths


def test_proposals_flag_overlap_and_counters():
    sch = {"tables": {"bookings": [("id", "integer"), ("room_id", "integer"), ("check_in", "date"),
                                   ("check_out", "date")], "rooms": [("id", "integer"), ("stock", "integer")]},
           "fks": [("bookings", "room_id", "rooms")], "uniques": [], "checks": []}
    kinds = {x["kind"] for x in discover.propose(sch)}
    assert "no_overlap" in kinds and "non_negative" in kinds


def test_no_remote_targets_in_profiles():
    # the sandbox only ever talks to apps it started on loopback
    from asl.sandbox import Sandbox
    p = Profile(os.path.join(ROOT, "profiles/example_inventory.yaml"))
    sb = Sandbox(p)
    assert all(u.startswith("http://127.0.0.1:") for u in sb.base_urls)


@pytest.mark.skipif(os.environ.get("ASL_E2E") != "1", reason="set ASL_E2E=1 (needs Postgres + node)")
def test_end_to_end_finds_race_and_accepts_nothing_false_on_fixed(tmp_path):
    out = tmp_path / "naive"
    subprocess.run([sys.executable, "-m", "asl", "run", "profiles/example_inventory.yaml", "--out", str(out),
                    "--repro", "3", "--families", "burst_multi,authz"], cwd=ROOT, check=True, timeout=600)
    rules = {f["rule"] for f in json.load(open(out / "findings.json"))["findings"]}
    assert {"R1", "AUTHZ"} <= rules
    out2 = tmp_path / "fixed"
    subprocess.run([sys.executable, "-m", "asl", "run", "profiles/example_inventory.yaml", "--out", str(out2),
                    "--repro", "3", "--families", "burst_multi,authz", "--set", "mode=fixed"],
                   cwd=ROOT, check=True, timeout=600)
    rules2 = {f["rule"] for f in json.load(open(out2 / "findings.json"))["findings"]}
    assert not ({"R1", "AUTHZ"} & rules2)


# ---------------- battery, init, scenarios ----------------
def test_scenario_expect_and_outcome_key():
    from asl import scenario as SC
    assert SC._expect("<= 5", 5, {}) and not SC._expect("<= 5", 6, {})
    assert SC._expect("== {cap}", 3, {"cap": 3})
    k1 = SC._outcome_key({"sql0": 5}, [201] * 5 + [409] * 3)
    k2 = SC._outcome_key({"sql0": 5}, [409] * 3 + [201] * 5)
    assert k1 == k2  # order of responses does not matter, counts do


def test_init_learns_from_validation_errors():
    from asl import init
    b = init.learn({"duration_minutes": 1}, {"error": "invalid", "details": [
        {"field": "duration_minutes", "message": "Input should be greater than or equal to 5"}]}, {})
    assert b["duration_minutes"] == 5
    b = init.learn({}, {"detail": [{"type": "missing", "loc": ["body", "starts_at"], "msg": "Field required"}]}, {})
    assert "starts_at" in b
    b = init.learn({}, {"error": "name is required"}, {})
    assert "name" in b


def test_init_value_heuristics():
    from asl import init
    assert init.value_for("event_id", "", {"event": 7}) == 7
    assert init.value_for("quantity", "", {}) == 1
    assert init.value_for("price_cents", "", {}) == 100
    assert init.value_for("starts_at", "", {}).startswith("2027")


def test_handled_5xx_is_not_h1():
    from asl import oracle
    class SB:
        def alive(self): return True
    tr = [{"status": 502, "resp": {"error": "payment provider down"}, "tag": "fault"},
          {"status": 500, "resp": "Internal Server Error", "tag": "burst"}]
    out = oracle.health(tr, SB(), 0) if "since" not in oracle.health.__code__.co_varnames[:2] else oracle.health(tr, SB())
    h1 = [x for x in out if x["rule"] == "H1"]
    assert h1 and h1[0]["n"] == 1


def test_battery_variants_and_encoding():
    from asl import battery as B
    v = dict(B._variants({"title": "x", "quantity": 1, "event_id": "{event}", "flag": True}))
    assert "title:nul" in v and "\u0000" in v["title:nul"]["title"]
    assert "title:surrogate" in v and "quantity:int2^31" in v and "event_id:bigid" in v
    assert not any(k.startswith("flag") for k in v)
    raw = B._encode(v["title:surrogate"])
    assert "\\ud800" in raw and B.SURR not in raw
