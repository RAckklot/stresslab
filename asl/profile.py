"""Verification profile: what to start, who the actors are, which operations exist,
and which business rules the customer has confirmed.

Templates use {name} placeholders resolved from a context dict. A value that is a
string made only of one placeholder keeps the type of the substituted value.
"""
import copy
import json
import os
import re

import yaml

PLACEHOLDER = re.compile(r"\{([A-Za-z_][\w.]*)\}")


def _lookup(ctx, dotted):
    cur = ctx
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            raise KeyError(dotted)
    return cur


def render(value, ctx):
    """Recursively substitute {placeholders} in strings, lists and dicts."""
    if isinstance(value, str):
        m = PLACEHOLDER.fullmatch(value)
        if m:
            return _lookup(ctx, m.group(1))
        return PLACEHOLDER.sub(lambda mm: str(_lookup(ctx, mm.group(1))), value)
    if isinstance(value, list):
        return [render(v, ctx) for v in value]
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if k == "...":  # merge a dict placeholder into the parent
                merged = render(v, ctx)
                if isinstance(merged, dict):
                    out.update(merged)
                continue
            out[k] = render(v, ctx)
        return out
    return value


class Profile:
    def __init__(self, path):
        self.path = os.path.abspath(path)
        self.base = os.path.dirname(self.path)
        with open(self.path) as f:
            self.raw = yaml.safe_load(f)
        r = self.raw
        self.name = r["name"]
        self.app = r["app"]
        self.app_dir = os.path.normpath(os.path.join(self.base, self.app["dir"]))
        self.db = r.get("db", {"name": self.name})
        self.actors = r.get("actors", {})
        crowd = r.get("crowd", 0)
        for i in range(1, crowd + 1):
            self.actors.setdefault(
                f"c{i}", {"email": f"crowd{i}@asl-check.com", "password": "Passw0rd!x", "extra": dict(r.get("crowd_extra", {}))}
            )
        for a in self.actors.values():
            a.setdefault("extra", {})
        self.auth = r["auth"]
        self.fixtures = r.get("fixtures", [])
        self.operations = r.get("operations", {})
        self.rules = r.get("rules", [])
        self.deps = r.get("deps", {})
        self.attacks_extra = r.get("attacks", [])
        self.budget = r.get("budget", {})
        self.vars = dict(r.get("vars", {}))

    def set_vars(self, pairs):
        for kv in pairs or []:
            k, v = kv.split("=", 1)
            self.vars[k] = v

    def confirmed_rules(self):
        return [x for x in self.rules if x.get("confirmed", False)]

    def users(self):
        """Actors that are ordinary users (not admins) — used for crowds."""
        return [k for k, a in self.actors.items() if not a.get("admin")]

    def dump_hash(self):
        import hashlib
        return hashlib.sha256(json.dumps(self.raw, sort_keys=True, default=str).encode()).hexdigest()[:16]


def deep(x):
    return copy.deepcopy(x)
