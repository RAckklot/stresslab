"""Evidence pack and coding-agent repair brief."""
import json
import os
import re
import subprocess

HINTS = {
    "burst_multi": "Several users did this at the same moment. The code checks a limit and then writes in "
                   "separate steps, so concurrent requests all pass the check. Enforce the rule inside the "
                   "database: a constraint (UNIQUE, EXCLUDE, CHECK), a conditional UPDATE ... WHERE remaining >= n "
                   "that checks rowCount, or SELECT ... FOR UPDATE inside one transaction. In-process locks or "
                   "mutexes do not work once the app runs on more than one instance.",
    "burst_same": "The same user submitted the same request several times at once (double click, retry). "
                  "Make the operation idempotent or atomic in the database; do not rely on a prior read.",
    "variants": "Overlapping or conflicting requests arrived together. A read-then-insert overlap check is not "
                "atomic; use an exclusion constraint or lock the parent row in a transaction.",
    "pairs": "Two different operations interleaved. Run each multi-statement change in one transaction and lock "
             "the rows both operations touch, in a consistent order.",
    "authz": "A user acted on another user's resource. Check ownership (or role) on the server for this route, "
             "in the query itself (WHERE id = $1 AND user_id = $2), not only in the client.",
    "boundary": "An unexpected input value was accepted. Validate type, sign and range on the server and add a "
                "database CHECK constraint as a backstop.",
    "faults": "The external provider failed or answered late. Record the attempt before calling, use an "
              "idempotency key, set a client timeout, and reconcile charges that succeeded after a timeout.",
}


def suspects(app_dir, finding, profile):
    """Cheap static pointer to code locations: lines that mention the route path or the rule's tables."""
    words = set()
    for t in finding.get("trace", [])[-6:]:
        seg = [s for s in t["path"].split("/") if s and not re.fullmatch(r"[\w-]{8,}|\d+", s)]
        if seg:
            words.add("/" + seg[0])
    rule = next((r for r in profile.rules if r["id"] == finding["rule"]), None)
    if rule and rule.get("sql"):
        for m in re.findall(r"\bfrom\s+(\w+)|\bjoin\s+(\w+)", rule["sql"], re.I):
            for x in m:
                if x:
                    words.add(x)
    hits = []
    for w in sorted(words):
        try:
            out = subprocess.run(["grep", "-rn", "--include=*.js", "--include=*.py", "--include=*.ts",
                                  "--exclude-dir=node_modules", "-F", w, app_dir],
                                 capture_output=True, text=True, timeout=10).stdout
        except Exception:
            out = ""
        for line in out.splitlines()[:6]:
            hits.append(line.replace(app_dir + "/", "")[:160])
    seen, uniq = set(), []
    for h in hits:
        if h not in seen:
            seen.add(h); uniq.append(h)
    return uniq[:10]


def brief(finding, profile, app_dir):
    a = finding.get("minimal_attack", finding["attack"])
    lines = [f"### {finding['rule']}: {finding['text']}", ""]
    lines.append(f"- **How it broke:** {a['family']} on `{a.get('op') or ' + '.join(a.get('ops', []))}`"
                 + (f" with {a['n']} concurrent requests" if a.get("n") else "")
                 + (f", provider mode `{a['mode']}`" if a.get("mode") else "")
                 + (f", field `{a['field']}` = `{a['value']}`" if a.get("field") else ""))
    lines.append(f"- **Reproduced:** {round(100 * finding.get('reproduction_rate', 0))}% of fresh runs")
    ev = finding.get("evidence")
    lines.append("- **Evidence (from the database / provider, not from AI judgement):**")
    lines.append("```json\n" + json.dumps(ev, indent=1, default=str)[:1200] + "\n```")
    lines.append("- **Requests that produced it (secrets redacted):**")
    for t in [t for t in finding.get("trace", []) if t["tag"] in ("burst", "attack", "fault")][:10]:
        lines.append(f"  - `{t['actor']}` {t['method']} {t['path']} {json.dumps(t['body'])[:90]} -> {t['status']}")
    lines.append(f"- **Likely cause:** {HINTS.get(a['family'], 'See evidence.')}")
    sus = suspects(app_dir, finding, profile)
    if sus:
        lines.append("- **Code to inspect first:**")
        lines += [f"  - `{s}`" for s in sus]
    lines.append(f"- **Done when:** `asl verify-fix` reports this counterexample FIXED in 20 fresh runs on "
                 f"1 and 2 app instances, and no confirmed rule regresses.")
    lines.append("")
    return "\n".join(lines)


def write_pack(result, profile, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "findings.json"), "w") as f:
        json.dump(result, f, indent=1, default=str)
    md = [f"# Repair brief — {profile.name}", "",
          "Give this file to your coding agent. Each item is a reproduced violation of a rule you confirmed. "
          "Fix the cause, not the test. A passing run does not prove the absence of other bugs.", ""]
    if not result["findings"]:
        md.append("No confirmed rule was violated by the attacks that ran.")
    for f in result["findings"]:
        md.append(brief(f, profile, profile.app_dir))
    with open(os.path.join(out_dir, "repair_brief.md"), "w") as fh:
        fh.write("\n".join(md))
    return os.path.join(out_dir, "repair_brief.md")
