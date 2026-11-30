"""asl console — a self-contained HTML console for one or many battery reports (OCCT-style test bench view).

  python3 -m asl console results/*/battery.json --out console.html
"""
import html
import json
import os

MODS = [("cold_start", "Cold start"), ("cross_instance", "Cross-replica auth"), ("restart", "Restart & state"),
        ("db_loss", "DB connection loss"), ("config", "Config & secrets"), ("inputs", "Hostile input"),
        ("concurrency", "Duplicate & concurrent ops"), ("saturation", "Saturation"), ("soak", "Soak")]

CSS = """
:root{--bg:#0e1116;--panel:#161b22;--line:#2a313c;--ink:#e6edf3;--mute:#8b949e;--ok:#3fb950;--bad:#f85149;--warn:#d29922;--skip:#6e7681;--acc:#58a6ff}
@media (prefers-color-scheme: light){:root{--bg:#f6f8fa;--panel:#fff;--line:#d0d7de;--ink:#1f2328;--mute:#59636e;--ok:#1a7f37;--bad:#cf222e;--warn:#9a6700;--skip:#8c959f;--acc:#0969da}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{display:flex;justify-content:space-between;align-items:flex-end;padding:20px 28px;border-bottom:1px solid var(--line)}
h1{font-size:18px;margin:0;letter-spacing:.02em}h1 small{color:var(--mute);font-weight:400;margin-left:8px}
.meta{color:var(--mute);font-size:12px;text-align:right}
main{padding:20px 28px;display:grid;gap:20px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:16px}
.panel h2{font-size:13px;text-transform:uppercase;letter-spacing:.08em;color:var(--mute);margin:0 0 12px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.kpi b{display:block;font-size:26px;font-variant-numeric:tabular-nums}.kpi span{color:var(--mute);font-size:12px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:6px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{color:var(--mute);font-weight:600;font-size:12px}
.grid td.cell{text-align:center;width:9%}
.dot{display:inline-block;width:12px;height:12px;border-radius:50%;vertical-align:middle}
.ok{background:var(--ok)}.bad{background:var(--bad)}.skip{background:var(--skip)}.err{background:var(--warn)}
.sev{font-size:11px;padding:1px 6px;border-radius:10px;border:1px solid var(--line)}
.sev.high{color:var(--bad);border-color:var(--bad)}.sev.medium{color:var(--warn);border-color:var(--warn)}.sev.low{color:var(--mute)}
code{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--mute);word-break:break-all}
details summary{cursor:pointer}.legend{color:var(--mute);font-size:12px;display:flex;gap:16px;margin-top:8px}
.bar{height:8px;background:var(--acc);border-radius:4px;opacity:.75}
"""


def _state(rep, m):
    st = rep["modules"].get(m, "")
    n = sum(1 for f in rep["findings"] if f["module"] == m)
    if n:
        return "bad", f"{n} finding(s)"
    if st.startswith("skipped") or st == "not selected":
        return "skip", st
    if st.startswith("error"):
        return "err", st
    return "ok", st or "passed"


def _spark(samples, key, w=260, h=48):
    vals = [s.get(key) for s in samples if s.get(key) is not None]
    if len(vals) < 2:
        return ""
    lo, hi = min(vals), max(vals)
    rng = (hi - lo) or 1
    pts = " ".join(f"{i * w / (len(vals) - 1):.1f},{h - 4 - (v - lo) / rng * (h - 8):.1f}" for i, v in enumerate(vals))
    return (f'<svg width="{w}" height="{h}" role="img" aria-label="{key} over the soak"><polyline points="{pts}" '
            f'fill="none" stroke="var(--acc)" stroke-width="2"/></svg>')


def render(reports, title="AI Stress Lab — release verification console"):
    e = html.escape
    apps = [os.path.basename(r["app"].rstrip("/")) for r in reports]
    nf = sum(len(r["findings"]) for r in reports)
    high = sum(1 for r in reports for f in r["findings"] if f.get("severity") == "high")
    secs = sum(r.get("seconds", 0) for r in reports)
    clean = sum(1 for r in reports if not r["findings"])
    out = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
           f"<title>{e(title)}</title><style>{CSS}</style></head><body>",
           f"<header><h1>{e(title)}<small>asl battery</small></h1>"
           f"<div class='meta'>{len(reports)} app(s) · {len(MODS)} modules · {secs / 60:.1f} min total</div></header><main>",
           "<section class='panel'><h2>Summary</h2><div class='kpis'>",
           f"<div class='kpi'><b>{nf}</b><span>confirmed findings</span></div>",
           f"<div class='kpi'><b>{high}</b><span>high severity</span></div>",
           f"<div class='kpi'><b>{clean}/{len(reports)}</b><span>apps with no finding</span></div>",
           f"<div class='kpi'><b>{secs / max(1, len(reports)):.0f}s</b><span>mean run time per app</span></div>",
           "<div class='kpi'><b>0</b><span>LLM tokens used</span></div></div></section>",
           "<section class='panel'><h2>Module matrix</h2><table class='grid'><thead><tr><th>App</th>" +
           "".join(f"<th>{e(lbl)}</th>" for _, lbl in MODS) + "<th>Time</th></tr></thead><tbody>"]
    for r, a in zip(reports, apps):
        row = [f"<tr><td><a href='#app-{e(a)}' style='color:inherit'>{e(a)}</a></td>"]
        for m, lbl in MODS:
            cls, tip = _state(r, m)
            row.append(f"<td class='cell' title='{e(lbl)}: {e(tip)}'><span class='dot {cls}' aria-label='{e(tip)}'></span></td>")
        row.append(f"<td>{r.get('seconds', 0):.0f}s</td></tr>")
        out.append("".join(row))
    out.append("</tbody></table><div class='legend'><span><span class='dot ok'></span> passed</span>"
               "<span><span class='dot bad'></span> confirmed finding</span><span><span class='dot skip'></span> skipped</span>"
               "<span><span class='dot err'></span> module error</span></div></section>")
    for r, a in zip(reports, apps):
        out.append(f"<section class='panel' id='app-{e(a)}'><h2>{e(a)}</h2>")
        ms = r.get("metrics", {}).get("module_seconds", {})
        mx = max(ms.values()) if ms else 1
        out.append("<table><thead><tr><th>Module</th><th>Status</th><th style='width:40%'>Time</th></tr></thead><tbody>")
        for m, lbl in MODS:
            cls, tip = _state(r, m)
            t = ms.get(m, 0)
            out.append(f"<tr><td>{e(lbl)}</td><td><span class='dot {cls}'></span> {e(tip)}</td>"
                       f"<td><div class='bar' style='width:{100 * t / mx:.0f}%'></div><code>{t:.1f}s</code></td></tr>")
        out.append("</tbody></table>")
        soak = r.get("metrics", {}).get("soak")
        if soak and soak.get("samples"):
            out.append(f"<p style='margin-top:14px'>Soak: {soak['requests']} requests in {soak['seconds']}s, "
                       f"{soak['errors']} errors, p50 {soak['p50_ms']} ms, p95 {soak['p95_ms']} ms</p>"
                       f"<div style='display:flex;gap:24px;flex-wrap:wrap'><div>{_spark(soak['samples'], 'rss_mb')}<br><code>memory (MB)</code></div>"
                       f"<div>{_spark(soak['samples'], 'db_conns')}<br><code>database connections</code></div></div>")
        if r["findings"]:
            out.append("<h2 style='margin-top:16px'>Findings</h2><table><thead><tr><th>Severity</th><th>Module</th><th>Finding</th>"
                       "<th>Confirmed</th><th>Evidence</th></tr></thead><tbody>")
            for f in sorted(r["findings"], key=lambda f: {"high": 0, "medium": 1, "low": 2}.get(f.get("severity"), 3)):
                ev = json.dumps(f.get("request") or f.get("evidence"), default=str)[:400]
                out.append(f"<tr><td><span class='sev {e(f.get('severity', ''))}'>{e(f.get('severity', ''))}</span></td>"
                           f"<td>{e(f['module'])}</td><td>{e(f['title'])}</td><td>{e(f['rate'])}</td>"
                           f"<td><details><summary><code>{e(f['fingerprint'][:60])}</code></summary><code>{e(ev)}</code></details></td></tr>")
            out.append("</tbody></table>")
        out.append("</section>")
    out.append("<footer style='padding:12px 28px;color:var(--mute);font-size:12px'>Every finding was re-confirmed on a fresh "
               "database before it was reported. A clean module is evidence that those checks passed, not a guarantee "
               "that the app is free of defects.</footer></main></body></html>")
    return "".join(out)


def main(paths, out):
    reps = [json.load(open(p)) for p in paths]
    open(out, "w").write(render(reps))
    return out
