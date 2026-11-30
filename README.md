# stresslab

`asl` is a small CLI that stress-tests a web backend the way production will, before you ship it.

I built it after noticing that apps written with Claude Code / Cursor / Copilot tend to break in the same
boring ways once they leave a single dev process: two replicas boot at the same time and one dies creating
tables, the database restarts and the Node process exits because the pg pool has no error handler, a NUL byte
in an email turns into a 500, a token signed by one replica is rejected by another. None of that shows up
in unit tests or in "it works on my machine".

You point it at an app directory, and it works out the rest on its own (start command, auth, roles, routes,
request bodies), runs everything against a throwaway Postgres database, and only reports things it could
reproduce. No config file, no API keys, nothing leaves your machine.

```
$ python3 -m asl battery ./my-api
[cold_start]
  FINDING [cold_start] two replicas starting together on an empty database: one fails (4/10)
[cross_instance]
[restart]
[db_loss]
  FINDING [db_loss] the app process exits when the database drops its connections (3/3)
[config]
[inputs]
  FINDING [inputs] register: email:nul -> 500 (3/3)
  ...
```

Supported today: **Express** or **FastAPI** apps on **PostgreSQL** that read `PORT` and `DATABASE_URL`.
That's a narrow slice on purpose.

## What it checks

| module | what happens | reported when |
|---|---|---|
| `cold_start` | boots 2 replicas at the same moment on an empty DB, 10 times | a replica fails to start |
| `cross_instance` | logs in on replica A, uses the token on replica B | B rejects a token A accepts |
| `restart` | `kill -9` a replica, restart it on the existing DB, then redeploy everything | it won't come back, old tokens stop working, or users can't log in |
| `db_loss` | Postgres terminates the app's connections (like a failover) | the process exits or doesn't recover within 15 s |
| `config` | looks for hard-coded fallback secrets, runs the app without the env var, forges a token with the literal | the forged token is accepted |
| `inputs` | one hostile value at a time per field: NUL, lone surrogate, 2^31 / 2^63 / 1e20, huge ids, wrong JSON types, year 0 / 30 Feb dates, 1 MB strings; register-then-login round trip | 5xx, dropped connection, or "registered but can't log in" |
| `concurrency` | the same request 6x from one user, and from 6 users, concurrently across 2 replicas vs one at a time | more successes, extra rows or new errors compared with the sequential run |
| `saturation` | 64 reads + 32 writes at once | errors, hangs, crash, no recovery |
| `soak` | 40 s of mixed load while sampling memory and DB connections | errors, crash, connection leak, memory growth |

Every finding is replayed on a fresh database before it's reported, and the confirmation rate is in the
output. It doesn't know your business rules, so it won't tell you that a refund was allowed twice when your
README says it shouldn't be. That part is still on you (or your agent).

## Install

```
git clone https://github.com/RAckklot/stresslab && cd stresslab
pip install -r requirements.txt
```

You need Python 3.11+, a local PostgreSQL you can create databases on, and Node if you test Node apps.
Point it at your Postgres with `ASL_PG_HOSTPORT` / `ASL_PG_ADMIN` if it isn't on `127.0.0.1:5432` as
`postgres` without a password.

## Usage

```
python3 -m asl battery <app_dir>                     # everything, ~2-6 min
python3 -m asl battery <app_dir> --modules inputs,db_loss
python3 -m asl battery <app_dir> --fail-on-findings  # exit 1 if anything was found (CI)
python3 -m asl battery <app_dir> --baseline old/battery.json   # what's new / fixed since last run
python3 -m asl battery <app_dir> --save-regressions .asl/regressions
python3 -m asl console results/*/battery.json --out console.html
```

Each run writes `battery.json` (findings with evidence and a stable fingerprint) and `junit.xml` next to
it. The console is a single HTML file that shows every app and module as a grid of pass/fail lights.

Other commands:

- `asl init <app_dir>`: just build the profile (what it learned about your app), takes about a second.
- `asl scenario run <profile> <scenario.json>`: run your own hypothesis (a burst of requests plus SQL
  checks) on 1 and 2 replicas. `python3 -c "import asl.scenario as s; print(s.__doc__)"` shows the format.
- `asl scenario verify-fix <profile> <dir>`: replay saved scenarios against a fix.
- `asl agent-rules`: prints a few lines you can paste into `AGENTS.md` / `CLAUDE.md` so your coding agent
  runs the battery before saying it's done.
- `python3 -m asl.mcp_server`: the same tools over MCP (stdio), if you'd rather the agent call it directly.

## Safety

It only talks to `127.0.0.1`. Apps run as an unprivileged user with a memory limit, every run gets its own
database that is dropped afterwards, and there's a time budget (`--budget-seconds`, default 600) and a
request budget (`--max-requests`). Don't point it at anything you don't own.

## How well does it work?

Honestly: it's useful for a specific set of problems and not a replacement for anything.

- On 4 small apps it had never seen, it found 11 of the 16 bugs that were eventually confirmed. A strong LLM
  coding agent asked to test the same apps found 10, and together they found all 16. The battery used no
  tokens and took about a third of the time. It caught the replica cold-start crash in all 4 apps; the
  agent caught it in none.
- On a bigger, later run (21 apps written by three different models), the version I had frozen couldn't
  start 11 of them. It gave random values to env vars like `TOKEN_TTL_HOURS`, trusted a wrong `main` in
  `package.json`, and used a `.test` email domain that some validators reject. Those are fixed here, but
  that run is a reminder that zero-config is the hard part.
- Agents get much better at this class of bug if you simply tell them the app runs as two replicas and gets
  restarted during deploys. A lot of what the battery checks, a good agent will find with that one
  sentence. Where the battery still helps is cost (it's free to run on every commit) and consistency (it
  doesn't forget to try).

`bench/` has the baseline I compared against: Schemathesis plus a Locust load test.

## Layout

```
asl/init.py        profile drafting: static read of routes/bodies/roles + live probing
asl/battery.py     the modules above, reports, JUnit, regression export
asl/sandbox.py     throwaway DBs, replicas, limits
asl/world.py       actors, auth, requests, bursts
asl/scenario.py    user-written scenarios and fix verification
asl/console.py     the HTML console
asl/mcp_server.py  MCP tools
bench/             conventional baseline
examples/inventory a deliberately buggy app used by the tests
```

Tests: `python3 -m pytest -q tests` (set `ASL_E2E=1` to also run the end-to-end one, which needs Postgres
and `npm install` in `examples/inventory`).

## License

MIT
