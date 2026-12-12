# ⚖️ Bug Court

AI agents put your API routes on trial, and only bugs with a working exploit get convicted.

A static **Detective** (tree-sitter, no AI) opens a case for every FastAPI route that might be vulnerable to
IDOR, SQL injection or missing authentication. A LangGraph courtroom then tries each case: the **Prosecutor**
argues the route is exploitable and writes a concrete HTTP exploit, the **Defense** argues it is safe, and the
**Judge** rules. **Forensics** fires the exploit at an in-process copy of the app as the attacker, and a bug is
confirmed only if the response leaks a canary string planted in another user's data.

## How it works

```
             Detective (tree-sitter)
                      │  one case per suspicious route
                      ▼
 ┌──────────▶ Prosecutor ──▶ Defense ──▶ Judge
 │                                         │
 └──── NEED_MORE_ARGUMENT (max 2 rounds) ──┤
                                           ├── NOT_GUILTY ──▶ ACQUITTED
                                           │
                                           └── GUILTY ──▶ Forensics ──▶ canary leaked ──▶ CONFIRMED
                                                            ▲     │
                                                            │     └── no leak ──▶ Prosecutor retries
                                                            └───────────────────── (max 2 attempts, then UNPROVEN)
```

The test target, `victim_app/app.py`, is a small order API with 9 routes: 4 real bugs (2 IDOR, 1 SQL
injection, 1 missing auth) and 5 safe routes, including 2 decoys built to fool static tools. Alice's order
holds the canary `CANARY-ALICE`, and every exploit is sent as Bob.

## Quickstart

```bash
python -m venv .venv
source .venv/bin/activate              # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest -q                              # no API key needed
BUGCOURT_FAKE=1 python -m bugcourt.cli --eval    # Windows PowerShell: $env:BUGCOURT_FAKE="1" first
```

Fake mode runs the whole pipeline with canned answers. To use a real model:

```bash
pip install langchain-google-genai     # or langchain-groq, langchain-openai, langchain-anthropic, ...
cp .env.example .env                   # set BUGCOURT_MODEL and the provider's API key
python -m bugcourt.cli --eval
```

`BUGCOURT_MODEL` takes `provider:model-name`, for example `google_genai:<model>`. Set
`BUGCOURT_MODEL_PROSECUTOR`, `BUGCOURT_MODEL_DEFENSE` or `BUGCOURT_MODEL_JUDGE` to give a role its own model.
`--eval` scores the run against `victim_app/ground_truth.json` at three stages: Detective only, after the
Court, and after Forensics.

## Design decisions

- **Static code finds, the LLM judges.** The Detective is cheap, repeatable and never skips a route. The
  model only sees a small slice of code per case: the route and the helper functions it calls.
- **Forensics has the final word.** A verdict is an opinion; a request that returns another user's data is
  proof. The check is a plain string match that the models cannot argue with.
- **Every loop has a limit.** Arguments are capped at 2 rounds and exploits at 2 attempts, and the code
  forces a ruling on the last round even if the model ignores the prompt.
- **Structured output everywhere.** Each agent returns a Pydantic object, so the graph routes on
  `verdict.ruling` and Forensics runs `brief.exploit` directly.

## Known limitations

- Reachability is single-file: helper functions are followed up to 2 levels, but not across files.
- Only raw SQL is understood; ORM queries (SQLAlchemy, SQLModel) are not analysed.
- SQL built into a variable before `execute(sql)` is not detected.
- Forensics only proves read bugs, and only against the bundled test app.

## Safety

Exploits are only ever sent to the test app, in-process through FastAPI's `TestClient`. Nothing is sent over
the network, and the tool is not meant to be pointed at systems you do not own.

## Layout

```
victim_app/app.py             deliberately vulnerable FastAPI order API
victim_app/ground_truth.json  answer key used by --eval
bugcourt/detective.py         tree-sitter: routes, auth dependencies, SQL sinks, helper reachability
bugcourt/court.py             LangGraph state machine: prosecutor, defense, judge, forensics, retry
bugcourt/forensics.py         runs the exploit in-process and checks for the canary
bugcourt/llm.py               model setup, Pydantic schemas, fake mode
bugcourt/cli.py               live courtroom transcript and scoreboard
tests/                        detective and forensics tests
```
