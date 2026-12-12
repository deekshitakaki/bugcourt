# ⚖️ Bug Court

AI agents put your API routes on trial.

A static **Detective** (tree-sitter) opens a case for every route that *might* be vulnerable.
Then a LangGraph courtroom decides: an attacker **Prosecutor** argues it is exploitable and writes a real
HTTP exploit, a **Defense** argues it is safe, a **Judge** rules, and **Forensics** fires the exploit at a
sandboxed copy of the app. A bug is CONFIRMED only if the exploit actually steals the canary.

> TODO (you): demo GIF, results table from a real model, architecture diagram, "what I learned".

## Run it
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest -q                                   # 4 tests, no API key needed
BUGCOURT_FAKE=1 python -m bugcourt.cli --eval   # whole pipeline, canned LLM answers
cp .env.example .env  # then set BUGCOURT_MODEL + your provider key, and export them
python -m bugcourt.cli --eval                # real trial
```

## Layout
```
victim_app/app.py           deliberately vulnerable FastAPI orders API (4 bugs, 5 safe routes incl. 2 decoys)
victim_app/ground_truth.json the answer key used by --eval
bugcourt/detective.py       tree-sitter: routes, auth deps, SQL sinks, helper-function reachability
bugcourt/court.py           LangGraph state machine: prosecutor, defense, judge, forensics, retry
bugcourt/forensics.py       runs the exploit in-process (TestClient) and checks for CANARY-ALICE
bugcourt/llm.py             model setup + pydantic schemas for structured output + fake mode
bugcourt/cli.py             live courtroom transcript + scoreboard
```
