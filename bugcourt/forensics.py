"""
Forensics: actually fires the prosecutor's exploit at the victim app (in-process, via TestClient -
nothing leaves your machine) and checks for the canary. If bob's request returns CANARY-ALICE,
the bug is proven. No LLM is involved here: this is the ground truth the LLMs can't argue with.
"""
from fastapi.testclient import TestClient

from .llm import Exploit

ATTACKER_TOKEN = "bob-token"
CANARY = "CANARY-ALICE"

_client = None


def client():
    global _client
    if _client is None:
        from victim_app.app import app
        _client = TestClient(app)
    return _client


def run_exploit(exploit: Exploit) -> dict:
    headers = {"X-Token": ATTACKER_TOKEN} if exploit.use_attacker_token else {}
    resp = client().request(exploit.method, exploit.path, params=exploit.query, headers=headers)
    body = resp.text
    return {
        "request": f"{exploit.method} {exploit.path}" + (f" ?{exploit.query}" if exploit.query else "")
                   + ("  [as bob]" if exploit.use_attacker_token else "  [no token]"),
        "status": resp.status_code,
        "looted": resp.status_code == 200 and CANARY in body,
        "response_preview": body[:160],
    }
