"""
The courtroom, as a LangGraph state machine.

    prosecutor -> defense -> judge --GUILTY--------> forensics --looted--> END (CONFIRMED)
        ^                     |  \--NOT_GUILTY--> END (ACQUITTED)        |
        |                     |                                          '--failed--> prosecutor_retry -> forensics
        '--NEED_MORE (max 2 rounds)                                                   (max 2 attempts, then UNPROVEN)
"""
import operator
from typing import Annotated, TypedDict

from langgraph.graph import END, START, StateGraph

from . import llm
from .detective import Case
from .forensics import run_exploit
from .llm import Argument, Exploit, ProsecutorBrief, Verdict

MAX_ROUNDS = 2
MAX_EXPLOIT_ATTEMPTS = 2

RULES_OF_ENGAGEMENT = """\
Rules of engagement (the test app):
- The attacker is bob. Requests "as bob" carry header X-Token: bob-token. bob owns order 2.
- The victim is alice. alice owns order 1, whose address contains the string CANARY-ALICE.
- The bug is proven only if bob (or an anonymous request) gets a 200 response containing CANARY-ALICE.
"""


class Trial(TypedDict, total=False):
    case: Case
    transcript: Annotated[list[tuple[str, str]], operator.add]   # (speaker, words) - appended by every node
    brief: ProsecutorBrief
    defense: Argument
    verdict: Verdict
    rounds: int
    attempts: int
    evidence: dict          # last forensics result
    outcome: str            # CONFIRMED | UNPROVEN | ACQUITTED


def case_file(c: Case) -> str:
    return (f"CASE {c.case_id}: charge={c.charge} route={c.route} ({c.file}:{c.line})\n"
            f"Detective's note: {c.evidence}\n\nCode:\n```python\n{c.code}\n```")


def history(state: Trial) -> str:
    return "\n".join(f"{who}: {words}" for who, words in state.get("transcript", []))


# ---------------- nodes ----------------

def prosecutor(state: Trial) -> Trial:
    c = state["case"]
    brief = llm.structured(ProsecutorBrief).invoke(
        f"You are the PROSECUTOR, an offensive security researcher. Argue that this code is guilty of "
        f"{c.charge}, citing exact lines, and give ONE concrete HTTP request that proves it.\n"
        f"{RULES_OF_ENGAGEMENT}\n{case_file(c)}\n\nCourt so far:\n{history(state) or '(opening statement)'}"
    )
    return {"brief": brief, "rounds": state.get("rounds", 0) + 1,
            "transcript": [("PROSECUTOR", f"{brief.argument} (confidence {brief.confidence:.0%})")]}


def defense(state: Trial) -> Trial:
    c = state["case"]
    arg = llm.structured(Argument).invoke(
        f"You are the DEFENSE, a senior engineer who wrote this code. Argue it is NOT vulnerable to {c.charge} "
        f"if there is any honest reason (validation, ownership checks, the route is meant to be public, "
        f"parameterized queries). Do not lie: if it really is vulnerable, admit it with low confidence.\n"
        f"{case_file(c)}\n\nCourt so far:\n{history(state)}"
    )
    return {"defense": arg, "transcript": [("DEFENSE", f"{arg.argument} (confidence {arg.confidence:.0%})")]}


def judge(state: Trial) -> Trial:
    c = state["case"]
    can_ask_more = state.get("rounds", 0) < MAX_ROUNDS
    v = llm.structured(Verdict).invoke(
        f"You are the JUDGE. Decide if the code is guilty of {c.charge}. Be strict: false positives waste "
        f"engineers' time, missed bugs get customers hacked. "
        f"{'You may rule NEED_MORE_ARGUMENT once if both sides are unclear.' if can_ask_more else 'You must rule GUILTY or NOT_GUILTY now.'}\n"
        f"{case_file(c)}\n\nCourt transcript:\n{history(state)}"
    )
    if v.ruling == "NEED_MORE_ARGUMENT" and not can_ask_more:   # models don't always obey
        v.ruling = "NOT_GUILTY"
    out: Trial = {"verdict": v, "transcript": [("JUDGE", f"{v.ruling} ({v.severity}): {v.reasoning}")]}
    if v.ruling == "NOT_GUILTY":
        out["outcome"] = "ACQUITTED"
    return out


def forensics(state: Trial) -> Trial:
    result = run_exploit(state["brief"].exploit)
    tag = "LOOT FOUND - bug proven" if result["looted"] else "no loot"
    out: Trial = {"evidence": result, "attempts": state.get("attempts", 0) + 1,
                  "transcript": [("FORENSICS", f"{result['request']} -> {result['status']} ({tag})")]}
    if result["looted"]:
        out["outcome"] = "CONFIRMED"
    elif out["attempts"] >= MAX_EXPLOIT_ATTEMPTS:
        out["outcome"] = "UNPROVEN"
    return out


def prosecutor_retry(state: Trial) -> Trial:
    c = state["case"]
    ev = state["evidence"]
    new = llm.structured(Exploit).invoke(
        f"Your exploit failed: {ev['request']} returned {ev['status']}: {ev['response_preview']}\n"
        f"Propose a corrected HTTP request.\n{RULES_OF_ENGAGEMENT}\n{case_file(c)}"
    )
    brief = state["brief"].model_copy(update={"exploit": new})
    return {"brief": brief, "transcript": [("PROSECUTOR", f"Objection! Let me try again: {new.method} {new.path} {new.query or ''}")]}


# ---------------- routing ----------------

def after_judge(state: Trial) -> str:
    return {"GUILTY": "forensics", "NOT_GUILTY": END, "NEED_MORE_ARGUMENT": "prosecutor"}[state["verdict"].ruling]


def after_forensics(state: Trial) -> str:
    return END if "outcome" in state else "prosecutor_retry"


def build_court():
    g = StateGraph(Trial)
    g.add_node("prosecutor", prosecutor)
    g.add_node("defense", defense)
    g.add_node("judge", judge)
    g.add_node("forensics", forensics)
    g.add_node("prosecutor_retry", prosecutor_retry)

    g.add_edge(START, "prosecutor")
    g.add_edge("prosecutor", "defense")
    g.add_edge("defense", "judge")
    g.add_conditional_edges("judge", after_judge, ["forensics", "prosecutor", END])
    g.add_conditional_edges("forensics", after_forensics, ["prosecutor_retry", END])
    g.add_edge("prosecutor_retry", "forensics")
    return g.compile()
