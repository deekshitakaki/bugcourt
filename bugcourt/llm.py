"""
Model access. Set BUGCOURT_MODEL to "provider:model-name" (any chat model LangChain supports),
e.g. "google_genai:<model>", "openai:<model>", "anthropic:<model>", "groq:<model>", "ollama:<model>".
Install the matching package (langchain-google-genai, langchain-openai, ...) and set its API key.

Set BUGCOURT_FAKE=1 to run the whole pipeline with canned answers (no key, no cost) while you build.
"""
import os
from typing import Literal

from pydantic import BaseModel, Field


class Argument(BaseModel):
    """What the prosecutor or defense says in court."""
    argument: str = Field(description="2-4 sentences, point at exact lines of code")
    confidence: float = Field(ge=0, le=1)


class Exploit(BaseModel):
    """A single HTTP request the prosecutor believes proves the bug."""
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
    path: str = Field(description="concrete path, e.g. /orders/1 - no {placeholders}")
    query: dict[str, str] = Field(default_factory=dict)
    use_attacker_token: bool = Field(description="False to send the request with no token at all")


class ProsecutorBrief(Argument):
    exploit: Exploit


class Verdict(BaseModel):
    ruling: Literal["GUILTY", "NOT_GUILTY", "NEED_MORE_ARGUMENT"]
    reasoning: str = Field(description="1-3 sentences")
    severity: Literal["critical", "high", "medium", "low", "none"]


FAKE = os.getenv("BUGCOURT_FAKE") == "1"
_llm = None


def structured(schema: type[BaseModel]):
    """Returns something with .invoke(prompt) -> schema instance."""
    if FAKE:
        return _Fake(schema)
    global _llm
    if _llm is None:
        from langchain.chat_models import init_chat_model

        model = os.environ.get("BUGCOURT_MODEL")
        if not model:
            raise SystemExit("Set BUGCOURT_MODEL (e.g. google_genai:<model-name>) or BUGCOURT_FAKE=1")
        _llm = init_chat_model(model, temperature=0)
    return _llm.with_structured_output(schema)


class _Fake:
    """Canned answers so the graph runs end to end without an API key. Not smart on purpose."""

    def __init__(self, schema):
        self.schema = schema

    def invoke(self, prompt: str):
        case = _FAKE_CTX.get("case")
        if self.schema is ProsecutorBrief:
            return ProsecutorBrief(argument="[fake] The code looks exploitable.", confidence=0.6,
                                   exploit=_template_exploit(case))
        if self.schema is Exploit:
            return _template_exploit(case)
        if self.schema is Argument:
            return Argument(argument="[fake] My client is innocent.", confidence=0.4)
        return Verdict(ruling="GUILTY", reasoning="[fake] Prosecution was more convincing.", severity="high")


_FAKE_CTX: dict = {}


def _template_exploit(case) -> Exploit:
    path = case.route.split(" ", 1)[1]
    for p in case.path_params:
        path = path.replace("{" + p + "}", "1")
    query = {q: "' OR 1=1 --" for q in case.query_params} if case.charge == "SQLI" else {}
    return Exploit(method=case.route.split()[0], path=path, query=query,
                   use_attacker_token=case.charge != "MISSING_AUTH")
