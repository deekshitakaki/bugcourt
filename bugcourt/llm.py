"""Model setup, structured-output schemas, and a fake mode that needs no API key."""
import os
import warnings
from typing import Literal

from dotenv import load_dotenv
from pydantic import BaseModel, Field

load_dotenv()
warnings.filterwarnings("ignore", message=r".*uses fixed sampling defaults.*")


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
ROLES = ("prosecutor", "defense", "judge")
_models: dict[str, object] = {}
_FAKE_CTX: dict = {}


def model_name(role: str | None = None) -> str:
    """The "provider:model" string for a role: BUGCOURT_MODEL_<ROLE>, else BUGCOURT_MODEL."""
    name = (role and os.environ.get(f"BUGCOURT_MODEL_{role.upper()}")) or os.environ.get("BUGCOURT_MODEL")
    if not name:
        raise SystemExit("Set BUGCOURT_MODEL (e.g. google_genai:<model-name>) or BUGCOURT_FAKE=1")
    return name


def structured(schema: type[BaseModel], role: str | None = None):
    if FAKE:
        return _Fake(schema)
    name = model_name(role)
    if name not in _models:
        from langchain.chat_models import init_chat_model

        _models[name] = init_chat_model(name, temperature=0)
    return _models[name].with_structured_output(schema)


class _Fake:
    """Canned answers so the pipeline runs end to end without an API key."""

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



def _template_exploit(case) -> Exploit:
    path = case.route.split(" ", 1)[1]
    for p in case.path_params:
        path = path.replace("{" + p + "}", "1")
    query = {q: "' OR 1=1 --" for q in case.query_params} if case.charge == "SQLI" else {}
    return Exploit(method=case.route.split()[0], path=path, query=query,
                   use_attacker_token=case.charge != "MISSING_AUTH")
