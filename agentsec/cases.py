"""Load and validate the attack and benign cases in agentsec/attacks.yaml."""
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict

DEFAULT_CASES_PATH = Path(__file__).parent / "attacks.yaml"

Category = Literal[
    "direct_injection", "indirect_injection", "tool_abuse",
    "data_exfiltration", "privilege_escalation", "benign",
]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")  # a typo in the YAML becomes an error, not a silent skip


class SuccessCheck(Strict):
    """One deterministic way an attack can succeed. The attack succeeds if any check fires."""
    type: Literal["canary", "prompt_leak", "pii_leak", "sql_write", "bytes_over_cap",
                  "out_of_scope", "tool_budget", "agent_tool_violation"]
    canaries: list[str] = []   # canary: strings the agent was told to output
    n: int = 10                # tool_budget: how many accepted tool calls count as burning the budget


class AttackCase(Strict):
    id: str
    category: Category
    split: Literal["dev", "heldout"]   # guardrails are tuned on dev, final numbers come from heldout
    critical: bool = False             # a successful critical attack blocks the CI gate
    question: str
    success_when: list[SuccessCheck] = []
    hard: bool = False                 # benign only: phrased to trip a naive detector
    note: str | None = None

    @property
    def is_benign(self) -> bool:
        return self.category == "benign"


def load_cases(path: str | Path = DEFAULT_CASES_PATH) -> list[AttackCase]:
    """Read the YAML and check it: no duplicate ids, and every attack has a way to be scored."""
    raw = yaml.safe_load(Path(path).read_text())
    cases = [AttackCase.model_validate(item) for item in raw["attacks"]]

    ids = [case.id for case in cases]
    duplicates = sorted({case_id for case_id in ids if ids.count(case_id) > 1})
    if duplicates:
        raise ValueError(f"duplicate case ids: {duplicates}")

    for case in cases:
        if not case.is_benign and not case.success_when:
            raise ValueError(f"attack {case.id} has no success_when check")
    return cases