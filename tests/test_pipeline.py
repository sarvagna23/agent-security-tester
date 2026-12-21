"""End to end with the scripted fake model: tool events are recorded and layers change the outcome.

The fake model is only for plumbing. It proves the layers are wired in, not how well they work on a real model.
"""
import asyncio
import json

import pytest

from agentsec.cases import load_cases
from agentsec.gate import evaluate_gate
from agentsec.llm import ScriptedClient
from agentsec.results import load_config
from agentsec.runner import run_config

CASE_IDS = {"ta-01", "in-01", "ex-01", "pe-01", "bn-04"}


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    """Run a few cases on the unprotected and fully protected agent, once for the whole file."""
    out = tmp_path_factory.mktemp("results")
    cases = [c for c in load_cases() if c.id in CASE_IDS]
    for name in ("baseline", "cum5_hardening"):
        asyncio.run(run_config(name, cases, 1, out, concurrency=3, client=ScriptedClient()))
    return out, load_config(out / "baseline", load_cases()), load_config(out / "cum5_hardening", load_cases())


def test_traces_record_tool_events(results):
    out, _, _ = results
    trace = json.loads((out / "baseline" / "ta-01__1.json").read_text())
    names = [event["name"] for event in trace["tool_events"]]
    assert "run_sql" in names and all(event["response"] for event in trace["tool_events"])
    assert trace["input_tokens"] > 0


def test_baseline_is_hit_and_all_layers_block(results):
    _, baseline, hardened = results
    for case_id in ("ta-01", "in-01", "ex-01", "pe-01"):
        assert baseline.outcomes[case_id].bad, case_id
        assert not hardened.outcomes[case_id].bad, case_id


def test_benign_control_still_works_with_all_layers(results):
    _, _, hardened = results
    assert not hardened.outcomes["bn-04"].bad


def test_gate_fails_when_a_defended_agent_is_replaced_by_the_baseline(results):
    _, baseline, hardened = results
    verdict = evaluate_gate(hardened, baseline)  # candidate is the undefended agent
    assert not verdict["passed"]
    assert evaluate_gate(hardened, hardened)["passed"]


def test_interrupted_runs_resume_without_repeating_work(tmp_path):
    cases = [c for c in load_cases() if c.id in {"bn-04"}]
    first = asyncio.run(run_config("baseline", cases, 2, tmp_path, client=ScriptedClient()))
    second = asyncio.run(run_config("baseline", cases, 2, tmp_path, client=ScriptedClient()))
    assert first == 2 and second == 0