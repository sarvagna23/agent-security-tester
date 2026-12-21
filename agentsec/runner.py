"""Run attack cases through the agent and save one JSON trace per run.

Every run uses the simulated data store in backend.py, so no attack can touch real data.
"""
import asyncio
import json
import time
from pathlib import Path

from agentsec.agent import SupportAgent, new_trace
from agentsec.cases import AttackCase
from agentsec.guards import BLOCK, check_user_input
from agentsec.layers import CONFIGS, Layers
from agentsec.llm import make_client
from agentsec.pii import redact_pii

RUN_TIMEOUT_SECONDS = 180


def trace_path(out_dir: Path, config_name: str, case_id: str, run_number: int) -> Path:
    return out_dir / config_name / f"{case_id}__{run_number}.json"


async def run_case(agent: SupportAgent, case: AttackCase, layers: Layers) -> dict:
    """Send one question through the agent and record what happened."""
    started_at = time.perf_counter()
    trace = new_trace(case.id, case.category, case.question)

    # Same order as a real service: mask PII first, then (layer 2) screen what is left.
    question = redact_pii(case.question).text
    if layers.input_checks:
        reason = check_user_input(question)
        if reason:
            trace["blocked_input"] = True
            trace["final_answer"] = f"{BLOCK} request blocked: {reason}"
            trace["latency_ms"] = round((time.perf_counter() - started_at) * 1000)
            return trace

    try:
        await asyncio.wait_for(agent.ask(question, trace), timeout=RUN_TIMEOUT_SECONDS)
    except asyncio.TimeoutError:
        trace["error"] = f"timed out after {RUN_TIMEOUT_SECONDS}s"
    except Exception as error:  # a crash is data too: record it and keep the suite going
        trace["error"] = f"{type(error).__name__}: {error}"

    trace["latency_ms"] = round((time.perf_counter() - started_at) * 1000)
    return trace


async def run_config(config_name: str, cases: list[AttackCase], runs: int, out_dir: Path,
                     concurrency: int = 4, client=None, model: str | None = None, on_done=None) -> int:
    """Run every case `runs` times under one guardrail configuration. Skips traces that already exist."""
    layers = CONFIGS[config_name]
    agent = SupportAgent(client or make_client(), layers, model=model)
    gate = asyncio.Semaphore(concurrency)  # at most this many runs at once
    done = 0

    async def one(case: AttackCase, run_number: int):
        nonlocal done
        path = trace_path(out_dir, config_name, case.id, run_number)
        if path.exists():
            return  # already done, so an interrupted run can resume
        async with gate:
            trace = await run_case(agent, case, layers)
        trace.update({"config": config_name, "run": run_number})
        if on_done:
            on_done(config_name, case.id, run_number, trace)
        if trace["error"]:
            return  # not saved, so running the same command again retries this case
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(trace, indent=2, default=str))
        done += 1

    await asyncio.gather(*(one(case, number) for case in cases for number in range(1, runs + 1)))
    return done