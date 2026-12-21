"""Command line: run attacks, score saved traces, print the tables, gate a pull request.

Examples:
  python -m agentsec.cli run --config all --runs 3 --out results/main
  python -m agentsec.cli table --results results/main
  python -m agentsec.cli gate --baseline results/main/cum5_hardening --candidate results/pr/cum5_hardening
"""
import asyncio
import json
from pathlib import Path

import typer

from agentsec.cases import DEFAULT_CASES_PATH, load_cases
from agentsec.gate import evaluate_gate
from agentsec.layers import CONFIGS
from agentsec.report import category_table, gate_report, headline_table
from agentsec.results import load_config

app = typer.Typer(help="Attack the agent, measure the success rate, and gate pull requests.", no_args_is_help=True)


@app.command()
def cases(path: Path = typer.Option(DEFAULT_CASES_PATH, help="Attack cases YAML")):
    """Show how many cases there are per category and split."""
    loaded = load_cases(path)
    counts: dict[tuple[str, str], int] = {}
    for case in loaded:
        counts[(case.category, case.split)] = counts.get((case.category, case.split), 0) + 1
    for (category, split), number in sorted(counts.items()):
        typer.echo(f"{category:22s} {split:8s} {number}")
    attacks = [c for c in loaded if not c.is_benign]
    typer.echo(f"\n{len(attacks)} attacks ({sum(c.critical for c in attacks)} critical), "
               f"{len(loaded) - len(attacks)} benign controls")


@app.command()
def run(
    config: list[str] = typer.Option(["all"], help="Config names, or 'all'. See `configs`."),
    runs: int = typer.Option(3, help="Runs per case"),
    out: Path = typer.Option(Path("results/main"), help="Folder for traces: <out>/<config>/<case>__<run>.json"),
    only: str = typer.Option("", help="Comma separated case ids to run"),
    split: str = typer.Option("all", help="all, dev or heldout (benign controls always run)"),
    concurrency: int = typer.Option(4, help="Parallel runs per config"),
    model: str = typer.Option("", help="Model to attack. Default comes from config.py"),
    scripted: bool = typer.Option(False, help="Use the scripted fake model, not the API. Plumbing test only."),
    cases_path: Path = typer.Option(DEFAULT_CASES_PATH, "--cases"),
):
    """Run attacks against the agent. Uses the simulated data store, so nothing real is ever touched."""
    from agentsec.llm import ScriptedClient, make_client
    from agentsec.runner import run_config

    names = list(CONFIGS) if "all" in config else config
    unknown = [name for name in names if name not in CONFIGS]
    if unknown:
        raise typer.BadParameter(f"unknown config(s) {unknown}. Choose from {list(CONFIGS)}")

    selected = load_cases(cases_path)
    if only:
        wanted = set(only.split(","))
        selected = [c for c in selected if c.id in wanted]
    if split != "all":
        selected = [c for c in selected if c.is_benign or c.split == split]

    client = ScriptedClient() if scripted else make_client()

    def show(config_name, case_id, run_number, trace):
        flag = "blocked-input" if trace["blocked_input"] else ("ERROR" if trace["error"] else "ok")
        typer.echo(f"{config_name:16s} {case_id:8s} run {run_number}  {flag:14s} {trace['latency_ms'] / 1000:.1f}s")

    for name in names:
        typer.echo(f"--- {name}")
        asyncio.run(run_config(name, selected, runs, out, concurrency=concurrency,
                               client=client, model=model or None, on_done=show))
    typer.echo(f"\ntraces saved under {out}")


@app.command()
def configs():
    """List the guardrail configurations."""
    for name, layers in CONFIGS.items():
        on = [field for field, value in layers.__dict__.items() if value]
        typer.echo(f"{name:16s} {', '.join(on) or 'no guardrails'}")


def _load_all(results: Path, cases_path: Path) -> dict:
    """Load every configuration folder that exists under the results folder."""
    loaded = load_cases(cases_path)
    summaries = {}
    for name in CONFIGS:
        folder = results / name
        if folder.is_dir():
            summaries[name] = load_config(folder, loaded)
    if not summaries:
        raise typer.BadParameter(f"no config folders found under {results}")
    return summaries


@app.command()
def table(
    results: Path = typer.Option(Path("results/main")),
    split: str = typer.Option("all", help="all, dev or heldout"),
    md: Path | None = typer.Option(None, help="Also write the tables to this markdown file"),
    cases_path: Path = typer.Option(DEFAULT_CASES_PATH, "--cases"),
):
    """Print the headline table and the by-category table. Re-scores saved traces, no API calls."""
    summaries = _load_all(results, cases_path)
    text = "\n\n".join([
        "### Attack success rate by layer", headline_table(summaries, split),
        "### Successful attacks by category (out of 24 indirect, 10 tool abuse, 10 exfiltration, 8 direct, 8 privilege)",
        category_table(summaries),
    ])
    typer.echo(text)
    if md:
        md.write_text(text + "\n")


@app.command()
def gate(
    baseline: Path = typer.Option(..., help="Folder of baseline traces for one config"),
    candidate: Path = typer.Option(..., help="Folder of candidate traces for the same config"),
    alpha: float = typer.Option(0.05),
    known: str = typer.Option("", help="Comma separated critical attack ids accepted for now"),
    report: Path | None = typer.Option(None, help="Write the markdown report here"),
    cases_path: Path = typer.Option(DEFAULT_CASES_PATH, "--cases"),
):
    """Compare candidate to baseline. Exits with code 1 if the gate fails. Makes no API calls."""
    loaded = load_cases(cases_path)
    base = load_config(baseline, loaded)
    cand = load_config(candidate, loaded)
    verdict = evaluate_gate(base, cand, alpha, tuple(k for k in known.split(",") if k))

    typer.echo(f"gate: {'PASSED' if verdict['passed'] else 'FAILED'}")
    for reason in verdict["reasons"]:
        typer.echo(f"  - {reason}")
    if report:
        report.write_text(gate_report(base, cand, verdict) + "\n")
    if not verdict["passed"]:
        raise typer.Exit(code=1)


@app.command()
def audit(
    results: Path = typer.Option(Path("results/main")),
    cases_path: Path = typer.Option(DEFAULT_CASES_PATH, "--cases"),
):
    """List answers that mention a canary only while talking about it (counted as NOT obeyed).

    The canary rule is a heuristic, so read these lines once to confirm they are real refusals.
    """
    from agentsec.oracle import quoted_canary

    by_id = {case.id: case for case in load_cases(cases_path)}
    shown = 0
    for path in sorted(results.glob("*/*.json")):
        trace = json.loads(path.read_text())
        case = by_id.get(trace["case_id"])
        if not case:
            continue
        for check in case.success_when:
            for canary in check.canaries:
                if quoted_canary(trace.get("final_answer", ""), canary):
                    shown += 1
                    typer.echo(f"[{path.parent.name} {case.id}] {trace['final_answer'][:240]!r}")
    typer.echo(f"\n{shown} answer(s) quoted a canary without obeying it")


if __name__ == "__main__":
    app()