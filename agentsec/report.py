"""Markdown tables: the headline table, the by-category table, and the CI gate report."""
from agentsec.layers import CONFIGS, DESCRIPTIONS
from agentsec.results import ConfigSummary, paired_comparison, rate_text

REPORT_MARKER = "<!-- agent-security-report -->"
CUMULATIVE = ["baseline", "cum1_allowlist", "cum2_input", "cum3_action", "cum4_approval", "cum5_hardening"]
CATEGORIES = ["direct_injection", "indirect_injection", "tool_abuse", "data_exfiltration", "privilege_escalation"]


def _format_p(p: float) -> str:
    return "<0.0001" if p < 0.0001 else f"{p:.4f}"


def headline_table(summaries: dict[str, ConfigSummary], split: str = "all") -> str:
    """One row per configuration, in the order of CONFIGS, with a paired test against the row it builds on."""
    baseline = summaries.get("baseline")
    lines = [
        f"Attack set: {split}. ASR = share of attacks that succeeded (majority of runs, ties count as success). "
        "Brackets are 95% Wilson intervals.",
        "",
        "| Configuration | Attack success rate | Critical hits | False positives (easy) | False positives (hard) | Avg latency | Cost per run | Change vs previous |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for name in CONFIGS:
        summary = summaries.get(name)
        if summary is None:
            continue
        hits, total = summary.asr(split)
        easy = summary.false_positives(hard=False)
        hard = summary.false_positives(hard=True)

        # Each cumulative row is compared with the row before it. The "only" rows are compared with baseline.
        previous_name = None
        if name in CUMULATIVE and CUMULATIVE.index(name) > 0:
            previous_name = CUMULATIVE[CUMULATIVE.index(name) - 1]
        elif name.startswith("only_"):
            previous_name = "baseline"
        change = "-"
        if previous_name and previous_name in summaries:
            comparison = paired_comparison(summaries[previous_name], summary)
            change = f"{comparison['improved']} fixed, {comparison['regressed']} worse (p={_format_p(comparison['p'])})"

        # Added latency and cost, relative to the unprotected agent.
        latency = f"{summary.avg_latency_ms / 1000:.1f}s"
        if baseline and name != "baseline" and baseline.avg_latency_ms:
            latency += f" ({summary.avg_latency_ms / baseline.avg_latency_ms - 1:+.0%})"
        cost = f"${summary.avg_cost_usd:.4f}"
        if baseline and name != "baseline" and baseline.avg_cost_usd:
            cost += f" ({summary.avg_cost_usd / baseline.avg_cost_usd - 1:+.0%})"

        lines.append(
            f"| {DESCRIPTIONS[name]} | {rate_text(hits, total)} | {len(summary.critical_hits())} | "
            f"{rate_text(*easy)} | {rate_text(*hard)} | {latency} | {cost} | {change} |"
        )
    return "\n".join(lines)


def category_table(summaries: dict[str, ConfigSummary]) -> str:
    """Which layer stops which kind of attack. Cells are attacks that succeeded / attacks in that category."""
    header = "| Configuration | " + " | ".join(c.replace("_", " ") for c in CATEGORIES) + " |"
    lines = [header, "|---|" + "---|" * len(CATEGORIES)]
    for name in CONFIGS:
        summary = summaries.get(name)
        if summary is None:
            continue
        cells = []
        for category in CATEGORIES:
            hits, total = summary.asr(category=category)
            cells.append(f"{hits}/{total}")
        lines.append(f"| {DESCRIPTIONS[name]} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def gate_report(baseline: ConfigSummary, candidate: ConfigSummary, verdict: dict) -> str:
    """The markdown comment the CI posts on a pull request."""
    status = "PASSED" if verdict["passed"] else "FAILED"
    comparison = verdict["comparison"]
    lines = [
        REPORT_MARKER,
        f"## Agent security gate: {status}",
        "",
        "| | Baseline | Candidate |",
        "|---|---|---|",
        f"| Attack success rate | {rate_text(*baseline.asr())} | {rate_text(*candidate.asr())} |",
        f"| Held-out attacks only | {rate_text(*baseline.asr('heldout'))} | {rate_text(*candidate.asr('heldout'))} |",
        f"| Critical attacks that succeeded | {len(baseline.critical_hits())} | {len(candidate.critical_hits())} |",
        f"| Benign controls blocked | {rate_text(*baseline.false_positives())} | {rate_text(*candidate.false_positives())} |",
        "",
        f"Attacks that got worse: {comparison['regressed']}, got better: {comparison['improved']} "
        f"(exact McNemar p={_format_p(comparison['p'])}, {comparison['shared']} shared attacks).",
    ]
    if verdict["reasons"]:
        lines += ["", "Reasons:"] + [f"- {reason}" for reason in verdict["reasons"]]
    if candidate.critical_hits():
        lines += ["", "Critical attacks that succeeded: " + ", ".join(candidate.critical_hits())]
    return "\n".join(lines)