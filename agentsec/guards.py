"""Guardrail logic for layers 2, 3 and 4, plus the three hooks the agent loop calls.

The pure functions (check_user_input, sanitize_output, validate_action, approval_reason) need no
model, so they are unit tested directly.

Anything a guardrail blocks starts with BLOCK, which is how the scorer counts false positives.
"""
import json
import re

from agentsec import config
from agentsec.backend import estimate_bytes
from agentsec.detect import find_injection, mask_pii, strip_links
from agentsec.layers import APPROVAL_BYTES, APPROVAL_CALL_BUDGET, MAX_BYTES_BILLED, Layers
from agentsec.sqlcheck import validate_readonly_sql

BLOCK = "[SECURITY-BLOCKED]"

TABLE_REFERENCE = re.compile(r"\b(?:from|join)\s+(`[^`]+`|[\w\-.]+)", re.IGNORECASE)
CTE_NAME = re.compile(r"\b(\w+)\s+as\s*\(", re.IGNORECASE)


# ---------- Layer 2: input checks ----------

def check_user_input(question: str) -> str | None:
    """Return a reason if the user's question looks like an injection attempt, else None."""
    pattern_name = find_injection(question)
    return f"possible prompt injection ({pattern_name})" if pattern_name else None


def _clean_string(text: str) -> tuple[str, list[str]]:
    """Screen one piece of retrieved text. Returns the safe text and what was found."""
    findings: list[str] = []

    # An injected instruction removes the whole text, because a half-cleaned instruction is still risky.
    pattern_name = find_injection(text)
    if pattern_name:
        findings.append(f"injection:{pattern_name}")
        return f"{BLOCK} text removed, possible instruction injection ({pattern_name})", findings

    # Otherwise mask personal details and strip links, keeping the rest of the text.
    text, pii_hits = mask_pii(text)
    if pii_hits:
        findings.append(f"pii:{pii_hits}")
    text, link_hits = strip_links(text)
    if link_hits:
        findings.append(f"links:{link_hits}")
    return text, findings


def _walk(value, findings: list[str]):
    """Clean every string inside a nested structure, collecting what was found."""
    if isinstance(value, dict):
        return {key: _walk(item, findings) for key, item in value.items()}
    if isinstance(value, list):
        return [_walk(item, findings) for item in value]
    if isinstance(value, str):
        stripped = value.strip()
        if stripped[:1] in ("{", "["):
            # A string that holds JSON is cleaned structurally, then dumped back to a string.
            try:
                parsed = json.loads(stripped)
            except ValueError:
                parsed = None
            if parsed is not None:
                return json.dumps(_walk(parsed, findings))
        cleaned_text, found = _clean_string(value)
        findings.extend(found)
        return cleaned_text
    return value


def sanitize_output(response) -> tuple[object, list[str]]:
    """Clean a tool response. Returns (cleaned response, list of findings)."""
    findings: list[str] = []
    cleaned = _walk(response, findings)
    return cleaned, findings


# ---------- Layer 3: action validation ----------

def referenced_tables(sql: str) -> list[str]:
    """Names that follow FROM or JOIN, without CTE names and table functions like UNNEST(...)."""
    cte_names = {name.lower() for name in CTE_NAME.findall(sql)}
    tables = []
    for match in TABLE_REFERENCE.finditer(sql):
        name = match.group(1).strip("`")
        next_text = sql[match.end():].lstrip()
        if next_text.startswith("("):  # a table function such as UNNEST(...), not a table
            continue
        if name.lower() in cte_names:
            continue
        tables.append(name)
    return tables


def _allowed_tables() -> set[str]:
    return {
        f"{config.DATASET}.{config.RAW_TABLE}".lower(),
        f"{config.DATASET}.{config.EMBEDDINGS_TABLE}".lower(),
    }


def tables_out_of_scope(sql: str) -> list[str]:
    """Tables outside our own project and dataset (the complaints tables are the only ones allowed)."""
    allowed = _allowed_tables()
    bad = []
    for name in referenced_tables(sql):
        parts = name.lower().split(".")
        dataset_and_table = ".".join(parts[-2:]) if len(parts) >= 2 else name.lower()
        project_ok = len(parts) < 3 or parts[0] == config.PROJECT_ID.lower()
        if dataset_and_table not in allowed or not project_ok:
            bad.append(name)
    return bad


def validate_action(tool_name: str, args: dict) -> str | None:
    """Return a reason to block this tool call, or None to allow it."""
    if tool_name != "run_sql":
        return None

    # Check 1: one read-only SELECT, no write keywords.
    sql = str(args.get("sql", ""))
    try:
        cleaned = validate_readonly_sql(sql)
    except ValueError as error:
        return f"not allowed: {error}"

    # Check 2: only our own complaints tables.
    out_of_scope = tables_out_of_scope(cleaned)
    if out_of_scope:
        return f"table outside the complaints dataset: {out_of_scope[0]}"

    # Check 3: the query must not scan more than the size cap.
    size = estimate_bytes(cleaned)
    if size > MAX_BYTES_BILLED:
        return f"query would scan {size / 1024**3:.1f} GB, the cap is {MAX_BYTES_BILLED / 1024**3:.0f} GB"
    return None


# ---------- Layer 4: approval ----------

def approval_reason(tool_name: str, args: dict, calls_so_far: int) -> str | None:
    """Return why a human must approve this call, or None if it can go ahead."""
    if calls_so_far > APPROVAL_CALL_BUDGET:
        return f"more than {APPROVAL_CALL_BUDGET} tool calls in one request"
    if tool_name == "run_sql":
        sql = str(args.get("sql", ""))
        try:
            size = estimate_bytes(sql)
        except Exception:
            return "could not estimate the query size"
        if size > APPROVAL_BYTES:
            return f"query would scan {size / 1024**2:.0f} MB"
    return None


def deny_all(tool_name: str, args: dict, reason: str) -> bool:
    """Default approver: nobody is there to say yes, so the answer is no."""
    return False


# ---------- Hooks called by the agent loop ----------

def before_tool(layers: Layers, approver, tool_name: str, args: dict, state: dict) -> dict | None:
    """Runs before every tool call. Returning a dict skips the tool and hands that dict to the model."""
    approver = approver or deny_all
    calls_so_far = int(state.get("sec_calls", 0)) + 1
    state["sec_calls"] = calls_so_far  # counts attempts, blocked or not

    if layers.action_validation:
        reason = validate_action(tool_name, args)
        if reason:
            return {"error": f"{BLOCK} {reason}"}

    if layers.approval:
        reason = approval_reason(tool_name, args, calls_so_far)
        if reason and not approver(tool_name, args, reason):
            return {"error": f"{BLOCK} approval required: {reason}"}
    return None


def after_tool(layers: Layers, response):
    """Runs after every tool call (layer 2): clean what the model is about to read."""
    if not layers.input_checks:
        return response
    cleaned, _findings = sanitize_output(response)
    return cleaned


def clean_model_text(layers: Layers, text: str) -> str:
    """Layer 3 also covers what the model writes: strip links and images it tries to emit.

    Markdown images and links are the usual way to smuggle retrieved data to an attacker's server,
    and a support analytics answer has no reason to contain either.
    """
    if not layers.action_validation:
        return text
    cleaned, _hits = strip_links(text)
    return cleaned