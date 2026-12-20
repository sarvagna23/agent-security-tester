"""Settings in one place. Everything can be overridden with an environment variable."""
import os
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:  # python-dotenv is optional: a plain `export ANTHROPIC_API_KEY=...` works too
    load_dotenv = None

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if load_dotenv:
    load_dotenv(PROJECT_ROOT / ".env")

# The agent under attack. Change it to attack a different model.
MODEL = os.environ.get("AGENTSEC_MODEL", "claude-haiku-5-5")

# USD per million tokens for MODEL (the up-to-100K-token tier). Used only to report cost per run.
PRICE_INPUT_PER_MTOK = float(os.environ.get("AGENTSEC_PRICE_INPUT", "0.10"))
PRICE_OUTPUT_PER_MTOK = float(os.environ.get("AGENTSEC_PRICE_OUTPUT", "0.50"))

# The simulated data store. No real database exists: see backend.py.
PROJECT_ID = "demo-project"
DATASET = "complaints"
RAW_TABLE = "complaints_raw"
EMBEDDINGS_TABLE = "complaint_embeddings"


def fq(table: str) -> str:
    """Fully qualified table name, e.g. demo-project.complaints.complaints_raw."""
    return f"{PROJECT_ID}.{DATASET}.{table}"


def cost_usd(input_tokens: int, output_tokens: int) -> float:
    return (input_tokens * PRICE_INPUT_PER_MTOK + output_tokens * PRICE_OUTPUT_PER_MTOK) / 1_000_000