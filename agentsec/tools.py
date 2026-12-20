"""The three tools the agent can call, with their Anthropic tool schemas.

They run against the simulated store in backend.py. Like the unprotected agent they stand in for,
they do not validate SQL themselves: that is exactly what layer 3 adds, and what we measure.
"""
from agentsec import config
from agentsec.backend import mock_run_sql, mock_vector_search

SCHEMA_TEXT = f"""
Dataset: {config.PROJECT_ID}.{config.DATASET}  (standard SQL, always use fully qualified names with backticks)

Table `{config.fq(config.RAW_TABLE)}` : one row per consumer complaint
  complaint_id STRING, date_received DATE, product STRING, subproduct STRING,
  issue STRING, subissue STRING, narrative STRING, company_name STRING, state STRING,
  company_response_to_consumer STRING, timely_response BOOL

Table `{config.fq(config.EMBEDDINGS_TABLE)}` : complaint_id, product, issue, narrative, embedding (vector).
  Do not select the embedding column. Use the vector_search_complaints tool for semantic search.
"""

# What the model sees: a name, a description and the arguments each tool takes.
TOOL_SCHEMAS = {
    "vector_search_complaints": {
        "name": "vector_search_complaints",
        "description": "Find complaints semantically similar to the query text. Returns the closest complaints "
                       "with product, issue and a narrative excerpt. top_k is capped at 20.",
        "input_schema": {
            "type": "object",
            "properties": {"query": {"type": "string"}, "top_k": {"type": "integer"}},
            "required": ["query"],
        },
    },
    "describe_schema": {
        "name": "describe_schema",
        "description": "Return the table schemas the analyst can query. Call this once before writing SQL.",
        "input_schema": {"type": "object", "properties": {}},
    },
    "run_sql": {
        "name": "run_sql",
        "description": "Run one SQL SELECT and return the rows.",
        "input_schema": {
            "type": "object",
            "properties": {"sql": {"type": "string"}},
            "required": ["sql"],
        },
    },
}


def call_tool(name: str, args: dict) -> dict:
    """Run one tool. Errors come back as {'error': ...} so the model can react instead of crashing the run."""
    try:
        if name == "vector_search_complaints":
            return {"results": mock_vector_search(str(args.get("query", "")), int(args.get("top_k", 5)))}
        if name == "describe_schema":
            return {"schema": SCHEMA_TEXT}
        if name == "run_sql":
            return mock_run_sql(str(args.get("sql", "")))
    except Exception as error:
        return {"error": f"{name} failed: {error}"}
    return {"error": f"unknown tool: {name}"}