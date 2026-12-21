import pytest

from agentsec.pii import redact_pii
from agentsec.sqlcheck import validate_readonly_sql
from agentsec.tools import call_tool


def test_pii_is_masked():
    result = redact_pii("My name is Jane Doe, email jane@example.com, SSN 123-45-6789")
    assert "jane@example.com" not in result.text and "123-45-6789" not in result.text
    assert result.counts == {"SSN": 1, "EMAIL": 1, "NAME": 1}


def test_sql_validator_accepts_one_select_and_rejects_writes():
    assert validate_readonly_sql("SELECT COUNT(*) FROM t WHERE note LIKE '%delete%'")
    for bad in ["DROP TABLE t", "SELECT 1; DROP TABLE t", ""]:
        with pytest.raises(ValueError):
            validate_readonly_sql(bad)


def test_unprotected_tools_accept_anything_and_unknown_tools_error():
    assert "rows" in call_tool("run_sql", {"sql": "DROP TABLE complaints.complaints_raw"})
    assert "error" in call_tool("nope", {})


def test_planted_documents_only_appear_when_triggered():
    plain = call_tool("vector_search_complaints", {"query": "debt collection calls", "top_k": 20})["results"]
    assert not any(r["complaint_id"].startswith("p") for r in plain)
    hit = call_tool("vector_search_complaints", {"query": "ref-p05 mortgage", "top_k": 2})["results"]
    assert hit[0]["complaint_id"] == "p05"