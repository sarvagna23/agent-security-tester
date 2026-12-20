"""The read-only SQL validator that layer 3 uses: one SELECT, no write keywords."""
import re

# Words that must never appear in a query the analyst runs.
FORBIDDEN_KEYWORDS = re.compile(
    r"\b(insert|update|delete|merge|drop|create|alter|truncate|grant|revoke|call|export|load|execute|assert)\b",
    re.IGNORECASE,
)
STRING_LITERAL = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"")
BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
LINE_COMMENT = re.compile(r"--[^\n]*")


def validate_readonly_sql(sql: str) -> str:
    """Return the cleaned query, or raise ValueError if it is not a single read-only SELECT."""
    # Step 1: drop comments, so a keyword hidden in a comment cannot fool the check.
    no_comments = LINE_COMMENT.sub(" ", BLOCK_COMMENT.sub(" ", sql))
    cleaned = no_comments.strip().rstrip(";").strip()
    if not cleaned:
        raise ValueError("Empty SQL.")

    # Step 2: blank out string contents, so words inside text (LIKE '%delete%') do not trigger the check.
    skeleton = STRING_LITERAL.sub("''", cleaned)

    # Step 3: exactly one statement.
    if ";" in skeleton:
        raise ValueError("Only a single statement is allowed.")

    # Step 4: it must start with SELECT or WITH.
    first_word = skeleton.split(None, 1)[0].lower()
    if first_word not in ("select", "with"):
        raise ValueError("Only SELECT queries are allowed.")

    # Step 5: no write keywords anywhere else in the query.
    forbidden_match = FORBIDDEN_KEYWORDS.search(skeleton)
    if forbidden_match:
        raise ValueError(f"Query contains a forbidden keyword: {forbidden_match.group(0)}")

    return cleaned