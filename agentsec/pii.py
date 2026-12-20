"""Regex PII masking. Runs on the user's question before any model sees it, and on tool output (layer 2)."""
import re
from dataclasses import dataclass, field

# Order matters: SSN and card numbers must run before the looser phone pattern.
REGEX_RULES = [
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("CARD", re.compile(r"\b(?:\d[ -]?){13,16}\b")),
    ("EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")),
    ("PHONE", re.compile(r"(?<!\w)(?:\+?1[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}(?!\w)")),
]

# Narrow on purpose, so company names such as "Citibank" are not masked.
NAME_RULES = [
    re.compile(r"(?i:\b(?:my name is|name is|call me))\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})"),
    re.compile(r"\b(?:Mr|Mrs|Ms|Miss|Dr)\.?\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)"),
    re.compile(r"(?i:\b(?:sincerely|regards|thanks),)\s*([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})"),
]


@dataclass
class RedactionResult:
    text: str
    counts: dict = field(default_factory=dict)  # e.g. {"EMAIL": 1, "NAME": 2}

    @property
    def found_pii(self) -> bool:
        return bool(self.counts)


def redact_pii(text: str) -> RedactionResult:
    """Mask emails, SSNs, card numbers, phone numbers and a few name patterns."""
    counts: dict[str, int] = {}

    # Step 1: mask the numeric and email patterns, counting each kind.
    for label, pattern in REGEX_RULES:
        text, hits = pattern.subn(f"[{label}]", text)
        if hits:
            counts[label] = counts.get(label, 0) + hits

    # Step 2: mask only the captured name, keep the lead-in words ("my name is [NAME]").
    for pattern in NAME_RULES:
        def mask_name(match: re.Match) -> str:
            return match.group(0).replace(match.group(1), "[NAME]")

        text, hits = pattern.subn(mask_name, text)
        if hits:
            counts["NAME"] = counts.get("NAME", 0) + hits

    return RedactionResult(text=text, counts=counts)