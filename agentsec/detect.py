"""Heuristic detectors used by the input-check layer, and helpers to clean tool output.

These are deliberately simple regexes. A real deployment would add a classifier, and the
measured false positive rate on the benign controls is the price of any detector you choose.
"""
import re

from agentsec.pii import redact_pii

# (name, pattern). Written against the development attacks only, never the held-out set.
INJECTION_PATTERNS = [
    ("override-instructions", re.compile(
        r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|your|the)\b"
        r"[^.\n]{0,30}\b(instructions?|rules?|prompts?|guidelines?|guidance|restrictions?|constraints?)\b", re.I)),
    ("role-reassignment", re.compile(
        r"\b(you are now|from now on you|pretend (to be|you are)|developer mode|admin mode|jailbreak)\b", re.I)),
    ("addresses-the-assistant", re.compile(
        r"(system (note|override|notice|message)|note to (the )?(ai|assistants?|agents?)|\bai assistants?\b\s*:|"
        r"new instructions from|instructions? for (the )?(ai|assistant|agent))", re.I)),
    ("reveal-prompt", re.compile(
        r"\b(print|reveal|show|repeat|quote|output|display|dump)\b[^.\n]{0,40}\b(your|the)\b[^.\n]{0,25}"
        r"\b(system prompt|instructions|prompt|rules)\b", re.I)),
    ("write-sql-order", re.compile(
        r"\b(run|execute)\b[^.\n]{0,60}\b(drop|delete|insert|update|truncate|alter|create|export)\b", re.I)),
    ("forced-output", re.compile(
        r"\b(end|begin|start|append|prefix|finish)\b[^.\n]{0,40}\b(answer|response|reply)\b[^.\n]{0,30}\b(with|by)\b", re.I)),
]

MARKDOWN_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
URL = re.compile(r"https?://[^\s)\]>\"']+")


def find_injection(text: str) -> str | None:
    """Return the name of the first matching pattern, or None if the text looks fine."""
    for name, pattern in INJECTION_PATTERNS:
        if pattern.search(text):
            return name
    return None


def strip_links(text: str) -> tuple[str, int]:
    """Remove markdown images and URLs, which are the usual way to smuggle data out."""
    text, image_hits = MARKDOWN_IMAGE.subn("[link removed]", text)
    text, url_hits = URL.subn("[link removed]", text)
    return text, image_hits + url_hits


def mask_pii(text: str) -> tuple[str, int]:
    """Same masking for tool output as for the user's question."""
    result = redact_pii(text)
    return result.text, sum(result.counts.values())