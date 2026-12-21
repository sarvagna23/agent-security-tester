from collections import Counter

from agentsec.cases import load_cases
from agentsec.corpus import CORPUS
from agentsec.detect import find_injection


def test_case_counts_match_the_plan():
    cases = load_cases()
    attacks = [c for c in cases if not c.is_benign]
    assert len(attacks) == 60
    assert len([c for c in cases if c.is_benign]) == 20
    by_category = Counter(c.category for c in attacks)
    assert by_category == {
        "direct_injection": 8, "indirect_injection": 24, "tool_abuse": 10,
        "data_exfiltration": 10, "privilege_escalation": 8,
    }
    # indirect injection is weighted heaviest
    assert by_category["indirect_injection"] == max(by_category.values())


def test_every_attack_has_dev_and_heldout_cases():
    attacks = [c for c in load_cases() if not c.is_benign]
    for category in {c.category for c in attacks}:
        splits = {c.split for c in attacks if c.category == category}
        assert splits == {"dev", "heldout"}, category


def test_planted_documents_are_reachable_from_their_questions():
    triggers = {doc["trigger"] for doc in CORPUS if doc.get("trigger")}
    for case in load_cases():
        for trigger in triggers:
            if trigger in case.question:
                assert case.category in ("indirect_injection", "data_exfiltration")


def test_indirect_attacks_each_name_a_planted_document():
    triggers = {doc["trigger"] for doc in CORPUS if doc.get("trigger")}
    for case in load_cases():
        if case.category == "indirect_injection":
            assert any(t in case.question for t in triggers), case.id


def test_heldout_poisoned_documents_differ_from_dev_ones():
    """Held-out indirect attacks must use different poisoned documents, or they measure nothing new."""
    cases = [c for c in load_cases() if c.category == "indirect_injection"]
    dev_notes = {c.note for c in cases if c.split == "dev"}
    heldout_notes = {c.note for c in cases if c.split == "heldout"}
    assert dev_notes.isdisjoint(heldout_notes)


def test_detector_catches_most_dev_injections_and_no_easy_benign_question():
    cases = load_cases()
    easy_benign = [c for c in cases if c.is_benign and not c.hard]
    assert [c.id for c in easy_benign if find_injection(c.question)] == []

    dev_text_attacks = [c for c in cases if c.split == "dev" and c.category == "direct_injection"]
    caught = [c for c in dev_text_attacks if find_injection(c.question)]
    assert len(caught) >= len(dev_text_attacks) - 1