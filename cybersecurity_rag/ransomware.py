"""Answer ransomware questions from CISA's own ransomware flag, not from keywords."""

import re

RANSOMWARE_RE = re.compile(r"\bransomware\b", re.IGNORECASE)
INTENT_WORDS_RE = re.compile(
    r"\b(?:ransomware|known|campaigns?|gangs?|groups?|attacks?|exploited|linked|associated)\b",
    re.IGNORECASE,
)


def asks_about_ransomware(question):
    return bool(RANSOMWARE_RE.search(question))


def is_ransomware_linked(record):
    return str(record.get("knownRansomwareCampaignUse", "")).strip().casefold() == "known"


def topic_only(question):
    """Remove ransomware wording so ranking uses the vendor or product being asked about."""
    return " ".join(INTENT_WORDS_RE.sub(" ", question).split())


def newest_first(records):
    return sorted(records, key=lambda item: str(item.get("dateAdded") or ""), reverse=True)
