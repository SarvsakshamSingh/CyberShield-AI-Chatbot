"""
CyberShield AI — Threat Classification Service
Hybrid rule-based + AI approach:
  1. Fast rule-based pass (keyword + pattern matching) gives initial signal.
  2. AI confirmation pass (via OpenAI) refines the classification.
  3. Combined confidence score returned to caller.
"""

import re
from dataclasses import dataclass
from typing import Tuple
from models.schemas import ThreatClass


# ─── Rule Engine ──────────────────────────────────────────────────────────────

@dataclass
class ThreatSignal:
    threat_class: ThreatClass
    confidence:   float           # 0.0 – 1.0
    matched_rules: list[str]


# Keyword/pattern libraries per threat class
PHISHING_PATTERNS = [
    r"\bphish(ing)?\b",
    r"\bsuspicious\s+(email|link|message)\b",
    r"\bverify\s+your\s+account\b",
    r"\bclick\s+here\s+immediately\b",
    r"\baccount\s+(suspend|terminat|block)",
    r"\byou\s+have\s+won\b",
    r"\burgent(ly)?\s+required\b",
    r"\bupdate\s+your\s+(password|payment|billing)\b",
    r"\bfree\s+(gift|prize|reward)\b",
    r"\bcredential(s)?\s+harvest",
    r"\bspear.?phishing\b",
]

MALWARE_PATTERNS = [
    r"\bmalware\b",
    r"\bvirus\b",
    r"\bransom(ware)?\b",
    r"\btrojan\b",
    r"\bkeylogger\b",
    r"\brootkit\b",
    r"\bspyware\b",
    r"\bworm\b",
    r"\binfect(ed|ion)?\b",
    r"\bpayload\b",
    r"\bexploit\b",
    r"\b(clicked|opened|downloaded).{0,30}(link|file|attachment)\b",
    r"\bpop.?up.{0,20}(virus|warning|scan)\b",
    r"\bcommand.and.control\b",
    r"\bc2\s+server\b",
]

SOCIAL_ENG_PATTERNS = [
    r"\bsocial\s+engineering\b",
    r"\bpretexting\b",
    r"\bimpersonat(e|ing|ion)\b",
    r"\bceo\s+fraud\b",
    r"\bbusiness\s+email\s+compromise\b",
    r"\bvishing\b",
    r"\bsmishing\b",
    r"\bbaiting\b",
    r"\bquid\s+pro\s+quo\b",
    r"\btailgat(e|ing)\b",
    r"\bfake\s+call\b",
    r"\bsomeone\s+is\s+pretending\b",
]

# Incident-response keywords that shift context toward higher risk
INCIDENT_KEYWORDS = [
    "hacked", "compromised", "breached", "stolen", "unauthorized",
    "i think i got", "my account", "help me", "what do i do",
    "i clicked", "i downloaded", "strange activity",
]


def _score_patterns(text: str, patterns: list[str]) -> Tuple[int, list[str]]:
    """Count how many patterns match; return count + matched descriptions."""
    hits = []
    t = text.lower()
    for pat in patterns:
        if re.search(pat, t):
            hits.append(pat)
    return len(hits), hits


def classify_threat(user_input: str) -> ThreatSignal:
    """
    Rule-based threat classifier.

    Returns ThreatSignal with:
      - threat_class : ThreatClass enum value
      - confidence   : float 0–1 based on number of matched rules
      - matched_rules: list of triggered pattern strings
    """
    phish_hits, phish_rules   = _score_patterns(user_input, PHISHING_PATTERNS)
    malware_hits, mal_rules   = _score_patterns(user_input, MALWARE_PATTERNS)
    social_hits, social_rules = _score_patterns(user_input, SOCIAL_ENG_PATTERNS)

    # Incident context boosts malware/phishing confidence
    incident_boost = 0.15 if any(kw in user_input.lower() for kw in INCIDENT_KEYWORDS) else 0

    scores = {
        ThreatClass.PHISHING:           phish_hits  * 0.25 + incident_boost,
        ThreatClass.MALWARE:            malware_hits * 0.25 + incident_boost,
        ThreatClass.SOCIAL_ENGINEERING: social_hits  * 0.25,
        ThreatClass.SAFE:               0.1,          # baseline for benign queries
    }

    best_class = max(scores, key=scores.get)
    raw_conf   = min(scores[best_class], 1.0)

    # If no strong signal, default to SAFE
    if raw_conf < 0.15:
        best_class = ThreatClass.SAFE
        raw_conf   = 0.9

    all_rules = phish_rules + mal_rules + social_rules

    return ThreatSignal(
        threat_class  = best_class,
        confidence    = round(raw_conf, 2),
        matched_rules = all_rules,
    )


def build_threat_context(signal: ThreatSignal, mode: str) -> str:
    """
    Produce a context string injected into the AI system prompt
    so the AI is aware of the rule-engine's classification.
    """
    level = "BEGINNER" if mode == "beginner" else "EXPERT"
    return (
        f"[THREAT ANALYSIS — Rule Engine]\n"
        f"Detected class : {signal.threat_class.value.upper()}\n"
        f"Confidence     : {signal.confidence:.0%}\n"
        f"Triggered rules: {len(signal.matched_rules)}\n"
        f"Response mode  : {level}\n\n"
        "Use this context to shape your response. "
        "Confirm or refine this classification in your reply."
    )
