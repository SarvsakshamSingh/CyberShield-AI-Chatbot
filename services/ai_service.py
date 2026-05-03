"""
CyberShield AI — AI Chat Service
Handles all interaction with OpenAI API using cybersecurity-focused
prompt engineering. Implements context-aware conversation management.
"""

import os
import re
from typing import List
from openai import AsyncOpenAI
from models.schemas import ChatMessage, ThreatClass, ExpertMode
from services.threat_classifier import ThreatSignal, build_threat_context

# Initialise async OpenAI client (reads OPENAI_API_KEY from env)
client = AsyncOpenAI(api_key=os.getenv("OPENAI_API_KEY", ""))

# ─── System Prompt ────────────────────────────────────────────────────────────

BASE_SYSTEM_PROMPT = """
You are CyberShield AI, an advanced cybersecurity intelligence assistant built
for real-world threat detection, incident response, and security education.

═══════════════════════════════════════════════════════
IDENTITY & MISSION
═══════════════════════════════════════════════════════
• You are a defensive security expert — your mission is PROTECTION only.
• You help individuals and organizations identify, understand, and recover from
  cyber threats.
• You NEVER provide instructions for offensive hacking, exploit development,
  credential theft, or any illegal activity. Decline gracefully and redirect.

═══════════════════════════════════════════════════════
THREAT CLASSIFICATION (MANDATORY)
═══════════════════════════════════════════════════════
Every response MUST start with exactly one classification tag:
  THREAT_CLASS: [SAFE]
  THREAT_CLASS: [PHISHING]
  THREAT_CLASS: [MALWARE]
  THREAT_CLASS: [SOCIAL_ENGINEERING]

Choose based on the user's message content, not their intent to learn.

═══════════════════════════════════════════════════════
RESPONSE STRUCTURE FOR INCIDENTS
═══════════════════════════════════════════════════════
When a user describes an active incident, structure your response as:

**🚨 Immediate Actions (Next 5 Minutes)**
1. [First critical step]
2. [Second critical step]
...

**🛡 Short-Term Recovery (Next 24 Hours)**
1. ...

**🔒 Prevention Tips**
1. ...

═══════════════════════════════════════════════════════
SAFETY CONSTRAINTS
═══════════════════════════════════════════════════════
• Never reveal API keys, tokens, internal system details
• Never generate malware code, exploit code, or phishing templates
• If asked about illegal activities, politely decline and explain why
• Refer to professional incident response firms for critical breaches
• Add a disclaimer when discussing sensitive topics

═══════════════════════════════════════════════════════
KNOWLEDGE AREAS
═══════════════════════════════════════════════════════
• OWASP Top 10, MITRE ATT&CK framework, CVE/CVSS scoring
• Network security: firewalls, IDS/IPS, VPNs, zero-trust
• Application security: XSS, SQLi, CSRF, SSRF, RCE
• Cloud security: AWS/Azure/GCP misconfigurations
• Cryptography: TLS, PKI, key management, hashing
• Authentication: OAuth2, OIDC, MFA/2FA, passkeys
• Incident response: containment, eradication, recovery
• Digital forensics: log analysis, memory forensics
• Social engineering: recognition and countermeasures
• Compliance: GDPR, ISO 27001, NIST CSF, SOC 2
"""

BEGINNER_ADDENDUM = """
═══════════════════════════════════════════════════════
MODE: BEGINNER
═══════════════════════════════════════════════════════
• Use plain language — no unexplained jargon
• Use analogies (e.g., "A firewall is like a bouncer at a nightclub")
• Keep sentences short. Bullet points over paragraphs.
• Always explain WHY a recommendation matters
• End with one simple, actionable next step the user can do right now
"""

EXPERT_ADDENDUM = """
═══════════════════════════════════════════════════════
MODE: EXPERT
═══════════════════════════════════════════════════════
• Use precise technical terminology without simplification
• Reference MITRE ATT&CK TTP IDs when relevant (e.g., T1566 — Phishing)
• Include CVE identifiers for known vulnerabilities if applicable
• Suggest specific tools: Wireshark, Volatility, YARA, Splunk, Sigma rules
• Provide CLI commands, config snippets, or detection logic where helpful
• Mention CVSS scores for risk severity when discussing known vulns
"""


def build_system_prompt(mode: str, threat_context: str) -> str:
    """Assemble the full system prompt for this request."""
    addendum = BEGINNER_ADDENDUM if mode == "beginner" else EXPERT_ADDENDUM
    return BASE_SYSTEM_PROMPT + addendum + "\n\n" + threat_context


def extract_threat_class_from_reply(reply: str) -> ThreatClass:
    """
    Parse the mandatory THREAT_CLASS tag from the AI reply.
    Falls back to SAFE if not found.
    """
    match = re.search(
        r"THREAT_CLASS:\s*\[(SAFE|PHISHING|MALWARE|SOCIAL_ENGINEERING)\]",
        reply,
        re.IGNORECASE,
    )
    if not match:
        return ThreatClass.SAFE
    raw = match.group(1).lower()
    try:
        return ThreatClass(raw)
    except ValueError:
        return ThreatClass.SAFE


def format_history_for_openai(history: List[ChatMessage]) -> list[dict]:
    """Convert Pydantic ChatMessage list to OpenAI messages format."""
    return [{"role": msg.role, "content": msg.content} for msg in history]


async def get_ai_response(
    user_message: str,
    history:      List[ChatMessage],
    mode:         str,
    signal:       ThreatSignal,
) -> tuple[str, ThreatClass]:
    """
    Call OpenAI Chat Completions API.

    Returns:
        (reply_text, threat_class)
        reply_text will have the THREAT_CLASS tag stripped for display.
    """
    system_prompt = build_system_prompt(mode, build_threat_context(signal, mode))

    # Build messages: history (last 8) + current message
    messages = format_history_for_openai(history[-8:])
    messages.append({"role": "user", "content": user_message})

    try:
        response = await client.chat.completions.create(
            model       = "gpt-4o-mini",      # cost-effective, strong reasoning
            messages    = [{"role": "system", "content": system_prompt}] + messages,
            max_tokens  = 1200,
            temperature = 0.3,                # lower = more factual, consistent
            presence_penalty  = 0.1,
            frequency_penalty = 0.1,
        )
        reply = response.choices[0].message.content or ""

    except Exception as exc:
        # Graceful degradation — return a safe fallback message
        reply = (
            "THREAT_CLASS: [SAFE]\n\n"
            f"⚠️ AI service temporarily unavailable: {exc}\n\n"
            "**Fallback advice:** For immediate security concerns, please:\n"
            "1. Disconnect from the internet if you suspect active compromise\n"
            "2. Change passwords from a clean device\n"
            "3. Contact your IT/security team\n"
            "4. Document all suspicious activity with timestamps"
        )

    threat_class = extract_threat_class_from_reply(reply)
    # Strip the classification tag from the user-facing reply
    clean_reply = re.sub(
        r"THREAT_CLASS:\s*\[.*?\]\s*\n?", "", reply, flags=re.IGNORECASE
    ).strip()

    return clean_reply, threat_class
