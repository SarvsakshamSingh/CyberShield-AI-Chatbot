"""
CyberShield AI — Password Intelligence Service
Analyzes password strength using:
  1. Entropy calculation (character set × length)
  2. Complexity rule checks (uppercase, lowercase, digits, special)
  3. Common password list detection (top-10k list subset)
  4. Crack time estimation (bcrypt 10-rounds as reference)
  5. Actionable improvement suggestions
"""

import math
import re
from models.schemas import PasswordStrength, CharacterComposition

# ─── Common Passwords (abbreviated — in production, load full rockyou/seclist) ─

COMMON_PASSWORDS = {
    "password", "123456", "password1", "12345678", "qwerty", "abc123",
    "monkey", "1234567", "letmein", "trustno1", "dragon", "baseball",
    "iloveyou", "master", "sunshine", "ashley", "bailey", "passw0rd",
    "shadow", "123123", "654321", "superman", "qazwsx", "michael",
    "football", "password2", "welcome", "login", "admin", "test",
    "1q2w3e4r", "1234", "1234567890", "000000", "111111", "qwerty123",
    "zxcvbnm", "pass", "hello", "charlie", "donald", "password123",
    "starwars", "iloveyou1", "jessica", "hunter2", "blink182", "696969",
}


# ─── Character Set Sizing ─────────────────────────────────────────────────────

def _charset_size(pw: str) -> int:
    size = 0
    if re.search(r"[a-z]", pw): size += 26
    if re.search(r"[A-Z]", pw): size += 26
    if re.search(r"[0-9]", pw): size += 10
    if re.search(r"[^A-Za-z0-9]", pw): size += 32
    return max(size, 1)


def _entropy(pw: str) -> float:
    """Shannon entropy in bits: log2(charset^length)."""
    return round(len(pw) * math.log2(_charset_size(pw)), 1)


# ─── Crack Time Estimation ───────────────────────────────────────────────────
# Reference: bcrypt cost=10 on modern GPU ≈ 100k hashes/sec
# Crack attempts = 2^entropy (worst case keyspace)

BCRYPT_HASHES_PER_SEC = 100_000   # GPU-cracking bcrypt@10

def _crack_time_estimate(entropy_bits: float) -> str:
    keyspace  = 2 ** entropy_bits
    seconds   = keyspace / BCRYPT_HASHES_PER_SEC

    thresholds = [
        (1,              "Instantly"),
        (60,             "Seconds"),
        (3_600,          "Minutes"),
        (86_400,         "Hours"),
        (2_592_000,      "Days"),
        (31_536_000,     "Months"),
        (3_153_600_000,  "Years"),
        (float("inf"),   "Centuries"),
    ]
    for limit, label in thresholds:
        if seconds <= limit:
            return label
    return "Theoretically uncrackable"


# ─── Scoring ──────────────────────────────────────────────────────────────────

def _score_password(pw: str, checks: dict, entropy: float) -> int:
    score = 0
    score += min(30, len(pw) * 2)          # up to 30 pts for length
    if checks["has_uppercase"]:  score += 15
    if checks["has_lowercase"]:  score += 10
    if checks["has_digits"]:     score += 15
    if checks["has_special"]:    score += 20
    if checks["no_common"]:      score += 10
    # Entropy bonus
    if entropy >= 50: score += 5
    if entropy >= 70: score += 5
    return min(100, score)


def _strength_from_score(score: int) -> PasswordStrength:
    if score < 25: return PasswordStrength.VERY_WEAK
    if score < 45: return PasswordStrength.WEAK
    if score < 65: return PasswordStrength.FAIR
    if score < 85: return PasswordStrength.STRONG
    return PasswordStrength.VERY_STRONG


def _build_improvements(pw: str, checks: dict) -> list[str]:
    tips = []
    if not checks["long_enough"]:
        tips.append("Use at least 12 characters — longer is exponentially stronger.")
    if not checks["has_uppercase"]:
        tips.append("Add uppercase letters (A–Z) to expand the character set.")
    if not checks["has_lowercase"]:
        tips.append("Include lowercase letters (a–z).")
    if not checks["has_digits"]:
        tips.append("Include at least one digit (0–9).")
    if not checks["has_special"]:
        tips.append("Add special characters (!@#$%^&*) — this has the biggest impact on security.")
    if not checks["no_common"]:
        tips.append("This password is in known breach databases — choose something unique.")
    if checks["long_enough"] and not checks["very_long"]:
        tips.append("Consider using a passphrase (e.g., 'correct-horse-battery-staple') for 16+ chars.")
    if len(tips) == 0:
        tips.append("Excellent password! Store it in a password manager (Bitwarden, 1Password).")
        tips.append("Enable multi-factor authentication (MFA) wherever possible.")
    return tips


# ─── Public Entry Point ───────────────────────────────────────────────────────

def analyze_password(pw: str) -> dict:
    """
    Analyze a password and return a dict matching PasswordCheckResponse schema.
    """
    checks = {
        "has_uppercase": bool(re.search(r"[A-Z]", pw)),
        "has_lowercase": bool(re.search(r"[a-z]", pw)),
        "has_digits":    bool(re.search(r"[0-9]", pw)),
        "has_special":   bool(re.search(r"[^A-Za-z0-9]", pw)),
        "no_common":     pw.lower() not in COMMON_PASSWORDS,
        "long_enough":   len(pw) >= 12,
        "very_long":     len(pw) >= 16,
    }

    entropy    = _entropy(pw)
    score      = _score_password(pw, checks, entropy)
    strength   = _strength_from_score(score)
    crack_time = _crack_time_estimate(entropy)
    unique_chars = len(set(pw))

    composition = CharacterComposition(
        has_uppercase = checks["has_uppercase"],
        has_lowercase = checks["has_lowercase"],
        has_digits    = checks["has_digits"],
        has_special   = checks["has_special"],
        unique_chars  = unique_chars,
    )

    return {
        "strength":     strength,
        "score":        score,
        "length":       len(pw),
        "entropy_bits": entropy,
        "crack_time":   crack_time,
        "composition":  composition,
        "improvements": _build_improvements(pw, checks),
        "is_common":    not checks["no_common"],
    }
