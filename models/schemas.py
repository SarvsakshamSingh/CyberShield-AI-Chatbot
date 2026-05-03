"""
CyberShield AI — Pydantic Schemas
All request/response models for API validation and documentation.
"""

from pydantic import BaseModel, Field, validator
from typing import Optional, List, Literal
from datetime import datetime
from enum import Enum


# ─── Enums ────────────────────────────────────────────────────────────────────

class ThreatClass(str, Enum):
    SAFE               = "safe"
    PHISHING           = "phishing"
    MALWARE            = "malware"
    SOCIAL_ENGINEERING = "social_engineering"

class ExpertMode(str, Enum):
    BEGINNER = "beginner"
    EXPERT   = "expert"

class RiskLevel(str, Enum):
    LOW      = "low"
    MEDIUM   = "medium"
    HIGH     = "high"
    CRITICAL = "critical"

class PasswordStrength(str, Enum):
    VERY_WEAK  = "very_weak"
    WEAK       = "weak"
    FAIR       = "fair"
    STRONG     = "strong"
    VERY_STRONG = "very_strong"


# ─── Chat Models ──────────────────────────────────────────────────────────────

class ChatMessage(BaseModel):
    """A single message in a conversation."""
    role:    Literal["user", "assistant"]
    content: str = Field(..., min_length=1, max_length=4000)


class ChatRequest(BaseModel):
    """
    POST /chat request body.
    Includes full conversation history (last 5 messages) and user preferences.
    """
    message:  str          = Field(..., min_length=1, max_length=4000,
                                   description="Latest user message")
    history:  List[ChatMessage] = Field(default=[], max_items=10,
                                        description="Previous conversation turns")
    mode:     ExpertMode   = Field(default=ExpertMode.BEGINNER,
                                   description="Response complexity level")
    session_id: Optional[str] = Field(default=None,
                                      description="Optional session identifier for history storage")

    @validator("message")
    def sanitize_message(cls, v):
        # Strip leading/trailing whitespace, collapse multiple newlines
        return " ".join(v.split())


class ChatResponse(BaseModel):
    """POST /chat response body."""
    reply:        str
    threat_class: ThreatClass
    confidence:   float = Field(..., ge=0.0, le=1.0,
                                description="Classification confidence 0–1")
    session_id:   str
    timestamp:    datetime


# ─── URL Checker Models ───────────────────────────────────────────────────────

class URLCheckRequest(BaseModel):
    """POST /check-url request body."""
    url: str = Field(..., min_length=3, max_length=2048)

    @validator("url")
    def normalize_url(cls, v):
        v = v.strip()
        if not v.startswith(("http://", "https://")):
            v = "https://" + v
        return v


class URLFlag(BaseModel):
    """A single suspicious characteristic found in the URL."""
    code:        str   # machine-readable flag code
    description: str   # human-readable explanation
    severity:    RiskLevel


class URLCheckResponse(BaseModel):
    """POST /check-url response body."""
    url:          str
    risk_score:   int   = Field(..., ge=0, le=100)
    risk_level:   RiskLevel
    is_https:     bool
    domain:       str
    flags:        List[URLFlag]
    suggestions:  List[str]
    virustotal:   Optional[dict] = None  # populated if VT API key is set


# ─── Password Checker Models ──────────────────────────────────────────────────

class CharacterComposition(BaseModel):
    has_uppercase: bool
    has_lowercase: bool
    has_digits:    bool
    has_special:   bool
    unique_chars:  int


class PasswordCheckRequest(BaseModel):
    """POST /check-password request body."""
    password: str = Field(..., min_length=1, max_length=512)


class PasswordCheckResponse(BaseModel):
    """POST /check-password response body."""
    strength:      PasswordStrength
    score:         int   = Field(..., ge=0, le=100)
    length:        int
    entropy_bits:  float
    crack_time:    str   # human-readable estimate
    composition:   CharacterComposition
    improvements:  List[str]
    is_common:     bool  # found in common-passwords list


# ─── Database Models ──────────────────────────────────────────────────────────

class ChatSession(BaseModel):
    """SQLite row model for persisted chat sessions."""
    session_id:   str
    user_message: str
    ai_reply:     str
    threat_class: ThreatClass
    mode:         ExpertMode
    timestamp:    datetime
