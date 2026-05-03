"""
CyberShield AI — Chat Route
POST /api/chat — Context-aware cybersecurity chat endpoint.
"""

import uuid
from datetime import datetime
from fastapi import APIRouter, HTTPException

from models.schemas import ChatRequest, ChatResponse, ThreatClass
from services.ai_service import get_ai_response
from services.threat_classifier import classify_threat
from database.db import save_chat, get_session_history

router = APIRouter()


@router.post("/chat", response_model=ChatResponse)
async def chat(req: ChatRequest):
    """
    Handle a chat message:
    1. Classify threat via rule engine
    2. Call AI service with full context
    3. Persist exchange to SQLite
    4. Return structured response
    """
    session_id = req.session_id or str(uuid.uuid4())

    # Rule-based threat signal (fast, synchronous)
    signal = classify_threat(req.message)

    # AI response (async, uses OpenAI)
    try:
        reply, threat_class = await get_ai_response(
            user_message = req.message,
            history      = req.history,
            mode         = req.mode.value,
            signal       = signal,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"AI service error: {exc}")

    # Merge rule-engine classification with AI classification
    # AI takes precedence if confident; otherwise use rule engine
    final_class = threat_class if threat_class != ThreatClass.SAFE else signal.threat_class
    confidence  = max(signal.confidence, 0.7 if threat_class != ThreatClass.SAFE else 0.5)

    # Persist to DB (fire-and-forget style — don't block response)
    try:
        await save_chat(
            session_id   = session_id,
            user_message = req.message,
            ai_reply     = reply,
            threat_class = final_class.value,
            mode         = req.mode.value,
        )
    except Exception:
        pass  # DB failure should not break the chat response

    return ChatResponse(
        reply        = reply,
        threat_class = final_class,
        confidence   = round(confidence, 2),
        session_id   = session_id,
        timestamp    = datetime.utcnow(),
    )


@router.get("/chat/history/{session_id}")
async def get_history(session_id: str, limit: int = 10):
    """Retrieve stored chat history for a session."""
    rows = await get_session_history(session_id, limit=limit)
    return {"session_id": session_id, "messages": rows, "count": len(rows)}
