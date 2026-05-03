"""
CyberShield AI — URL Checker Route
POST /api/check-url — Multi-layer URL safety analysis.
"""

import json
from fastapi import APIRouter, HTTPException
from models.schemas import URLCheckRequest, URLCheckResponse
from services.url_analyzer import analyze_url
from database.db import save_url_scan

router = APIRouter()


@router.post("/check-url", response_model=URLCheckResponse)
async def check_url(req: URLCheckRequest):
    """
    Analyze a URL for phishing/malware indicators.
    Runs protocol, domain, path, and optional VirusTotal checks.
    """
    try:
        result = await analyze_url(req.url)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"URL analysis failed: {exc}")

    if "error" in result:
        raise HTTPException(status_code=422, detail=result["error"])

    # Persist scan result
    try:
        flags_json = json.dumps([f.dict() for f in result["flags"]])
        await save_url_scan(
            url        = req.url,
            risk_score = result["risk_score"],
            risk_level = result["risk_level"].value,
            flags_json = flags_json,
        )
    except Exception:
        pass

    return URLCheckResponse(**result)
