"""
CyberShield AI — Password Checker Route
POST /api/check-password — Password strength and entropy analysis.
"""

from fastapi import APIRouter
from models.schemas import PasswordCheckRequest, PasswordCheckResponse
from services.password_analyzer import analyze_password

router = APIRouter()


@router.post("/check-password", response_model=PasswordCheckResponse)
async def check_password(req: PasswordCheckRequest):
    """
    Analyze password strength, entropy, crack time, and provide improvements.
    Note: passwords are NEVER logged or stored for privacy.
    """
    result = analyze_password(req.password)
    return PasswordCheckResponse(**result)
