"""
CyberShield AI — FastAPI Backend
Main application entry point with middleware, CORS, and route registration.
"""
from dotenv import load_dotenv
load_dotenv()


from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
import uvicorn

from database.db import init_db
from routes import chat, url_checker, password_checker


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize DB on startup, cleanup on shutdown."""
    await init_db()
    yield


app = FastAPI(
    title="CyberShield AI",
    description="Advanced Cybersecurity Intelligence Assistant API",
    version="2.4.1",
    lifespan=lifespan,
)

# CORS — allow React frontend during development
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register route modules
app.include_router(chat.router,             prefix="/api", tags=["Chat"])
app.include_router(url_checker.router,      prefix="/api", tags=["URL Checker"])
app.include_router(password_checker.router, prefix="/api", tags=["Password Checker"])


@app.get("/health")
async def health_check():
    return {"status": "online", "version": "2.4.1", "service": "CyberShield AI"}


if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
