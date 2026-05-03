"""
CyberShield AI — Database Layer (SQLite via aiosqlite)
Async SQLite helper with table initialization and CRUD for chat history.
"""

import aiosqlite
import os
from datetime import datetime
from typing import List, Optional

DB_PATH = os.getenv("DB_PATH", "cybershield.db")


async def init_db() -> None:
    """Create tables if they don't exist. Called on app startup."""
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""
            CREATE TABLE IF NOT EXISTS chat_sessions (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id   TEXT    NOT NULL,
                user_message TEXT    NOT NULL,
                ai_reply     TEXT    NOT NULL,
                threat_class TEXT    NOT NULL DEFAULT 'safe',
                mode         TEXT    NOT NULL DEFAULT 'beginner',
                timestamp    TEXT    NOT NULL
            )
        """)
        await db.execute("""
            CREATE INDEX IF NOT EXISTS idx_session
            ON chat_sessions(session_id)
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS url_scans (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                url         TEXT    NOT NULL,
                risk_score  INTEGER NOT NULL,
                risk_level  TEXT    NOT NULL,
                flags_json  TEXT    NOT NULL DEFAULT '[]',
                timestamp   TEXT    NOT NULL
            )
        """)
        await db.commit()


async def save_chat(
    session_id:   str,
    user_message: str,
    ai_reply:     str,
    threat_class: str,
    mode:         str,
) -> int:
    """Persist a chat exchange. Returns the new row id."""
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute(
            """
            INSERT INTO chat_sessions
                (session_id, user_message, ai_reply, threat_class, mode, timestamp)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (session_id, user_message, ai_reply, threat_class, mode,
             datetime.utcnow().isoformat()),
        )
        await db.commit()
        return cursor.lastrowid


async def get_session_history(session_id: str, limit: int = 10) -> List[dict]:
    """Fetch the last `limit` exchanges for a session (oldest-first)."""
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            """
            SELECT user_message, ai_reply, threat_class, timestamp
            FROM   chat_sessions
            WHERE  session_id = ?
            ORDER  BY id DESC
            LIMIT  ?
            """,
            (session_id, limit),
        ) as cursor:
            rows = await cursor.fetchall()
    # Reverse so oldest is first
    return [dict(r) for r in reversed(rows)]


async def save_url_scan(url: str, risk_score: int, risk_level: str, flags_json: str) -> None:
    """Persist a URL scan result."""
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            """
            INSERT INTO url_scans (url, risk_score, risk_level, flags_json, timestamp)
            VALUES (?, ?, ?, ?, ?)
            """,
            (url, risk_score, risk_level, flags_json, datetime.utcnow().isoformat()),
        )
        await db.commit()
