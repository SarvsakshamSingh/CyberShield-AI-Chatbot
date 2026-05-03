/**
 * CyberShield AI — API Service
 * Centralized fetch wrapper for all backend endpoints.
 * Base URL from VITE_API_BASE_URL env var (defaults to localhost:8000).
 */

const BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000/api";

async function apiFetch(path, body) {
  const res = await fetch(`${BASE_URL}${path}`, {
    method:  "POST",
    headers: { "Content-Type": "application/json" },
    body:    JSON.stringify(body),
  });

  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail ?? `HTTP ${res.status}`);
  }
  return res.json();
}

/**
 * POST /api/chat
 * @param {{ message: string, history: Array, mode: string, session_id: string }} payload
 */
export async function sendChatMessage(payload) {
  return apiFetch("/chat", payload);
}

/**
 * POST /api/check-url
 * @param {string} url
 */
export async function checkURL(url) {
  return apiFetch("/check-url", { url });
}

/**
 * POST /api/check-password
 * @param {string} password
 */
export async function checkPassword(password) {
  return apiFetch("/check-password", { password });
}

/**
 * GET /api/chat/history/:sessionId
 * @param {string} sessionId
 */
export async function fetchHistory(sessionId) {
  const res = await fetch(`${BASE_URL}/chat/history/${sessionId}`);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}
