# 🛡 CyberShield AI — Advanced Cybersecurity Intelligence Assistant

> A production-grade AI-powered cybersecurity chatbot built with FastAPI + React.
> Detects threats, analyzes risks, and provides actionable incident response guidance.

---

## 📐 Project Overview

CyberShield AI is a full-stack cybersecurity assistant that combines **rule-based threat classification** with **GPT-4o-mini** to deliver intelligent, context-aware security advice. It features URL scanning, password analysis, threat radar tracking, and a beautiful dark-themed chat UI.

---

## 🏗 Architecture

```
User Input
    │
    ▼
[React Frontend]
    │  POST /api/chat
    ▼
[FastAPI Backend]
    ├── Rule Engine (keyword/pattern classifier) ─────► ThreatSignal
    │                                                       │
    └── AI Service (OpenAI GPT-4o-mini) ◄────── threat context injected
            │
            ▼
    Structured Response
    (THREAT_CLASS + advice)
            │
    ┌───────┴───────┐
    │               │
[SQLite DB]    [Frontend]
(persisted)    (rendered)
```

**Hybrid Classification Flow:**
1. Fast rule engine classifies input in milliseconds (zero API cost)
2. Rule signal is injected into the AI system prompt as context
3. AI confirms/refines classification and generates rich response
4. Both signals are merged for final `threat_class` + `confidence`

---

## 📁 Folder Structure

```
cybershield/
├── backend/
│   ├── main.py                    # FastAPI app, CORS, route registration
│   ├── requirements.txt
│   ├── .env.example
│   ├── routes/
│   │   ├── chat.py                # POST /api/chat
│   │   ├── url_checker.py         # POST /api/check-url
│   │   └── password_checker.py    # POST /api/check-password
│   ├── services/
│   │   ├── ai_service.py          # OpenAI integration + prompt engineering
│   │   ├── threat_classifier.py   # Rule-based hybrid classifier
│   │   ├── url_analyzer.py        # Multi-layer URL safety analysis
│   │   └── password_analyzer.py   # Entropy + strength + crack time
│   ├── models/
│   │   └── schemas.py             # All Pydantic request/response models
│   ├── database/
│   │   └── db.py                  # SQLite async helpers (aiosqlite)
│   └── tests/
│       └── test_all.py            # Full pytest test suite
│
└── frontend/
    ├── index.html
    ├── package.json
    ├── vite.config.js
    └── src/
        ├── main.jsx               # React entry point
        ├── App.jsx                # Root layout + global state
        ├── index.css              # Full dark-theme stylesheet
        ├── components/
        │   ├── Header.jsx         # Logo, mode toggle, status dot
        │   ├── Sidebar.jsx        # Tool buttons, threat radar, history
        │   ├── ChatArea.jsx       # Messages + input + quick prompts
        │   ├── MessageBubble.jsx  # Individual message with threat badge
        │   ├── URLPanel.jsx       # URL scanner tool panel
        │   └── PasswordPanel.jsx  # Password analyzer with live meter
        └── services/
            └── api.js             # Centralized fetch wrapper
```

---

## ⚙️ Setup Instructions

### Prerequisites
- Python 3.11+
- Node.js 18+
- OpenAI API key (from https://platform.openai.com)

---

### 1. Backend Setup

```bash
# Clone / navigate to project
cd cybershield/backend

# Create virtual environment
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Configure environment
cp .env.example .env
# Edit .env and set OPENAI_API_KEY=sk-...

# Start the server
uvicorn main:app --reload --port 8000
```

API will be live at: http://localhost:8000
Interactive docs at: http://localhost:8000/docs

---

### 2. Frontend Setup

```bash
cd cybershield/frontend

# Install dependencies
npm install

# Start development server
npm run dev
```

Frontend will be live at: http://localhost:3000

---

### 3. Run Tests

```bash
cd cybershield/backend
pip install pytest pytest-asyncio httpx
pytest tests/ -v
```

---

## 🔌 API Reference

### POST /api/chat
```json
Request:
{
  "message": "I clicked a suspicious link in an email",
  "history": [
    {"role": "user",      "content": "..."},
    {"role": "assistant", "content": "..."}
  ],
  "mode":       "beginner",
  "session_id": "uuid-optional"
}

Response:
{
  "reply":        "🚨 Immediate Actions...",
  "threat_class": "phishing",
  "confidence":   0.72,
  "session_id":   "abc-123",
  "timestamp":    "2024-01-15T10:30:00Z"
}
```

### POST /api/check-url
```json
Request:  { "url": "http://paypal-verify.tk/login" }

Response: {
  "risk_score": 77,
  "risk_level": "critical",
  "is_https":   false,
  "domain":     "paypal-verify.tk",
  "flags": [
    { "code": "NO_HTTPS", "description": "...", "severity": "high" },
    { "code": "BRAND_IMPERSONATION", "description": "...", "severity": "critical" }
  ],
  "suggestions": ["Navigate directly to paypal.com..."],
  "virustotal":  { "source": "mock", "positives": 0, "total": 72 }
}
```

### POST /api/check-password
```json
Request:  { "password": "P@ssw0rd123!" }

Response: {
  "strength":     "fair",
  "score":        61,
  "length":       12,
  "entropy_bits": 71.5,
  "crack_time":   "Years",
  "composition":  {
    "has_uppercase": true,
    "has_lowercase": true,
    "has_digits":    true,
    "has_special":   true,
    "unique_chars":  11
  },
  "improvements": ["Avoid using dictionary words like 'Password'"],
  "is_common":    false
}
```

---

## 🧪 Sample Inputs & Outputs

| Scenario | Input | Threat Class | Response Type |
|----------|-------|-------------|---------------|
| Phishing email | "My PayPal is suspended, click here" | PHISHING | Step-by-step recovery |
| Ransomware | "Files encrypted, ransom note appeared" | MALWARE | Incident response |
| Social engineering | "CEO emailed asking for wire transfer" | SOCIAL_ENGINEERING | Verification steps |
| General question | "How do I use a VPN?" | SAFE | Educational response |
| Risky URL | `http://paypal.verify.ru/login` | — | Risk score 85/100 |
| Weak password | `123456` | — | Very Weak, cracks Instantly |
| Strong password | `X7!mK@9pLq#2nW` | — | Strong, Centuries to crack |

---

## 🔒 Security Design Principles

1. **Passwords are never stored** — only analysis results are persisted
2. **AI guardrails** — system prompt prevents generation of offensive content
3. **Input sanitization** — Pydantic validators on all API inputs
4. **Rate limiting** — add slowapi middleware for production
5. **HTTPS-only** recommended for production deployment
6. **VirusTotal integration** — add `VT_API_KEY` for real-time URL reputation

---

## 🚀 Production Deployment

```bash
# Backend — Gunicorn with Uvicorn workers
gunicorn main:app -w 4 -k uvicorn.workers.UvicornWorker --bind 0.0.0.0:8000

# Frontend — build static files
npm run build
# Serve dist/ with Nginx or any static host
```

---

## 📜 License

MIT — For educational and research purposes.
Built as an advanced university-level cybersecurity project.
"# CyberShield-AI-Chatbot" 
"# CyberShield-AI-Chatbot" 
"# CyberShield-AI-Chatbot" 
"# CyberShield-AI-Chatbot" 
