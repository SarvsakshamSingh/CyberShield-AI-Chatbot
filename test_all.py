"""
CyberShield AI — Test Suite
pytest tests for all services and API routes.

Run:  cd backend && pytest tests/ -v
"""

import pytest
import asyncio
from httpx import AsyncClient, ASGITransport

# ── Service Unit Tests ──────────────────────────────────────────────────────

class TestThreatClassifier:
    """Rule-based threat classifier."""

    def setup_method(self):
        from services.threat_classifier import classify_threat
        self.classify = classify_threat

    def test_phishing_detected(self):
        result = self.classify("I got an email asking me to verify my account immediately")
        assert result.threat_class.value == "phishing"
        assert result.confidence > 0.2

    def test_malware_detected(self):
        result = self.classify("My computer is infected with ransomware and files are encrypted")
        assert result.threat_class.value == "malware"

    def test_social_engineering_detected(self):
        result = self.classify("Someone is impersonating my CEO asking for wire transfer")
        assert result.threat_class.value == "social_engineering"

    def test_safe_query(self):
        result = self.classify("How do I set up a firewall on Ubuntu?")
        assert result.threat_class.value == "safe"

    def test_confidence_range(self):
        for msg in ["phishing email", "malware virus", "social engineering", "help with security"]:
            r = self.classify(msg)
            assert 0.0 <= r.confidence <= 1.0

    def test_incident_boost(self):
        """'hacked' keyword should boost confidence for threat signals."""
        with_incident = self.classify("My account got hacked via phishing")
        without_incident = self.classify("Phishing emails exist")
        # Incident context should produce >= confidence
        assert with_incident.confidence >= without_incident.confidence


class TestURLAnalyzer:
    """URL safety analysis service."""

    def setup_method(self):
        from services.url_analyzer import analyze_url, _check_domain, _check_protocol
        self.analyze  = analyze_url
        self.check_domain   = _check_domain
        self.check_protocol = _check_protocol

    @pytest.mark.asyncio
    async def test_http_flagged(self):
        result = await self.analyze("http://example.com")
        codes = [f.code for f in result["flags"]]
        assert "NO_HTTPS" in codes

    @pytest.mark.asyncio
    async def test_https_clean(self):
        result = await self.analyze("https://google.com")
        codes = [f.code for f in result["flags"]]
        assert "NO_HTTPS" not in codes
        assert result["is_https"] is True

    @pytest.mark.asyncio
    async def test_ip_address_flagged(self):
        result = await self.analyze("http://192.168.1.1/login")
        codes = [f.code for f in result["flags"]]
        assert "IP_ADDRESS" in codes

    @pytest.mark.asyncio
    async def test_brand_impersonation(self):
        result = await self.analyze("https://paypal-secure-login.tk/verify")
        codes = [f.code for f in result["flags"]]
        assert any(c in codes for c in ["BRAND_IMPERSONATION", "RISKY_TLD"])

    @pytest.mark.asyncio
    async def test_risk_score_range(self):
        result = await self.analyze("https://example.com")
        assert 0 <= result["risk_score"] <= 100

    @pytest.mark.asyncio
    async def test_at_sign_in_url(self):
        result = await self.analyze("https://google.com@evil.com/login")
        codes = [f.code for f in result["flags"]]
        assert "AT_IN_URL" in codes

    @pytest.mark.asyncio
    async def test_risk_level_mapping(self):
        """Low-risk URL should map to low/medium risk level."""
        result = await self.analyze("https://github.com")
        assert result["risk_level"].value in ("low", "medium")

    @pytest.mark.asyncio
    async def test_suggestions_non_empty_for_risky_url(self):
        result = await self.analyze("http://192.168.0.1/login?verify=token")
        assert len(result["suggestions"]) > 0


class TestPasswordAnalyzer:
    """Password strength and entropy analysis."""

    def setup_method(self):
        from services.password_analyzer import analyze_password
        self.analyze = analyze_password

    def test_very_weak_password(self):
        r = self.analyze("123456")
        assert r["strength"].value == "very_weak"
        assert r["is_common"] is True
        assert r["score"] < 30

    def test_weak_password(self):
        r = self.analyze("password1")
        assert r["strength"].value in ("very_weak", "weak")

    def test_strong_password(self):
        r = self.analyze("X7!mK@9pLq#2nW")
        assert r["strength"].value in ("strong", "very_strong")
        assert r["score"] >= 65

    def test_entropy_increases_with_length(self):
        short = self.analyze("abc")["entropy_bits"]
        long_ = self.analyze("abcdefghijklmnop")["entropy_bits"]
        assert long_ > short

    def test_special_chars_improve_score(self):
        base   = self.analyze("Password1")["score"]
        better = self.analyze("Password1!@#")["score"]
        assert better > base

    def test_composition_fields_present(self):
        r = self.analyze("Hello123!")
        c = r["composition"]
        assert hasattr(c, "has_uppercase")
        assert hasattr(c, "has_lowercase")
        assert hasattr(c, "has_digits")
        assert hasattr(c, "has_special")

    def test_crack_time_not_empty(self):
        r = self.analyze("test")
        assert r["crack_time"] != ""

    def test_improvements_for_weak(self):
        r = self.analyze("abc")
        assert len(r["improvements"]) > 0

    def test_common_passwords_flagged(self):
        for pw in ["password", "123456", "qwerty", "admin"]:
            assert self.analyze(pw)["is_common"] is True

    def test_unique_char_count(self):
        r = self.analyze("aaaaaa")
        assert r["composition"].unique_chars == 1


# ── API Integration Tests ───────────────────────────────────────────────────

@pytest.fixture(scope="module")
def anyio_backend():
    return "asyncio"


@pytest.fixture(scope="module")
async def client():
    """Async HTTP client pointed at the FastAPI app."""
    from main import app
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


class TestURLCheckerAPI:

    @pytest.mark.asyncio
    async def test_post_check_url_valid(self, client):
        resp = await client.post("/api/check-url", json={"url": "https://google.com"})
        assert resp.status_code == 200
        data = resp.json()
        assert "risk_score" in data
        assert "risk_level" in data
        assert "flags"      in data

    @pytest.mark.asyncio
    async def test_post_check_url_auto_https(self, client):
        """URL without scheme should be auto-prefixed with https://"""
        resp = await client.post("/api/check-url", json={"url": "example.com"})
        assert resp.status_code == 200

    @pytest.mark.asyncio
    async def test_check_url_phishing(self, client):
        resp = await client.post("/api/check-url", json={"url": "http://paypal-verify.tk/login"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["risk_score"] > 40


class TestPasswordCheckerAPI:

    @pytest.mark.asyncio
    async def test_weak_password(self, client):
        resp = await client.post("/api/check-password", json={"password": "123456"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["strength"] in ("very_weak", "weak")
        assert data["is_common"] is True

    @pytest.mark.asyncio
    async def test_strong_password(self, client):
        resp = await client.post("/api/check-password", json={"password": "G7!xK@2mLp#9nQ"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["score"] >= 65

    @pytest.mark.asyncio
    async def test_password_not_stored(self, client):
        """Verify the API response does not echo back the password."""
        pw   = "super_secret_password_99"
        resp = await client.post("/api/check-password", json={"password": pw})
        assert pw not in resp.text


class TestHealthEndpoint:

    @pytest.mark.asyncio
    async def test_health(self, client):
        resp = await client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "online"


# ── Sample Inputs & Expected Outputs (documentation) ───────────────────────

SAMPLE_TEST_CASES = """
╔══════════════════════════════════════════════════════════════╗
║           CYBERSHIELD AI — SAMPLE TEST CASES                 ║
╚══════════════════════════════════════════════════════════════╝

─── CHAT ENDPOINT (/api/chat) ────────────────────────────────

Input 1 (Phishing):
  message: "I received an email saying my PayPal account is suspended.
            Click here: http://paypal-verify.ru/login"
  mode: "beginner"

Expected Output:
  threat_class: "phishing"
  confidence:   0.65
  reply:        "🚨 Immediate Actions... [step-by-step recovery]"

─────────────────────────────────────────────────────────────
Input 2 (Malware):
  message: "I downloaded a cracked software and now my antivirus
            is disabled and files are being encrypted"
  mode: "expert"

Expected Output:
  threat_class: "malware"
  confidence:   0.75
  reply:        "THREAT_CLASS: [MALWARE] ... T1486 (Data Encrypted for Impact)..."

─────────────────────────────────────────────────────────────
Input 3 (Safe):
  message: "How do I set up a VPN on my home router?"
  mode: "beginner"

Expected Output:
  threat_class: "safe"
  confidence:   0.9
  reply:        "A VPN is like a private tunnel for your internet traffic..."

─── URL CHECKER (/api/check-url) ─────────────────────────────

Input:  { "url": "http://paypal-secure.tk/verify?user=admin" }
Output: { risk_score: 77, risk_level: "critical",
          flags: ["NO_HTTPS", "BRAND_IMPERSONATION", "RISKY_TLD", "SUSPICIOUS_PATH"] }

Input:  { "url": "https://github.com" }
Output: { risk_score: 0, risk_level: "low", flags: [] }

─── PASSWORD CHECKER (/api/check-password) ───────────────────

Input:  { "password": "123456" }
Output: { strength: "very_weak", score: 15, crack_time: "Instantly",
          is_common: true }

Input:  { "password": "X7!mK@9pLq#2nW" }
Output: { strength: "strong", score: 82, crack_time: "Centuries",
          is_common: false }
"""

if __name__ == "__main__":
    print(SAMPLE_TEST_CASES)
