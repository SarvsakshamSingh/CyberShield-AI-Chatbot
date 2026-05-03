"""
CyberShield AI — URL Safety Checker Service
Multi-layer URL analysis:
  1. Protocol check (HTTPS)
  2. Domain pattern analysis (IP usage, homoglyphs, suspicious TLDs)
  3. Path/query keyword analysis
  4. Brand impersonation detection
  5. Optional VirusTotal API integration (mocked if key absent)
"""

import re
import os
import math
from urllib.parse import urlparse, parse_qs
from models.schemas import URLFlag, RiskLevel

# Brands commonly spoofed in phishing attacks
IMPERSONATED_BRANDS = [
    "paypal", "apple", "google", "amazon", "microsoft", "facebook",
    "instagram", "netflix", "spotify", "dropbox", "linkedin", "twitter",
    "chase", "wellsfargo", "bankofamerica", "citibank", "irs", "fedex",
    "dhl", "ups", "usps", "coinbase", "binance",
]

# Legitimate TLDs for those brands
BRAND_SAFE_TLDS = {".com", ".net", ".org", ".io", ".co"}

# TLDs historically abused for phishing/spam
HIGH_RISK_TLDS = {".ru", ".cn", ".tk", ".ml", ".ga", ".cf", ".gq", ".pw", ".top", ".xyz", ".icu"}

# Path keywords that appear in phishing/credential-harvest URLs
SUSPICIOUS_PATH_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "account-update", "confirm", "banking", "wallet", "recover",
    "reset-password", "update-payment", "invoice", "credential",
]

# URL shorteners — content is hidden behind them
URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "buff.ly", "is.gd", "rb.gy", "cutt.ly", "short.io",
]


def _check_protocol(url: str) -> list[URLFlag]:
    flags = []
    if not url.startswith("https://"):
        flags.append(URLFlag(
            code        = "NO_HTTPS",
            description = "Connection is not encrypted (HTTP). Credentials can be intercepted.",
            severity    = RiskLevel.HIGH,
        ))
    return flags


def _check_domain(domain: str) -> list[URLFlag]:
    flags = []

    # IP address used instead of domain name
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        flags.append(URLFlag(
            code        = "IP_ADDRESS",
            description = "URL uses a raw IP address instead of a domain — common phishing tactic.",
            severity    = RiskLevel.HIGH,
        ))
        return flags  # IP-based domains skip further checks

    parts    = domain.split(".")
    tld      = "." + parts[-1] if len(parts) >= 2 else ""
    sld      = parts[-2] if len(parts) >= 2 else domain
    subdoms  = parts[:-2]

    # High-risk TLD
    if tld in HIGH_RISK_TLDS:
        flags.append(URLFlag(
            code        = "RISKY_TLD",
            description = f"TLD '{tld}' is frequently abused for phishing and spam.",
            severity    = RiskLevel.MEDIUM,
        ))

    # Excessive hyphens (e.g., paypal-secure-login-update.com)
    hyphen_count = domain.count("-")
    if hyphen_count > 3:
        flags.append(URLFlag(
            code        = "EXCESSIVE_HYPHENS",
            description = f"Domain contains {hyphen_count} hyphens — typical of auto-generated phishing domains.",
            severity    = RiskLevel.MEDIUM,
        ))

    # Brand impersonation check
    for brand in IMPERSONATED_BRANDS:
        if brand in sld.lower() and tld not in BRAND_SAFE_TLDS:
            flags.append(URLFlag(
                code        = "BRAND_IMPERSONATION",
                description = f"Domain appears to impersonate '{brand}' but uses non-standard TLD '{tld}'.",
                severity    = RiskLevel.CRITICAL,
            ))
            break
        if brand in sld.lower() and subdoms:
            # e.g. paypal.attacker.com
            flags.append(URLFlag(
                code        = "BRAND_IN_SUBDOMAIN",
                description = f"Brand name '{brand}' placed in subdomain — classic subdomain spoofing.",
                severity    = RiskLevel.HIGH,
            ))
            break

    # Excessive subdomains (more than 3 levels deep)
    if len(subdoms) > 2:
        flags.append(URLFlag(
            code        = "DEEP_SUBDOMAIN",
            description = f"{len(subdoms)} subdomain levels detected — attackers use this to bury the real domain.",
            severity    = RiskLevel.MEDIUM,
        ))

    # URL shortener
    if domain in URL_SHORTENERS:
        flags.append(URLFlag(
            code        = "URL_SHORTENER",
            description = "URL uses a shortener service — the real destination is hidden.",
            severity    = RiskLevel.LOW,
        ))

    return flags


def _check_path_query(parsed) -> list[URLFlag]:
    flags = []
    path  = (parsed.path + "?" + parsed.query).lower() if parsed.query else parsed.path.lower()

    # Suspicious keywords in path
    hit_kws = [kw for kw in SUSPICIOUS_PATH_KEYWORDS if kw in path]
    if hit_kws:
        flags.append(URLFlag(
            code        = "SUSPICIOUS_PATH",
            description = f"Path contains credential/account keywords: {', '.join(hit_kws[:3])}.",
            severity    = RiskLevel.MEDIUM,
        ))

    # Very long query string (obfuscation/tracking)
    if parsed.query and len(parsed.query) > 120:
        flags.append(URLFlag(
            code        = "LONG_QUERY",
            description = f"Unusually long query string ({len(parsed.query)} chars) — may hide redirect targets.",
            severity    = RiskLevel.LOW,
        ))

    # @ in URL — tricks browser into ignoring everything before @
    if "@" in parsed.netloc:
        flags.append(URLFlag(
            code        = "AT_IN_URL",
            description = "@ symbol in URL authority section — attackers use this to redirect to a different host.",
            severity    = RiskLevel.CRITICAL,
        ))

    # Multiple redirect parameters
    redirect_params = ["redirect", "url", "next", "return", "returnurl", "goto"]
    qs = parse_qs(parsed.query)
    found = [p for p in redirect_params if p in qs]
    if len(found) >= 2:
        flags.append(URLFlag(
            code        = "OPEN_REDIRECT",
            description = f"Multiple redirect parameters found ({', '.join(found)}) — possible open redirect chain.",
            severity    = RiskLevel.HIGH,
        ))

    return flags


def _calculate_risk_score(flags: list[URLFlag]) -> int:
    """Weighted risk score 0–100 from flag severities."""
    weight_map = {
        RiskLevel.CRITICAL: 35,
        RiskLevel.HIGH:     22,
        RiskLevel.MEDIUM:   12,
        RiskLevel.LOW:       5,
    }
    score = sum(weight_map.get(f.severity, 0) for f in flags)
    return min(100, score)


def _risk_level_from_score(score: int) -> RiskLevel:
    if score < 20:  return RiskLevel.LOW
    if score < 50:  return RiskLevel.MEDIUM
    if score < 75:  return RiskLevel.HIGH
    return RiskLevel.CRITICAL


def _build_suggestions(flags: list[URLFlag], risk_score: int) -> list[str]:
    suggestions = []
    codes = {f.code for f in flags}

    if not flags:
        suggestions.append("URL appears structurally safe — always verify sender identity independently.")
        return suggestions

    if "NO_HTTPS" in codes:
        suggestions.append("Never enter credentials on HTTP pages — always require HTTPS (padlock icon).")
    if "BRAND_IMPERSONATION" in codes or "BRAND_IN_SUBDOMAIN" in codes:
        suggestions.append("Navigate directly to the brand's official website — do not click the link.")
    if "IP_ADDRESS" in codes:
        suggestions.append("Legitimate services use domain names, not raw IPs. Do not proceed.")
    if "URL_SHORTENER" in codes:
        suggestions.append("Expand shortened URLs first using tools like CheckShortURL.com or URLScan.io.")
    if "AT_IN_URL" in codes:
        suggestions.append("This URL contains a dangerous redirect trick. Do NOT visit this link.")
    if risk_score >= 50:
        suggestions.append("Scan with VirusTotal (virustotal.com) before clicking.")
        suggestions.append("Report suspicious URLs to your IT/security team or CISA (cisa.gov).")

    return suggestions


async def _virustotal_lookup(url: str) -> dict | None:
    """
    VirusTotal API v3 lookup.
    Returns mock data if VT_API_KEY is not set.
    """
    api_key = os.getenv("VT_API_KEY", "")
    if not api_key:
        # Return realistic mock data
        return {
            "source":    "mock",
            "positives": 0,
            "total":     72,
            "note":      "Set VT_API_KEY environment variable for live VirusTotal results.",
        }

    import httpx
    import base64

    url_id = base64.urlsafe_b64encode(url.encode()).rstrip(b"=").decode()
    headers = {"x-apikey": api_key}

    try:
        async with httpx.AsyncClient(timeout=10) as http:
            resp = await http.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers=headers,
            )
        if resp.status_code == 200:
            data = resp.json()
            stats = data["data"]["attributes"]["last_analysis_stats"]
            return {
                "source":    "virustotal",
                "positives": stats.get("malicious", 0) + stats.get("suspicious", 0),
                "total":     sum(stats.values()),
            }
    except Exception:
        pass
    return None


async def analyze_url(url: str) -> dict:
    """
    Main URL analysis entry point.
    Returns a dict matching URLCheckResponse schema.
    """
    try:
        parsed = urlparse(url)
    except Exception:
        return {"error": "Invalid URL format"}

    domain = parsed.hostname or ""

    # Run all checkers
    flags  = (
        _check_protocol(url)
        + _check_domain(domain)
        + _check_path_query(parsed)
    )

    risk_score  = _calculate_risk_score(flags)
    risk_level  = _risk_level_from_score(risk_score)
    suggestions = _build_suggestions(flags, risk_score)
    vt_result   = await _virustotal_lookup(url)

    # Boost score if VT finds malicious hits
    if vt_result and vt_result.get("positives", 0) > 3:
        risk_score = min(100, risk_score + 30)
        risk_level = _risk_level_from_score(risk_score)

    return {
        "url":        url,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "is_https":   url.startswith("https://"),
        "domain":     domain,
        "flags":      flags,
        "suggestions": suggestions,
        "virustotal": vt_result,
    }
