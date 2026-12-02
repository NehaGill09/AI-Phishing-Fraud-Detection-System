from __future__ import annotations

import re
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
IP_HOST_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "ow.ly"}
SUSPICIOUS_TERMS = {
    "verify your account": 18,
    "account suspended": 22,
    "urgent action": 14,
    "password expires": 16,
    "confirm your password": 20,
    "claim your prize": 18,
    "payment failed": 12,
    "wire transfer": 16,
    "gift card": 14,
    "one-time password": 18,
}
URL_FLAGS = [
    (re.compile(r"@"), "URL contains an @ symbol", 18),
    (re.compile(r"https?://[^/]*xn--", re.IGNORECASE), "URL contains an internationalized/punycode hostname", 16),
    (re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}", re.IGNORECASE), "URL uses an IP address instead of a domain name", 20),
    (re.compile(r"https?://[^/]*(?:login|verify|secure|update|account)[^/]*", re.IGNORECASE), "Hostname contains a commonly abused trust-related term", 8),
    (re.compile(r"https?://[^\s]+(?:%[0-9a-f]{2}){3,}", re.IGNORECASE), "URL contains several encoded characters", 10),
]

def _add(findings: list[dict], title: str, detail: str, points: int) -> None:
    findings.append({"signal": title, "evidence": detail, "points": points})

def analyze_content(content: str, scan_type: str) -> dict:
    text = content.strip()
    findings: list[dict] = []
    lowered = text.lower()

    for phrase, points in SUSPICIOUS_TERMS.items():
        if phrase in lowered:
            _add(findings, "Urgency or credential language", f'Found phrase: "{phrase}"', points)

    urls = URL_RE.findall(text)
    for raw_url in urls:
        parsed = urlparse(raw_url.rstrip(".,);]"))
        host = (parsed.hostname or "").lower()
        if host in SHORTENERS:
            _add(findings, "URL shortener", f"{host} hides the final destination", 18)
        if len(raw_url) > 100:
            _add(findings, "Unusually long URL", "The URL is longer than 100 characters", 8)
        if host and IP_HOST_RE.match(host):
            _add(findings, "IP-based destination", "The destination uses a raw IP address", 20)
        for pattern, title, points in URL_FLAGS:
            if pattern.search(raw_url) and not (title == "URL uses an IP address instead of a domain name" and host and IP_HOST_RE.match(host)):
                _add(findings, title, "A suspicious URL pattern was detected", points)

    if re.search(r"\b(password|passcode|otp|one[- ]time code)\b", lowered) and re.search(r"\b(send|share|reply|provide|enter)\b", lowered):
        _add(findings, "Request for sensitive credentials", "The message appears to request a password, passcode, or one-time code", 22)
    if re.search(r"\b(prize|winner|reward|lottery)\b", lowered) and re.search(r"\b(click|claim|pay|fee)\b", lowered):
        _add(findings, "Prize or reward lure", "A reward claim is paired with a requested action", 14)
    if text.count("!") >= 4:
        _add(findings, "Excessive punctuation", "The message contains four or more exclamation marks", 5)

    # Deduplicate identical signals while retaining deterministic scores.
    unique = []
    seen = set()
    for finding in findings:
        key = (finding["signal"], finding["evidence"])
        if key not in seen:
            unique.append(finding)
            seen.add(key)
    score = min(100, sum(item["points"] for item in unique))
    if score >= 70:
        severity = "Critical"
    elif score >= 45:
        severity = "High"
    elif score >= 20:
        severity = "Medium"
    else:
        severity = "Low"

    if not unique:
        summary = "No configured suspicious patterns were detected. This is not proof that the content is safe."
    else:
        summary = f"Detected {len(unique)} suspicious indicator(s). Review the evidence before taking action."

    return {
        "scan_type": scan_type,
        "risk_score": score,
        "severity": severity,
        "summary": summary,
        "findings": unique,
        "url_count": len(urls),
        "disclaimer": "Heuristic analysis only. A low score does not establish that content is safe.",
    }
