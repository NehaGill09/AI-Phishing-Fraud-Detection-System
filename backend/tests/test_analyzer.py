from app.analyzer import analyze_content

def test_detects_shortened_url_and_credential_request():
    result = analyze_content(
        "Urgent action: verify your account at https://bit.ly/example and send your password",
        "email",
    )
    assert result["risk_score"] > 0
    assert result["severity"] in {"Medium", "High", "Critical"}
    assert result["findings"]

def test_benign_text_is_not_claimed_safe():
    result = analyze_content("The team meeting starts at 10 tomorrow.", "message")
    assert result["risk_score"] == 0
    assert "not proof" in result["summary"].lower() or "not establish" in result["disclaimer"].lower()

def test_score_is_capped_at_100():
    result = analyze_content(
        "URGENT ACTION!!! verify your account, claim your prize, payment failed, "
        "send your password https://bit.ly/very-long-example",
        "email",
    )
    assert 0 <= result["risk_score"] <= 100
