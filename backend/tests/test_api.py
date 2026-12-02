from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"

def test_analyze_message():
    response = client.post("/api/analyze", json={
        "content": "Urgent action: verify your account and provide your password",
        "scan_type": "email",
    })
    assert response.status_code == 200
    body = response.json()
    assert body["risk_score"] > 0
    assert "findings" in body

def test_rejects_short_content():
    response = client.post("/api/analyze", json={"content": "hi", "scan_type": "url"})
    assert response.status_code == 422
