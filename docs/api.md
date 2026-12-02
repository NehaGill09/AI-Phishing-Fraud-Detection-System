# API reference

Base URL: `http://localhost:8000`

## GET /health
Returns `{"status":"ok"}` when the API process is available.

## POST /api/analyze
Request:
```json
{
  "content": "Urgent action: verify your account at https://example.test",
  "scan_type": "email"
}
```

- `content`: 5–10,000 characters
- `scan_type`: `url`, `email`, or `message`

Response includes `scan_type`, `risk_score`, `severity`, `summary`, `findings`, `url_count`, and `disclaimer`.

Severity thresholds: Low 0–19, Medium 20–44, High 45–69, Critical 70–100.

The response is heuristic guidance, not a confirmation that content is malicious or safe.
