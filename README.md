# AI Phishing & Fraud Detection System

An explainable security-analysis dashboard for reviewing suspicious URLs, emails, and text messages. The first version uses transparent heuristic signals; it does **not** claim to verify whether a URL is safe or replace professional threat-intelligence services.

## Features
- Analyze URLs, email text, and SMS/message content.
- Risk score (0–100) with Low, Medium, High, or Critical severity.
- Explainable findings with signal names and evidence.
- Recent scan history in the browser.
- FastAPI backend and React + TypeScript frontend.
- Docker Compose setup and automated tests.

## Tech stack
- Frontend: React, TypeScript, Vite
- Backend: Python, FastAPI, Pydantic
- Tests: pytest
- Deployment: Docker Compose

## Run locally

### Backend
```bash
cd backend
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### Frontend
In a second terminal:
```bash
cd frontend
npm install
npm run dev
```
Open http://localhost:5173. The frontend expects the API at http://localhost:8000.

### Docker
From the repository root:
```bash
docker compose up --build
```
Open http://localhost:8080.

## API
- `GET /health` — service health
- `POST /api/analyze` — analyze a URL, email, or message

Interactive API documentation is available at http://localhost:8000/docs when the backend is running.

## Important limitations
This project currently uses explainable pattern-based heuristics, not a trained ML model, external threat-intelligence feed, or live URL reputation service. A high score means the submitted content contains suspicious indicators; a low score does not prove it is safe. Do not open suspicious links to test them. Submitted content is analyzed in memory and is not persisted by the API.

## Tests
```bash
cd backend
pip install -r requirements.txt
pytest
```

## Roadmap
- Add curated, labeled evaluation data and precision/recall reporting.
- Add optional reputation-provider integrations with explicit user configuration.
- Add authentication and server-side scan history.
- Evaluate a trained classifier only after a documented dataset and baseline exist.

## Project illustrations

These original SVG illustrations are concept art for the repository and are **not screenshots of the running application**.

| Security dashboard concept | URL scanner concept |
|---|---|
| ![Security dashboard illustration](assets/illustrations/security-dashboard.svg) | ![Phishing URL scanner illustration](assets/illustrations/phishing-url-scanner.svg) |

### Threat analysis concept

![Threat analysis illustration](assets/illustrations/threat-analysis.svg)

## Screenshots
Add genuine screenshots of the running application to `screenshots/` before embedding them here. The illustrations above are design assets, not captured application screens.
Add genuine screenshots of the running application to `screenshots/` before embedding them here. No illustrative mockups are presented as application screenshots.
