# Architecture

The application is split into a browser-based React client and a stateless FastAPI service.

```text
Browser (React + TypeScript)
  | POST /api/analyze
  v
FastAPI validation (Pydantic)
  |
  v
Heuristic analyzer
  |-- phrase indicators
  |-- suspicious URL patterns
  |-- credential and prize-lure indicators
  v
JSON response: score, severity, findings, disclaimer
```

## Data handling
- The API processes submitted content in memory.
- The API does not write scan content to a database or log it intentionally.
- Recent scans are kept only in frontend component state and disappear on refresh.
- CORS is restricted to the local Vite development origins by default.

## Detection approach
Each configured signal contributes a fixed number of points. Points are summed and capped at 100. Severity thresholds are Low (0–19), Medium (20–44), High (45–69), and Critical (70–100). These are project heuristics, not calibrated probabilities.

## Limitations
Pattern matching can produce false positives and false negatives. The current implementation has no trained classifier, domain registration lookup, certificate validation, sandboxing, or external threat feed. Do not treat the output as a definitive security verdict.
