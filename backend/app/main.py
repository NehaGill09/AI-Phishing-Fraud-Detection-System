from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .analyzer import analyze_content

app = FastAPI(
    title="Phishing & Fraud Detection API",
    description="Explainable heuristic analysis of suspicious URLs, emails, and messages.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

class AnalyzeRequest(BaseModel):
    content: str = Field(min_length=5, max_length=10000)
    scan_type: Literal["url", "email", "message"] = "url"

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/api/analyze")
def analyze(request: AnalyzeRequest):
    content = request.content.strip()
    if len(content) < 5:
        raise HTTPException(status_code=422, detail="Please provide at least 5 characters.")
    return analyze_content(content, request.scan_type)
