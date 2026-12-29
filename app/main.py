"""FastAPI server for pii-firewall. Local-first, vault only in RAM.

Security defaults:
- optional API key via PII_FIREWALL_API_KEY (X-API-Key header)
- session vault expires after 15 minutes
- request text and custom-word limits
- simple per-IP rate limit
- security response headers
- no original text is logged
"""

from __future__ import annotations

import os
import secrets
import time
from collections import defaultdict, deque

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .scrubber import PrivacyFirewall

MAX_TEXT_CHARS = 100_000
MAX_CUSTOM_WORDS = 100
RATE_LIMIT_PER_MINUTE = 120

app = FastAPI(title="pii-firewall", version="0.2.0")
firewall = PrivacyFirewall(session_ttl_seconds=900)
_requests: dict[str, deque[float]] = defaultdict(deque)


class ScrubRequest(BaseModel):
    text: str = Field(max_length=MAX_TEXT_CHARS)
    custom_words: list[str] | None = Field(default=None, max_length=MAX_CUSTOM_WORDS)
    session_id: str | None = Field(default=None, max_length=128)


class ScrubResponse(BaseModel):
    session_id: str
    clean_text: str
    redacted_count: int


class RestoreRequest(BaseModel):
    text: str = Field(max_length=MAX_TEXT_CHARS)
    session_id: str = Field(min_length=1, max_length=128)


class RestoreResponse(BaseModel):
    restored_text: str


def require_api_key(x_api_key: str | None = Header(default=None)) -> None:
    expected = os.getenv("PII_FIREWALL_API_KEY")
    if expected and not secrets.compare_digest(x_api_key or "", expected):
        raise HTTPException(status_code=401, detail="Unauthorized")


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    client = request.client.host if request.client else "unknown"
    now = time.monotonic()
    bucket = _requests[client]
    while bucket and bucket[0] <= now - 60:
        bucket.popleft()
    if len(bucket) >= RATE_LIMIT_PER_MINUTE:
        return JSONResponse(status_code=429, content={"detail": "Too many requests"})
    bucket.append(now)

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/scrub", response_model=ScrubResponse, dependencies=[Depends(require_api_key)])
def scrub(payload: ScrubRequest) -> ScrubResponse:
    session_id, clean_text, count = firewall.scrub(
        payload.text,
        custom_words=payload.custom_words,
        session_id=payload.session_id,
    )
    return ScrubResponse(
        session_id=session_id,
        clean_text=clean_text,
        redacted_count=count,
    )


@app.post("/restore", response_model=RestoreResponse, dependencies=[Depends(require_api_key)])
def restore(payload: RestoreRequest) -> RestoreResponse:
    return RestoreResponse(
        restored_text=firewall.restore(payload.text, payload.session_id)
    )


@app.delete("/session/{session_id}", dependencies=[Depends(require_api_key)])
def delete_session(session_id: str) -> dict[str, bool]:
    return {"deleted": firewall.clear_session(session_id)}
