"""FastAPI server for pii-firewall. Local-first, vault only in RAM.

Security defaults:
- optional API key via PII_FIREWALL_API_KEY (X-API-Key header)
- session vault expires after SESSION_TTL_SECONDS (default 30 minutes)
- request text and custom-word limits
- simple per-IP rate limit
- security response headers
- no original text is logged
"""

from __future__ import annotations

import os
import secrets
import time
import uuid
from pathlib import Path
from collections import defaultdict, deque

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
import httpx
from pydantic import BaseModel, Field

from .scrubber import PrivacyFirewall

MAX_TEXT_CHARS = 100_000
MAX_CUSTOM_WORDS = 100
RATE_LIMIT_PER_MINUTE = 120
MAX_PAYLOAD_BYTES = int(os.getenv("MAX_PAYLOAD_BYTES", "1000000"))
SESSION_TTL_SECONDS = int(os.getenv("SESSION_TTL_SECONDS", "1800"))
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "ALLOWED_ORIGINS",
        "http://localhost:8000,http://127.0.0.1:8000",
    ).split(",")
    if origin.strip()
]

app = FastAPI(title="pii-firewall", version="0.3.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type", "X-API-Key", "X-Session-Id", "Authorization"],
)
firewall = PrivacyFirewall(session_ttl_seconds=SESSION_TTL_SECONDS)
_requests: dict[str, deque[float]] = defaultdict(deque)


class ScrubRequest(BaseModel):
    text: str = Field(max_length=MAX_TEXT_CHARS)
    custom_words: list[str] | None = Field(default=None, max_length=MAX_CUSTOM_WORDS)
    session_id: str | None = Field(default=None, max_length=128)
    use_ner: bool = False


class ScrubResponse(BaseModel):
    session_id: str
    clean_text: str
    redacted_count: int
    redacted_by_category: dict[str, int] = Field(default_factory=dict)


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
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_PAYLOAD_BYTES:
                return JSONResponse(status_code=413, content={"detail": "Payload too large"})
        except ValueError:
            return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length"})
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


@app.get("/")
def index() -> FileResponse:
    return FileResponse(Path(__file__).parent / "static" / "index.html")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/scrub", response_model=ScrubResponse, dependencies=[Depends(require_api_key)])
def scrub(payload: ScrubRequest) -> ScrubResponse:
    session_id, clean_text, count, categories = firewall.scrub_detailed(
        payload.text,
        custom_words=payload.custom_words,
        session_id=payload.session_id,
        use_ner=payload.use_ner,
    )
    return ScrubResponse(
        session_id=session_id,
        clean_text=clean_text,
        redacted_count=count,
        redacted_by_category=categories,
    )


@app.post("/restore", response_model=RestoreResponse, dependencies=[Depends(require_api_key)])
def restore(payload: RestoreRequest) -> RestoreResponse:
    return RestoreResponse(
        restored_text=firewall.restore(payload.text, payload.session_id)
    )


@app.delete("/session/{session_id}", dependencies=[Depends(require_api_key)])
def delete_session(session_id: str) -> dict[str, bool]:
    return {"deleted": firewall.clear_session(session_id)}


def _scrub_value(value, session_id: str):
    """Scrub every string in nested message/tool structures."""
    if isinstance(value, str):
        _, clean, _ = firewall.scrub(value, session_id=session_id)
        return clean
    if isinstance(value, list):
        return [_scrub_value(item, session_id) for item in value]
    if isinstance(value, dict):
        return {
            key: (item if key in {"role", "type"} else _scrub_value(item, session_id))
            for key, item in value.items()
        }
    return value


def _restore_value(value, session_id: str):
    if isinstance(value, str):
        return firewall.restore(value, session_id)
    if isinstance(value, list):
        return [_restore_value(item, session_id) for item in value]
    if isinstance(value, dict):
        return {key: _restore_value(item, session_id) for key, item in value.items()}
    return value


@app.post("/v1/chat/completions", dependencies=[Depends(require_api_key)])
async def chat_completions(request: Request):
    """OpenAI-compatible transparent proxy with local PII scrub/restore.

    Authorization is forwarded to the upstream and never logged. Prompt
    content is scrubbed before forwarding and restored only in the response.
    """
    body = await request.body()
    if len(body) > MAX_PAYLOAD_BYTES:
        return JSONResponse(status_code=413, content={"detail": "Payload too large"})
    try:
        import json

        payload = json.loads(body or b"{}")
    except ValueError:
        return JSONResponse(status_code=400, content={"detail": "Invalid JSON"})
    persistent_session = request.headers.get("x-session-id")
    session_id = persistent_session or uuid.uuid4().hex
    if isinstance(payload.get("messages"), list):
        payload["messages"] = _scrub_value(payload["messages"], session_id)
    if "tools" in payload:
        payload["tools"] = _scrub_value(payload["tools"], session_id)

    upstream = os.getenv("UPSTREAM_BASE_URL", "https://api.openai.com").rstrip("/")
    headers = {"Content-Type": "application/json"}
    authorization = request.headers.get("authorization")
    if authorization:
        headers["Authorization"] = authorization

    try:
        async with httpx.AsyncClient(timeout=60) as client:
            upstream_response = await client.post(
                f"{upstream}/v1/chat/completions",
                json=payload,
                headers=headers,
            )
        try:
            data = upstream_response.json()
        except ValueError:
            return JSONResponse(
                status_code=upstream_response.status_code,
                content={"detail": "Invalid upstream response"},
            )
        if isinstance(data, dict) and "choices" in data:
            data["choices"] = _restore_value(data["choices"], session_id)
        return JSONResponse(status_code=upstream_response.status_code, content=data)
    finally:
        if not persistent_session:
            firewall.clear_session(session_id)
