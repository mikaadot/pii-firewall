"""FastAPI server for pii-firewall. Local-first, vault only in RAM."""

from fastapi import FastAPI
from pydantic import BaseModel, Field

from .scrubber import PrivacyFirewall

app = FastAPI(title="pii-firewall", version="0.1.0")
firewall = PrivacyFirewall()


class ScrubRequest(BaseModel):
    text: str
    custom_words: list[str] | None = None
    session_id: str | None = None


class ScrubResponse(BaseModel):
    session_id: str
    clean_text: str
    redacted_count: int


class RestoreRequest(BaseModel):
    text: str
    session_id: str = Field(min_length=1)


class RestoreResponse(BaseModel):
    restored_text: str


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/scrub", response_model=ScrubResponse)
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


@app.post("/restore", response_model=RestoreResponse)
def restore(payload: RestoreRequest) -> RestoreResponse:
    return RestoreResponse(
        restored_text=firewall.restore(payload.text, payload.session_id)
    )


@app.delete("/session/{session_id}")
def delete_session(session_id: str) -> dict[str, bool]:
    return {"deleted": firewall.clear_session(session_id)}
