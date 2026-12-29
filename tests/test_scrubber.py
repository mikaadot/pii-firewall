from fastapi.testclient import TestClient

from app.main import app
from app.scrubber import PrivacyFirewall

FAKE_IBAN = "IT60X0542811101000000123456"
FAKE_IBAN_SPACED = "IT60 X054 2811 1010 0000 0123 456"
FAKE_CF = "RSSMRA80A01H501U"
FAKE_PIVA = "01234567890"
FAKE_EMAIL = "mario.rossi@example.com"
FAKE_PHONE = "+39 333 123 4567"
FAKE_API_KEY = "sk-test1234567890abcdef"
FAKE_PLATE = "AB123CD"


def test_masks_all_patterns():
    fw = PrivacyFirewall()
    text = (
        f"IBAN {FAKE_IBAN}, CF {FAKE_CF}, PIVA {FAKE_PIVA}, "
        f"email {FAKE_EMAIL}, tel {FAKE_PHONE}, key {FAKE_API_KEY}, targa {FAKE_PLATE}"
    )
    _, clean, count = fw.scrub(text, session_id="s1")
    for value in [FAKE_IBAN, FAKE_CF, FAKE_PIVA, FAKE_EMAIL, FAKE_PHONE, FAKE_API_KEY, FAKE_PLATE]:
        assert value not in clean
    assert count >= 7
    assert "[IBAN_1]" in clean
    assert "[EMAIL_1]" in clean


def test_determinism_same_value_three_times():
    fw = PrivacyFirewall()
    _, clean, count = fw.scrub(f"{FAKE_IBAN} {FAKE_IBAN} {FAKE_IBAN}", session_id="s2")
    assert clean == "[IBAN_1] [IBAN_1] [IBAN_1]"
    assert count == 3


def test_restore_identical_to_original():
    fw = PrivacyFirewall()
    original = f"Scrivi a {FAKE_EMAIL} o chiama {FAKE_PHONE}. Progetto Segreto."
    session_id, clean, _ = fw.scrub(original, custom_words=["progetto segreto"], session_id="s3")
    assert "Progetto Segreto" not in clean
    assert fw.restore(clean, session_id) == original


def test_session_isolation():
    fw = PrivacyFirewall()
    _, clean_a, _ = fw.scrub(FAKE_EMAIL, session_id="a")
    _, clean_b, _ = fw.scrub("luigi.verdi@example.com", session_id="b")
    assert clean_a == "[EMAIL_1]"
    assert clean_b == "[EMAIL_1]"
    assert fw.restore(clean_a, "a") == FAKE_EMAIL
    assert fw.restore(clean_b, "b") == "luigi.verdi@example.com"
    assert fw.restore(clean_a, "unknown") == "[EMAIL_1]"


def test_iban_with_spaces():
    fw = PrivacyFirewall()
    _, clean, count = fw.scrub(f"Bonifico su {FAKE_IBAN_SPACED} grazie", session_id="s5")
    assert FAKE_IBAN_SPACED not in clean
    assert "[IBAN_1]" in clean
    assert count == 1


def test_delete_session_via_api():
    client = TestClient(app)
    scrub = client.post(
        "/scrub",
        json={"text": f"Email {FAKE_EMAIL}", "session_id": "delete-me"},
    )
    assert scrub.status_code == 200
    clean = scrub.json()["clean_text"]
    assert FAKE_EMAIL not in clean

    deleted = client.delete("/session/delete-me")
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True}

    restored = client.post(
        "/restore",
        json={"text": clean, "session_id": "delete-me"},
    )
    assert restored.status_code == 200
    assert restored.json()["restored_text"] == clean


def test_health_and_custom_words_case_insensitive():
    client = TestClient(app)
    assert client.get("/health").json() == {"status": "ok"}
    fw = PrivacyFirewall()
    _, clean, count = fw.scrub(
        "Cliente Alfa e cliente alfa",
        custom_words=["cliente alfa"],
        session_id="custom",
    )
    assert clean == "[CUSTOM_1] e [CUSTOM_1]"
    assert count == 2


def test_session_expires(monkeypatch):
    fw = PrivacyFirewall(session_ttl_seconds=1)
    _, clean, _ = fw.scrub(FAKE_EMAIL, session_id="ttl")
    assert fw.restore(clean, "ttl") == FAKE_EMAIL
    fw._expires["ttl"] = 0
    assert fw.restore(clean, "ttl") == clean


def test_api_key_and_security_headers(monkeypatch):
    monkeypatch.setenv("PII_FIREWALL_API_KEY", "test-key")
    client = TestClient(app)
    denied = client.post("/scrub", json={"text": FAKE_EMAIL})
    assert denied.status_code == 401
    allowed = client.post(
        "/scrub",
        json={"text": FAKE_EMAIL},
        headers={"X-API-Key": "test-key"},
    )
    assert allowed.status_code == 200
    assert allowed.headers["x-content-type-options"] == "nosniff"
    assert allowed.headers["cache-control"] == "no-store"


def test_web_ui_home():
    client = TestClient(app)
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "Scrub (Andata)" in response.text
    assert "Restore (Ritorno)" in response.text


def test_openai_proxy_scrubs_and_restores(monkeypatch):
    import app.main as main_module

    captured = {}

    class FakeResponse:
        status_code = 200

        def json(self):
            return {
                "choices": [
                    {"message": {"content": "Rispondo a [EMAIL_1]"}}
                ]
            }

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def post(self, url, json, headers):
            captured["url"] = url
            captured["json"] = json
            captured["headers"] = headers
            return FakeResponse()

    monkeypatch.setattr(main_module.httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.delenv("PII_FIREWALL_API_KEY", raising=False)
    client = TestClient(app)
    response = client.post(
        "/v1/chat/completions",
        json={
            "model": "test-model",
            "messages": [
                {"role": "system", "content": "Sei utile"},
                {"role": "user", "content": f"Scrivi a {FAKE_EMAIL}"},
            ],
        },
        headers={"Authorization": "Bearer fake-upstream-key"},
    )
    assert response.status_code == 200
    sent = captured["json"]["messages"][1]["content"]
    assert FAKE_EMAIL not in sent
    assert "[EMAIL_1]" in sent
    assert captured["headers"]["Authorization"] == "Bearer fake-upstream-key"
    restored = response.json()["choices"][0]["message"]["content"]
    assert restored == f"Rispondo a {FAKE_EMAIL}"


def test_new_italian_patterns_and_categories():
    fw = PrivacyFirewall()
    original = (
        "Abito in Via Roma 10, 98026 Nizza di Sicilia, nato il 01/01/1980, "
        "carta 4111 1111 1111 1111, IP 192.168.1.10"
    )
    session_id, clean, count, categories = fw.scrub_detailed(
        original, session_id="v3-patterns"
    )
    for value in ["Via Roma 10", "01/01/1980", "4111 1111 1111 1111", "192.168.1.10"]:
        assert value not in clean
    assert "[ADDRESS_1]" in clean
    assert "[DATE_OF_BIRTH_1]" in clean
    assert "[CREDIT_CARD_1]" in clean
    assert "[IPV4_1]" in clean
    assert count == 4
    assert categories == {
        "ADDRESS": 1,
        "DATE_OF_BIRTH": 1,
        "CREDIT_CARD": 1,
        "IPV4": 1,
    }
    assert fw.restore(clean, session_id) == original


def test_invalid_credit_card_is_not_masked_as_card():
    fw = PrivacyFirewall()
    _, clean, _ = fw.scrub("Numero 4111 1111 1111 1112", session_id="bad-card")
    assert "[CREDIT_CARD_1]" not in clean


def test_use_ner_fallback_without_spacy():
    client = TestClient(app)
    response = client.post(
        "/scrub",
        json={"text": f"Mario scrive a {FAKE_EMAIL}", "use_ner": True},
    )
    assert response.status_code == 200
    data = response.json()
    assert FAKE_EMAIL not in data["clean_text"]
    assert data["redacted_by_category"]["EMAIL"] == 1
