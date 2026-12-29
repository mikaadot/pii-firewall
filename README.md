# pii-firewall

Local-first privacy firewall for Italian/EU text. It replaces sensitive values with deterministic placeholders before text is sent to an AI model, a ticket system, or another external tool, then restores the original values locally from an in-RAM session vault.

Zero cloud. Zero heavy NLP dependencies. No original text is logged or saved to disk.

## What it masks

- IBAN IT/EU, compact or with spaces
- Italian Codice Fiscale
- Italian Partita IVA
- Email addresses
- Italian phone numbers, with or without `+39`
- API keys and tokens (`sk-...`, `AIza...`, `Bearer ...`)
- Italian license plates (`AA000AA`)
- Custom words, case-insensitive

The same value repeated in the same session always receives the same placeholder, for example `[IBAN_1]`.

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Health check:

```bash
curl http://127.0.0.1:8000/health
```

## Example: before / after

Before:

```text
Scrivi a mario.rossi@example.com, IBAN IT60 X054 2811 1010 0000 0123 456
```

Scrub:

```bash
curl -X POST http://127.0.0.1:8000/scrub \
  -H 'Content-Type: application/json' \
  -d '{"text":"Scrivi a mario.rossi@example.com, IBAN IT60 X054 2811 1010 0000 0123 456","session_id":"demo"}'
```

After:

```json
{
  "session_id": "demo",
  "clean_text": "Scrivi a [EMAIL_1], IBAN [IBAN_1]",
  "redacted_count": 2
}
```

Restore:

```bash
curl -X POST http://127.0.0.1:8000/restore \
  -H 'Content-Type: application/json' \
  -d '{"text":"Scrivi a [EMAIL_1], IBAN [IBAN_1]","session_id":"demo"}'
```

Delete the session vault from RAM:

```bash
curl -X DELETE http://127.0.0.1:8000/session/demo
```

## API

- `GET /health` -> `{"status":"ok"}`
- `POST /scrub` with `{text, custom_words?, session_id?}` -> `{session_id, clean_text, redacted_count}`
- `POST /restore` with `{text, session_id}` -> `{restored_text}`
- `DELETE /session/{session_id}` -> deletes the RAM vault immediately

## Tests

```bash
pytest -q
```

Tests use fake data only.

## Known limits

- Regex filtering is a first local barrier, not a legal anonymisation guarantee.
- Names, addresses and free-text context need custom words or a dedicated NER layer.
- IBAN and Codice Fiscale patterns check shape, not checksum validity.
- The vault lives only in RAM: restarting the server deletes every session.
- Anyone with access to the running local server and a session ID can restore that session. Run it locally or behind your own authentication.

## License

MIT

## Web UI

Start the server and open:

```text
http://127.0.0.1:8000
```

The single-page UI has two tabs: **Scrub (Andata)** to mask text and **Restore (Ritorno)** to restore placeholders and delete the RAM session.

## OpenAI-compatible proxy

Point an OpenAI-compatible client to this local server and set the upstream provider:

```bash
UPSTREAM_BASE_URL=https://api.openai.com uvicorn app.main:app
```

Then call:

```text
POST http://127.0.0.1:8000/v1/chat/completions
```

The proxy scrubs `system` and `user` messages before forwarding, restores `choices[0].message.content` in the JSON response, forwards `Authorization` without logging it, and deletes the temporary RAM vault after the request unless `X-Session-Id` is provided.
