# Security

- Run locally by default. Do not expose the API to the internet without HTTPS and authentication.
- Set `PII_FIREWALL_API_KEY` to require the `X-API-Key` header on scrub, restore and delete endpoints.
- Session vaults live only in RAM and expire after 30 minutes by default (`SESSION_TTL_SECONDS`).
- Original text is never logged or written to disk by this application.
- Regex detection is a first barrier, not a legal anonymisation guarantee. Review output before sharing.
- Use fake data in issues and tests. Never paste real PII or secrets into GitHub issues.
