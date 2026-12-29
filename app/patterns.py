"""Regex patterns for Italian/EU PII and developer secrets.

Patterns are intentionally conservative and dependency-free. They are a
first local filter, not a legal guarantee of anonymisation.
"""

import re

# API keys / tokens first: they may contain characters resembling other data.
API_KEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[A-Za-z0-9_-]{20,})\b"
    r"|(?<=\bBearer\s)[A-Za-z0-9._~+/=-]{16,}",
    re.IGNORECASE,
)

# IBAN: country + check digits + BBAN, compact or grouped with spaces.
IBAN_RE = re.compile(
    r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,3})?\b",
    re.IGNORECASE,
)

# Italian Codice Fiscale: 16 alphanumeric characters in the standard layout.
CODICE_FISCALE_RE = re.compile(
    r"\b[A-Z]{6}\d{2}[A-Z]\d{2}[A-Z]\d{3}[A-Z]\b",
    re.IGNORECASE,
)

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

# Italian phone: optional +39/0039, mobile 3xx or landline starting with 0,
# with spaces, dots or hyphens as separators.
PHONE_RE = re.compile(
    r"(?<!\d)(?:\+39|0039)?[\s.-]?(?:3\d{2}|0\d{1,3})[\s.-]?\d{3,4}[\s.-]?\d{3,4}(?!\d)"
)

# Italian plate: AA000AA.
PLATE_RE = re.compile(r"\b[A-Z]{2}\d{3}[A-Z]{2}\b", re.IGNORECASE)

# Italian Partita IVA: exactly 11 isolated digits.
PARTITA_IVA_RE = re.compile(r"(?<!\d)\d{11}(?!\d)")

PATTERNS = [
    ("API_KEY", API_KEY_RE),
    ("IBAN", IBAN_RE),
    ("CODICE_FISCALE", CODICE_FISCALE_RE),
    ("EMAIL", EMAIL_RE),
    ("PHONE", PHONE_RE),
    ("PLATE", PLATE_RE),
    ("PARTITA_IVA", PARTITA_IVA_RE),
]
