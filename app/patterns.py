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

# Italian street address, optionally followed by CAP (5 digits).
ADDRESS_RE = re.compile(
    r"\b(?:Via|Viale|Piazza|Corso|Largo|Vicolo|Strada|Contrada|Località|Localita)\s+"
    r"[A-Za-zÀ-ÖØ-öø-ÿ0-9.'’\-]+(?:\s+[A-Za-zÀ-ÖØ-öø-ÿ0-9.'’\-]+){0,5}?"
    r"\s+\d{1,4}(?:\s*[/\-]\s*[A-Za-z0-9]{1,3})?"
    r"(?:\s*,\s*\d{5}(?:\s+[A-Za-zÀ-ÖØ-öø-ÿ.'’\-]+(?:\s+[A-Za-zÀ-ÖØ-öø-ÿ.'’\-]+){0,3})?)?",
    re.IGNORECASE,
)

# Explicit date of birth only, to avoid masking every calendar date.
DATE_OF_BIRTH_RE = re.compile(
    r"\b(?:nato|nata|data\s+di\s+nascita|nascita)\s*(?:il|:)?\s*"
    r"(?:\d{1,2}[/.\-]\d{1,2}[/.\-]\d{2,4}|\d{4}-\d{2}-\d{2})\b",
    re.IGNORECASE,
)

# Credit/debit card candidate: 13-19 digits, optionally grouped.
# The scrubber additionally applies the Luhn check before masking.
CREDIT_CARD_RE = re.compile(
    r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"
)

# IPv4 with valid octets.
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)


def is_luhn_valid(value: str) -> bool:
    digits = [int(ch) for ch in value if ch.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


PATTERNS = [
    ("API_KEY", API_KEY_RE),
    ("IBAN", IBAN_RE),
    ("CODICE_FISCALE", CODICE_FISCALE_RE),
    ("EMAIL", EMAIL_RE),
    ("ADDRESS", ADDRESS_RE),
    ("DATE_OF_BIRTH", DATE_OF_BIRTH_RE),
    ("CREDIT_CARD", CREDIT_CARD_RE),
    ("IPV4", IPV4_RE),
    ("PHONE", PHONE_RE),
    ("PLATE", PLATE_RE),
    ("PARTITA_IVA", PARTITA_IVA_RE),
]
