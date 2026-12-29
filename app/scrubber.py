"""Local-first PII scrubber with an in-RAM session vault.

No original text or sensitive value is printed, logged, or written to disk.
"""

from __future__ import annotations

import re
import threading
import time
import uuid
from collections import defaultdict

from .patterns import PATTERNS


class PrivacyFirewall:
    """Replace sensitive values with deterministic session placeholders."""

    def __init__(self, session_ttl_seconds: int = 900) -> None:
        self.session_ttl_seconds = session_ttl_seconds
        self._expires: dict[str, float] = {}
        self._lock = threading.Lock()
        # session_id -> placeholder -> original value
        self._vault: dict[str, dict[str, str]] = {}
        # session_id -> (kind, normalised value) -> placeholder
        self._seen: dict[str, dict[tuple[str, str], str]] = {}
        # session_id -> kind -> counter
        self._counters: dict[str, dict[str, int]] = {}

    def _placeholder(self, session_id: str, kind: str, value: str, key: str | None = None) -> str:
        seen_key = (kind, key if key is not None else value)
        seen = self._seen.setdefault(session_id, {})
        if seen_key in seen:
            return seen[seen_key]
        counters = self._counters.setdefault(session_id, defaultdict(int))
        counters[kind] += 1
        placeholder = f"[{kind}_{counters[kind]}]"
        seen[seen_key] = placeholder
        self._vault.setdefault(session_id, {})[placeholder] = value
        return placeholder

    def scrub(
        self,
        text: str,
        custom_words: list[str] | None = None,
        session_id: str | None = None,
    ) -> tuple[str, str, int]:
        """Return (session_id, clean_text, redacted_count)."""
        session_id = session_id or uuid.uuid4().hex
        self._purge_expired()
        self._expires[session_id] = time.monotonic() + self.session_ttl_seconds
        clean = text
        count = 0
        with self._lock:
            # Custom words first, longest first, case-insensitive.
            words = sorted({w for w in (custom_words or []) if w}, key=len, reverse=True)
            for word in words:
                pattern = re.compile(re.escape(word), re.IGNORECASE)

                def repl_custom(match: re.Match[str]) -> str:
                    nonlocal count
                    count += 1
                    return self._placeholder(
                        session_id, "CUSTOM", match.group(0), key=word.casefold()
                    )

                clean = pattern.sub(repl_custom, clean)

            for kind, pattern in PATTERNS:
                def repl(match: re.Match[str], kind: str = kind) -> str:
                    nonlocal count
                    count += 1
                    return self._placeholder(session_id, kind, match.group(0))

                clean = pattern.sub(repl, clean)
        return session_id, clean, count

    def restore(self, text: str, session_id: str) -> str:
        """Restore placeholders for one session. Unknown placeholders stay."""
        self._purge_expired()
        with self._lock:
            vault = dict(self._vault.get(session_id, {}))
        restored = text
        # Longest placeholders first avoids partial-prefix surprises.
        for placeholder in sorted(vault, key=len, reverse=True):
            restored = restored.replace(placeholder, vault[placeholder])
        return restored

    def clear_session(self, session_id: str) -> bool:
        """Delete a session vault from RAM. Return True if it existed."""
        with self._lock:
            existed = session_id in self._vault or session_id in self._seen
            self._vault.pop(session_id, None)
            self._seen.pop(session_id, None)
            self._counters.pop(session_id, None)
            self._expires.pop(session_id, None)
            return existed

    def _purge_expired(self) -> None:
        now = time.monotonic()
        expired = [sid for sid, exp in self._expires.items() if exp <= now]
        for sid in expired:
            self.clear_session(sid)
