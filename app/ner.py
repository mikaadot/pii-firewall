"""Optional local NER support.

The core installation stays light: spaCy is imported lazily only when
``use_ner=True``. If spaCy or the Italian model is not installed, detection
silently returns no entities and regex/custom-word scrubbing still works.
No text is logged or written to disk.
"""

from __future__ import annotations

import os
from functools import lru_cache

_KIND_MAP = {
    "PER": "PERSON",
    "PERSON": "PERSON",
    "LOC": "LOCATION",
    "GPE": "LOCATION",
    "ORG": "ORGANIZATION",
}


@lru_cache(maxsize=1)
def _load_model():
    try:
        import spacy
    except Exception:
        return None
    model_name = os.getenv("SPACY_MODEL", "it_core_news_sm")
    try:
        return spacy.load(model_name)
    except Exception:
        return None


def detect_entities(text: str) -> list[tuple[int, int, str, str]]:
    """Return (start, end, kind, value) entities, or [] if unavailable."""
    nlp = _load_model()
    if nlp is None or not text:
        return []
    try:
        doc = nlp(text)
    except Exception:
        return []
    entities: list[tuple[int, int, str, str]] = []
    for ent in getattr(doc, "ents", []):
        kind = _KIND_MAP.get(ent.label_)
        if kind and ent.text.strip():
            entities.append((ent.start_char, ent.end_char, kind, ent.text))
    return entities
