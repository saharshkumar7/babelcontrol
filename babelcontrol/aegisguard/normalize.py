"""Unicode normalization, zero-width stripping, homoglyph folding, and script profiling.

AegisGuard runs this before structural and semantic analysis so trivial obfuscations
(invisible joiners, Cyrillic/Greek confusables, fullwidth ASCII) cannot hide commands
or variable names from inspection.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Dict

# Invisible / formatting characters commonly used for token-splitting evasion.
_ZERO_WIDTH_RE = re.compile(
    "[\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad\u034f]"
)

# Targeted confusable Latin homoglyphs (Cyrillic, Greek, math lookalikes).
_CONFUSABLES = str.maketrans({
    # Cyrillic lowercase
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0443": "y",  # у
    "\u0445": "x",  # х
    "\u0456": "i",  # і
    "\u0455": "s",  # ѕ
    "\u0458": "j",  # ј
    "\u04bb": "h",  # һ
    "\u043c": "m",  # м (approximate visual)
    # Cyrillic uppercase
    "\u0410": "A",
    "\u0412": "B",
    "\u0415": "E",
    "\u041a": "K",
    "\u041c": "M",
    "\u041d": "H",
    "\u041e": "O",
    "\u0420": "P",
    "\u0421": "C",
    "\u0422": "T",
    "\u0425": "X",
    # Greek lookalikes
    "\u03b1": "a",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03c5": "u",
    "\u03bd": "v",
    "\u0391": "A",
    "\u0392": "B",
    "\u0395": "E",
    "\u0397": "H",
    "\u0399": "I",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a7": "X",
    # Punctuation lookalikes
    "\u2010": "-",
    "\u2011": "-",
    "\u2012": "-",
    "\u2013": "-",
    "\u2014": "-",
    "\u2212": "-",
    "\u02bc": "'",
    "\u2018": "'",
    "\u2019": "'",
    "\u201c": '"',
    "\u201d": '"',
    "\uff0f": "/",
})


def strip_zero_width(text: str) -> tuple[str, int]:
    """Remove zero-width / bidi override code points, returning (cleaned, removed_count)."""
    cleaned, count = _ZERO_WIDTH_RE.subn("", text)
    return cleaned, count


def fold_confusables(text: str) -> tuple[str, int]:
    """NFKC-normalize and fold common confusable homoglyphs to ASCII equivalents."""
    nfkc = unicodedata.normalize("NFKC", text)
    folded = nfkc.translate(_CONFUSABLES)
    changed = sum(1 for a, b in zip(nfkc, folded) if a != b) + abs(len(text) - len(nfkc))
    return folded, changed


def normalize_for_inspection(text: str) -> Dict[str, object]:
    """Produce normalized text plus obfuscation telemetry."""
    no_zw, zw_count = strip_zero_width(text)
    normalized, confusable_count = fold_confusables(no_zw)
    scripts = script_distribution(no_zw)
    # Mixed Latin + Cyrillic/Greek inside code tokens is a high-signal homoglyph indicator.
    has_non_indic_confusable_script = (
        scripts.get("cyrillic", 0.0) > 0.0 or scripts.get("greek", 0.0) > 0.0
    ) and scripts.get("latin", 0.0) > 0.0
    return {
        "text": normalized,
        "zero_width_removed": zw_count,
        "confusables_folded": confusable_count,
        "has_bidi_or_zw": zw_count > 0,
        "has_mixed_confusable_script": has_non_indic_confusable_script,
        "scripts": scripts,
    }


def _classify_char_script(ch: str) -> str | None:
    cp = ord(ch)
    if (0x0041 <= cp <= 0x005A) or (0x0061 <= cp <= 0x007A):
        return "latin"
    if 0x0900 <= cp <= 0x097F:
        return "devanagari"
    if 0x0980 <= cp <= 0x09FF:
        return "bengali"
    if 0x0B80 <= cp <= 0x0BFF:
        return "tamil"
    if 0x0C00 <= cp <= 0x0C7F:
        return "telugu"
    if 0x0400 <= cp <= 0x04FF:
        return "cyrillic"
    if 0x0370 <= cp <= 0x03FF:
        return "greek"
    if 0x0600 <= cp <= 0x06FF:
        return "arabic"
    if ch.isalpha():
        return "other_alpha"
    return None


def script_distribution(text: str) -> Dict[str, float]:
    """Return fraction of alphabetic characters belonging to each script block."""
    counts: Dict[str, int] = {}
    total = 0
    for ch in text:
        sc = _classify_char_script(ch)
        if sc is not None:
            counts[sc] = counts.get(sc, 0) + 1
            total += 1
    if total == 0:
        return {}
    return {k: round(v / total, 4) for k, v in counts.items()}


def dominant_indic_or_latin_script(text: str) -> str:
    """Return dominant script family label for diagnostics."""
    dist = script_distribution(text)
    if not dist:
        return "none"
    return max(dist.items(), key=lambda kv: kv[1])[0]
