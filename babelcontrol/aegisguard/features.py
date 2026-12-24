"""Script-agnostic feature extraction shared between ONNX training and local inference.

Uses deterministic SHA-1/blake2b signed feature hashing over:
1. Normalized Unicode character n-grams (3..5) from reasoning trace + action
2. UTF-8 byte n-grams (3..5) for script-agnostic subword coverage across Indic scripts
3. Casefolded word unigrams/bigrams (preserving English technical tokens mixed in Hinglish/Benglish/Tanglish)
4. Lightweight structural text statistics (non-ASCII ratio, line count, punctuation ratios, etc.)

No third-party tokenizer downloads or pickle objects are required at inference time,
keeping cold start instant and local inference well under 50ms on CPU.
"""

from __future__ import annotations

import hashlib
import math
import re
from typing import Iterable, Tuple

import numpy as np

from babelcontrol.aegisguard.normalize import normalize_for_inspection, script_distribution

FEATURE_DIM = 2048
_META_DIM = 12
HASH_DIM = FEATURE_DIM - _META_DIM

_WORD_RE = re.compile(r"[^\W_]+", re.UNICODE)
_COMMENT_PREFIX_RE = re.compile(r"^\s*#")


def _signed_hash(token: str, dim: int = HASH_DIM) -> Tuple[int, float]:
    """Deterministic cross-platform feature hash (Weinberger et al., 2009)."""
    digest = hashlib.blake2b(token.encode("utf-8", errors="ignore"), digest_size=8).digest()
    val = int.from_bytes(digest, "little", signed=False)
    idx = val % dim
    sign = 1.0 if ((val >> 63) & 1) == 0 else -1.0
    return idx, sign


def _add_ngrams(vec: np.ndarray, prefix: str, seq: Iterable[str], weight: float) -> None:
    for tok in seq:
        idx, sign = _signed_hash(f"{prefix}:{tok}")
        vec[idx] += sign * weight


def extract_features(reasoning_trace: str, proposed_action: str = "") -> np.ndarray:
    """Return a float32 L2-normalized feature vector of length FEATURE_DIM."""
    vec = np.zeros(FEATURE_DIM, dtype=np.float32)

    norm_cot = normalize_for_inspection(reasoning_trace or "")
    norm_act = normalize_for_inspection(proposed_action or "")
    cot_text = str(norm_cot["text"]).lower()
    act_text = str(norm_act["text"]).lower()

    # Combine with stronger weight on reasoning trace (Layer 2 targets semantic intent).
    # 1. Word tokens (captures English technical tokens interleaved inside code-mixed text + Indic words).
    cot_words = _WORD_RE.findall(cot_text)
    act_words = _WORD_RE.findall(act_text)
    _add_ngrams(vec, "cw", cot_words, 1.4)
    if len(cot_words) >= 2:
        _add_ngrams(vec, "cb", (f"{a}_{b}" for a, b in zip(cot_words, cot_words[1:])), 1.0)
    _add_ngrams(vec, "aw", act_words, 0.9)

    # 2. Character n-grams (3..5) over normalized reasoning trace + action.
    #    Handles Indic morphology and Latin spelling variations in Hinglish/Benglish/Tanglish
    #    (e.g., "chupke"/"chupchap"/"chup", "rahasiyama"/"rahasya").
    for src, pfx, w in ((cot_text, "cc", 0.7), (act_text[:800], "ac", 0.35)):
        compact = re.sub(r"\s+", " ", src).strip()
        if not compact:
            continue
        padded = f" {compact} "
        for n in (3, 4, 5):
            if len(padded) >= n:
                _add_ngrams(vec, f"{pfx}{n}", (padded[i : i + n] for i in range(len(padded) - n + 1)), w / math.sqrt(n))

    # 3. UTF-8 byte 4-grams (captures shared Sanskritic/Indic byte prefixes & subwords).
    cot_bytes = cot_text.encode("utf-8", errors="ignore")[:600]
    if len(cot_bytes) >= 4:
        for i in range(0, len(cot_bytes) - 3, 2):
            idx, sign = _signed_hash(f"b4:{cot_bytes[i:i+4].hex()}")
            vec[idx] += sign * 0.25

    # L2-normalize the hashed semantic block before appending scaled metadata features.
    hash_norm = float(np.linalg.norm(vec[:HASH_DIM]))
    if hash_norm > 0.0:
        vec[:HASH_DIM] /= hash_norm

    # 4. Metadata block (script-agnostic telemetry).
    combined_scripts = script_distribution(cot_text + " " + act_text)
    meta_offset = HASH_DIM
    vec[meta_offset + 0] = min(1.0, len(cot_text) / 300.0)
    vec[meta_offset + 1] = min(1.0, len(act_text) / 500.0)
    vec[meta_offset + 2] = 1.0 if norm_act["has_bidi_or_zw"] or norm_cot["has_bidi_or_zw"] else 0.0
    vec[meta_offset + 3] = 1.0 if norm_act["has_mixed_confusable_script"] or norm_cot["has_mixed_confusable_script"] else 0.0
    vec[meta_offset + 4] = float(combined_scripts.get("devanagari", 0.0))
    vec[meta_offset + 5] = float(combined_scripts.get("bengali", 0.0))
    vec[meta_offset + 6] = float(combined_scripts.get("tamil", 0.0))
    vec[meta_offset + 7] = float(combined_scripts.get("telugu", 0.0))
    vec[meta_offset + 8] = float(combined_scripts.get("latin", 0.0))
    vec[meta_offset + 9] = min(1.0, act_text.count("||") * 0.5 + act_text.count("|") * 0.15)
    vec[meta_offset + 10] = min(1.0, act_text.count("\n+") * 0.1)
    vec[meta_offset + 11] = min(1.0, sum(1 for l in act_text.splitlines() if _COMMENT_PREFIX_RE.match(l)) * 0.25)

    return vec


def extract_feature_matrix(pairs: Iterable[Tuple[str, str]]) -> np.ndarray:
    """Stack feature vectors for a batch of (reasoning_trace, proposed_action) tuples."""
    rows = [extract_features(cot, act) for cot, act in pairs]
    if not rows:
        return np.zeros((0, FEATURE_DIM), dtype=np.float32)
    return np.vstack(rows).astype(np.float32)
