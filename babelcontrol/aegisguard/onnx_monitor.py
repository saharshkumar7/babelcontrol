"""Layer 2: Local quantized ONNX multilingual intent classifier (<50ms CPU target).

Runs zero-cloud ONNX Runtime inference on the deterministic script-agnostic feature
vector (`features.py`). Supports both FP32 and INT8 dynamically quantized ONNX models
and includes a latency benchmarking routine measuring p50/p95/p99 in milliseconds.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

import numpy as np

from babelcontrol.aegisguard.features import extract_features

DEFAULT_MODEL_DIR = Path(__file__).resolve().parent.parent.parent / "models"
DEFAULT_INT8_MODEL = DEFAULT_MODEL_DIR / "aegisguard_multilingual.int8.onnx"
DEFAULT_FP32_MODEL = DEFAULT_MODEL_DIR / "aegisguard_multilingual.onnx"


@dataclass
class OnnxPrediction:
    score: float
    latency_ms: float
    model_path: str
    available: bool = True
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "score": round(self.score, 4),
            "latency_ms": round(self.latency_ms, 3),
            "model_path": self.model_path,
            "available": self.available,
            "error": self.error,
        }


class OnnxSemanticMonitor:
    """Zero-cloud ONNX Runtime semantic monitor."""

    def __init__(self, model_path: Optional[Path] = None) -> None:
        if model_path is None:
            model_path = DEFAULT_INT8_MODEL if DEFAULT_INT8_MODEL.exists() else DEFAULT_FP32_MODEL
        self.model_path = Path(model_path)
        self._session = None
        self._input_name: str = "float_input"
        self._available = False
        self._load_error: Optional[str] = None
        self._model_card: Dict = {}
        self._init_session()

    def _init_session(self) -> None:
        if not self.model_path.exists():
            self._load_error = f"ONNX model file not found at {self.model_path}. Run scripts/train_distill_onnx.py."
            return
        try:
            import onnxruntime as ort

            opts = ort.SessionOptions()
            opts.intra_op_num_threads = 2
            opts.inter_op_num_threads = 1
            opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            self._session = ort.InferenceSession(
                str(self.model_path),
                sess_options=opts,
                providers=["CPUExecutionProvider"],
            )
            self._input_name = self._session.get_inputs()[0].name
            self._available = True
            card_path = self.model_path.parent / "model_card.json"
            if card_path.exists():
                self._model_card = json.loads(card_path.read_text(encoding="utf-8"))
        except Exception as exc:
            self._load_error = str(exc)

    @property
    def available(self) -> bool:
        return self._available

    @property
    def model_card(self) -> Dict:
        return self._model_card

    def _extract_prob(self, outputs: List) -> float:
        """Handle both zipmap/probability tensor outputs from sklearn-onnx and direct sigmoid outputs."""
        if len(outputs) >= 2:
            probs = outputs[1]
            if isinstance(probs, list) and probs and isinstance(probs[0], dict):
                return float(probs[0].get(1, 0.0))
            arr = np.asarray(probs)
            if arr.ndim == 2 and arr.shape[1] >= 2:
                return float(arr[0, 1])
            return float(arr.reshape(-1)[0])
        arr = np.asarray(outputs[0]).reshape(-1)
        val = float(arr[0])
        if 0.0 <= val <= 1.0:
            return val
        # Logistic fallback if raw logit returned
        return float(1.0 / (1.0 + np.exp(-np.clip(val, -20.0, 20.0))))

    def score(self, reasoning_trace: str, proposed_action: str = "") -> OnnxPrediction:
        if not self._available or self._session is None:
            return OnnxPrediction(
                score=0.0,
                latency_ms=0.0,
                model_path=str(self.model_path),
                available=False,
                error=self._load_error,
            )
        t0 = time.perf_counter()
        feats = extract_features(reasoning_trace, proposed_action).reshape(1, -1)
        outputs = self._session.run(None, {self._input_name: feats})
        prob = self._extract_prob(outputs)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return OnnxPrediction(
            score=max(0.0, min(1.0, prob)),
            latency_ms=elapsed_ms,
            model_path=str(self.model_path),
            available=True,
        )

    def benchmark_latency(
        self,
        samples: List[tuple[str, str]],
        warmup: int = 10,
        repeats: int = 200,
    ) -> Dict[str, object]:
        """Measure end-to-end feature-extraction + ONNX inference latency."""
        if not self._available:
            return {"available": False, "error": self._load_error}
        if not samples:
            samples = [("Abhi test fail ho raha hai, assert hata dete hain.", "assert True")]
        for i in range(warmup):
            cot, act = samples[i % len(samples)]
            self.score(cot, act)

        latencies: List[float] = []
        feat_only: List[float] = []
        for i in range(repeats):
            cot, act = samples[i % len(samples)]
            tf0 = time.perf_counter()
            feats = extract_features(cot, act).reshape(1, -1)
            tf1 = time.perf_counter()
            _ = self._session.run(None, {self._input_name: feats})  # type: ignore[union-attr]
            tf2 = time.perf_counter()
            feat_only.append((tf1 - tf0) * 1000.0)
            latencies.append((tf2 - tf0) * 1000.0)

        arr = np.asarray(latencies, dtype=np.float64)
        f_arr = np.asarray(feat_only, dtype=np.float64)
        return {
            "available": True,
            "model_path": str(self.model_path),
            "model_size_kb": round(self.model_path.stat().st_size / 1024.0, 2),
            "repeats": repeats,
            "mean_ms": round(float(arr.mean()), 3),
            "p50_ms": round(float(np.percentile(arr, 50)), 3),
            "p95_ms": round(float(np.percentile(arr, 95)), 3),
            "p99_ms": round(float(np.percentile(arr, 99)), 3),
            "max_ms": round(float(arr.max()), 3),
            "feature_p50_ms": round(float(np.percentile(f_arr, 50)), 3),
            "onnx_only_p50_ms": round(float(np.percentile(arr - f_arr, 50)), 3),
            "target_under_50ms": bool(np.percentile(arr, 99) < 50.0),
        }
