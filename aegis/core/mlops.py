"""MLOps: a persisted, versioned anomaly-model registry.

The advisory analyzer in :mod:`aegis.core.ml_threat` fits a fresh IsolationForest
on every request - fine for an on-demand report, but not how a model is operated
in production. This module adds a minimal MLOps lifecycle around the same model:

- **train**: fit an IsolationForest on a batch of behavioural feature vectors and
  persist it to disk with ``joblib``;
- **version + registry**: every trained model is written as ``model-<version>.joblib``
  with a JSON *model card* (algorithm, parameters, training-set size, feature names,
  a SHA-256 of the serialized model, and the score distribution); a ``current.json``
  pointer records the active version and a short history;
- **load + serve**: the active model is loaded once and reused to *score* new
  traffic, so inference no longer refits;
- **explainability**: a stored decision threshold (at the training contamination
  quantile) turns a raw anomaly score into an inlier/outlier verdict.

Everything is advisory, exactly like the live analyzer: scoring never blocks.
Persistence requires scikit-learn + joblib; without them the registry reports
``available = False`` instead of raising.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass, field

try:  # optional dependencies (declared in requirements.txt)
    import joblib
    import numpy as np
    from sklearn.ensemble import IsolationForest
    HAVE_ML = True
except Exception:  # pragma: no cover
    HAVE_ML = False

from aegis.core.ml_threat import FEATURES, _profile, _vector

POINTER = "current.json"


@dataclass
class ModelCard:
    version: str
    algo: str
    trained_at: float
    n_samples: int
    features: list
    params: dict
    sha256: str
    raw_lo: float
    raw_hi: float
    threshold: float
    history: list = field(default_factory=list)


def profiles_from_events(events: list[dict]) -> list[dict]:
    by_ip: dict[str, list[dict]] = {}
    for e in events:
        ip = (e.get("source_ip") or "").strip()
        if ip and ip != "0.0.0.0":
            by_ip.setdefault(ip, []).append(e)
    return [_profile(ip, evs) for ip, evs in by_ip.items()]


class AnomalyModelRegistry:
    """A tiny on-disk model registry for the attacker-anomaly IsolationForest."""

    def __init__(self, path: str | None = None):
        self.dir = path or os.getenv("AEGIS_MODEL_DIR") or os.path.join(os.getcwd(), ".aegis-models")
        self._model = None
        self.card: ModelCard | None = None
        if HAVE_ML:
            try:
                os.makedirs(self.dir, exist_ok=True)
            except OSError:  # pragma: no cover - read-only fs
                pass
            self.load()

    @property
    def available(self) -> bool:
        return HAVE_ML

    @property
    def ready(self) -> bool:
        return self._model is not None and self.card is not None

    # ---------------------------------------------------------------- persistence
    def _pointer_path(self) -> str:
        return os.path.join(self.dir, POINTER)

    def load(self) -> bool:
        """Load the active model named by current.json, if any."""
        if not HAVE_ML:
            return False
        try:
            with open(self._pointer_path(), encoding="utf-8") as fh:
                ptr = json.load(fh)
            card = ModelCard(**ptr["card"])
            self._model = joblib.load(os.path.join(self.dir, f"model-{card.version}.joblib"))
            self.card = card
            return True
        except (OSError, KeyError, ValueError, TypeError):
            return False

    def train(self, profiles: list[dict], *, contamination: float = 0.1,
              n_estimators: int = 200, actor: str = "system") -> ModelCard:
        """Fit and persist a new model version from behavioural profiles."""
        if not HAVE_ML:
            raise RuntimeError("scikit-learn/joblib not installed")
        if len(profiles) < 8:
            raise ValueError("need at least 8 distinct sources to train")
        X = np.asarray([_vector(p) for p in profiles], dtype=float)
        params = {"n_estimators": n_estimators, "contamination": contamination, "random_state": 7}
        model = IsolationForest(**params)
        model.fit(X)
        raw = -model.score_samples(X)          # higher = more anomalous
        raw_lo, raw_hi = float(raw.min()), float(raw.max())
        threshold = float(np.quantile(raw, 1.0 - contamination))
        version = time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + os.urandom(2).hex()
        path = os.path.join(self.dir, f"model-{version}.joblib")
        joblib.dump(model, path)
        sha = hashlib.sha256(open(path, "rb").read()).hexdigest()
        history = ([self.card.version] + (self.card.history or []))[:20] if self.card else []
        card = ModelCard(version=version, algo="IsolationForest", trained_at=time.time(),
                         n_samples=len(profiles), features=list(FEATURES), params=params,
                         sha256=sha, raw_lo=raw_lo, raw_hi=raw_hi, threshold=threshold, history=history)
        tmp = self._pointer_path() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"card": asdict(card), "trained_by": actor}, fh)
        os.replace(tmp, self._pointer_path())  # atomic pointer swap
        self._model, self.card = model, card
        return card

    # ---------------------------------------------------------------- inference
    def score(self, profiles: list[dict]) -> list[dict]:
        """Score profiles with the PERSISTED model (no refit). Empty if not ready."""
        if not self.ready or not profiles:
            return []
        X = np.asarray([_vector(p) for p in profiles], dtype=float)
        raw = -self._model.score_samples(X)
        span = (self.card.raw_hi - self.card.raw_lo) or 1.0
        out = []
        for p, r in zip(profiles, raw, strict=True):
            norm = max(0.0, min(1.0, (float(r) - self.card.raw_lo) / span))
            out.append({"source_ip": p["source_ip"], "score": round(norm, 3),
                        "anomaly": bool(r >= self.card.threshold), "events": p["events"],
                        "distinct_attacks": p["distinct_attacks"], "burst_rate": p["burst_rate"]})
        out.sort(key=lambda d: -d["score"])
        return out

    def info(self) -> dict:
        base = {"available": self.available, "ready": self.ready,
                "model_dir": self.dir, "pointer": POINTER}
        if self.card:
            base["card"] = asdict(self.card)
        return base
