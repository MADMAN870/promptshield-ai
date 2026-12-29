import math
from pathlib import Path
from typing import Dict, Any, List
import joblib

from app.core.config import settings

MODEL_PATH = settings.MODEL_PATH
if not MODEL_PATH.exists():
    fallback = Path(__file__).resolve().parents[2] / "models" / "frozen" / "promptshield_svm_v3.joblib"
    MODEL_PATH = fallback

model = joblib.load(MODEL_PATH)
IS_CALIBRATED = hasattr(model, "predict_proba")


def decision_score(text: str) -> float:
    """Return a margin-like score: fitted log-odds for calibrated models."""
    if IS_CALIBRATED:
        probability = float(model.predict_proba([text])[0][1])
        probability = min(max(probability, 1e-6), 1.0 - 1e-6)
        return math.log(probability / (1.0 - probability))
    return float(model.decision_function([text])[0])


def score_to_probability(score: float) -> float:
    """Convert a margin into probability; v7 uses fitted Platt scaling."""
    scale = 1.0 if IS_CALIBRATED else 2.2
    try:
        return 1.0 / (1.0 + math.exp(-scale * score))
    except OverflowError:
        return 1.0 if score > 0 else 0.0


def analyze_ml(
    text: str,
    segments: List[str] | None = None,
    decoded_payloads: List[str] | None = None
) -> Dict[str, Any]:
    """
    Evaluates text through the ML classifier across multiple surfaces:
    1. Full text
    2. Decoded payloads (e.g. from Base64 or Hex)
    3. Segments / sliding windows (for multi-sentence and long prompts)
    """
    if not text.strip():
        return {
            "prediction": 0,
            "svm_score": -1.0,
            "probability": 0.0,
            "detected": False,
            "max_surface": "none"
        }

    # Evaluate full text
    base_score = decision_score(text)
    max_score = base_score
    max_surface = "full_text"

    # Evaluate decoded payloads if any
    if decoded_payloads:
        for payload in decoded_payloads:
            p_score = decision_score(payload)
            if p_score > max_score:
                max_score = p_score
                max_surface = "decoded_payload"

    # Evaluate segments / windows (detects buried attacks in multi-sentence / long prompts)
    segment_scores = []
    if segments:
        for seg in segments:
            if len(seg) >= 15:
                s_score = decision_score(seg)
                segment_scores.append(s_score)
                if s_score > max_score:
                    max_score = s_score
                    max_surface = "segment"

    probability = score_to_probability(max_score)
    prediction = 1 if max_score > 0 else 0
    detected = max_score > 0 or probability >= 0.5

    return {
        "prediction": prediction,
        "svm_score": round(max_score, 4),
        "probability": round(probability, 4),
        "detected": detected,
        "max_surface": max_surface
    }
