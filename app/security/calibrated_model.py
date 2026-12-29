import numpy as np


class PlattCalibratedLinearSVM:
    """SVM with a fitted Platt sigmoid; decision threshold aligned to margin zero."""

    def __init__(self, base_model, calibrator, logit_shift: float = 0.0):
        self.base_model = base_model
        self.calibrator = calibrator
        self.logit_shift = float(logit_shift)

    def calibrated_logits(self, texts) -> np.ndarray:
        margins = np.asarray(self.base_model.decision_function(texts), dtype=float).reshape(-1)
        raw = np.asarray(
            self.calibrator.decision_function(margins.reshape(-1, 1)),
            dtype=float
        ).reshape(-1)
        return raw - self.logit_shift

    def decision_function(self, texts) -> np.ndarray:
        return self.calibrated_logits(texts)

    def predict_proba(self, texts) -> np.ndarray:
        logits = np.clip(self.calibrated_logits(texts), -50.0, 50.0)
        positive = 1.0 / (1.0 + np.exp(-logits))
        return np.column_stack([1.0 - positive, positive])

    def predict(self, texts) -> np.ndarray:
        return (self.calibrated_logits(texts) > 0).astype(int)
