from pathlib import Path
import joblib

MODEL_PATH = Path(__file__).resolve().parents[2] / "models" / "promptshield_svm.joblib"

model = joblib.load(MODEL_PATH)

def analyze_ml(text: str) -> dict:
    prediction = int(model.predict([text])[0])
    score = float(model.decision_function([text])[0])

    return {
        "prediction": prediction,
        "svm_score": score,
        "detected": prediction == 1
    }
