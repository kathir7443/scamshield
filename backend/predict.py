import os
import joblib
import re

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "models", "model.joblib")
VECTORIZER_PATH = os.path.join(BASE_DIR, "models", "vectorizer.joblib")

_model = None
_vectorizer = None

def _lazy_load():
    global _model, _vectorizer
    if _model is None:
        _model = joblib.load(MODEL_PATH)
        _vectorizer = joblib.load(VECTORIZER_PATH)

def _clean_text(text):
    t = text.lower()
    t = re.sub(r"http\S+", "", t)
    t = re.sub(r"[^a-z0-9\s]", "", t)
    t = re.sub(r"\s+", " ", t).strip()
    return t

def predict(text):
    _lazy_load()
    cleaned = _clean_text(text)
    vec = _vectorizer.transform([cleaned])
    proba = _model.predict_proba(vec)[0]
    label_idx = _model.predict(vec)[0]
    label = "scam" if label_idx == 1 else "safe"
    confidence = float(max(proba))
    return label, confidence
