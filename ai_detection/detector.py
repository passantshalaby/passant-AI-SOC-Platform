"""
Module 2 - AI detection: inference.

The backend calls predict(event) for every incoming event.
It returns the AI prediction in the plan's section 6.2 format (plus a few
extra fields used by the threat-analysis module and the dashboard).

Decision logic:
  * The Random Forest decides which known class the event belongs to.
  * If the Random Forest says "normal" BUT the Isolation Forest says the event
    is unusual, we report "Unknown Anomaly" -> a possible new attack type.
"""

from functools import lru_cache

import pandas as pd
import joblib

from ai_detection.train import MODEL_PATH

DISPLAY_NAMES = {
    "normal": "Normal",
    "brute_force": "Brute Force",
    "port_scan": "Port Scan",
    "malware": "Malware Activity",
    "privilege_escalation": "Privilege Escalation",
    "data_exfiltration": "Data Exfiltration",
    "anomaly": "Unknown Anomaly",
}


@lru_cache(maxsize=1)  # load the model file once, then keep it in memory
def load_bundle():
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            "No trained model found. Run: python -m ai_detection.train")
    return joblib.load(MODEL_PATH)


def predict(event):
    """Classify one normalized event. Returns a prediction dict."""
    bundle = load_bundle()
    features = bundle["features"]
    row = pd.DataFrame(
        [[float(event["features"].get(f, 0)) for f in features]],
        columns=features)

    # Random Forest: probability for every class.
    classifier = bundle["classifier"]
    probabilities = classifier.predict_proba(row)[0]
    best = probabilities.argmax()
    attack_class = classifier.classes_[best]
    confidence = float(probabilities[best])
    model_used = "Random Forest"

    # Isolation Forest: score < 0 means "unusual compared with normal".
    anomaly_score = float(bundle["anomaly_model"].decision_function(row)[0])
    is_anomaly = anomaly_score < 0

    if attack_class == "normal" and is_anomaly:
        attack_class = "anomaly"
        model_used = "Isolation Forest"
        # Simple heuristic: the further below 0, the more confident.
        confidence = min(0.95, 0.5 + abs(anomaly_score) * 2)

    return {
        "event_id": event.get("event_id"),
        "attack_type": DISPLAY_NAMES[attack_class],
        "attack_class": attack_class,
        "is_attack": attack_class != "normal",
        "confidence": round(confidence, 3),
        "model": model_used,
        "anomaly_score": round(anomaly_score, 4),
        "is_anomaly": bool(is_anomaly),
        "probabilities": {
            DISPLAY_NAMES[c]: round(float(p), 3)
            for c, p in zip(classifier.classes_, probabilities)
        },
    }


if __name__ == "__main__":
    # Demo: generate one fresh event per scenario and show the prediction.
    from data_collection.simulator import SCENARIOS, generate_event

    print(f"{'True scenario':<22}{'Predicted':<22}{'Conf.':>6}  Model")
    print("-" * 70)
    for scenario in SCENARIOS:
        p = predict(generate_event(scenario))
        print(f"{scenario:<22}{p['attack_type']:<22}{p['confidence']:>6.2f}  {p['model']}")
