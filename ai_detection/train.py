"""
Module 2 - AI detection: training script.

Run from the project root:
    .venv\\Scripts\\python.exe -m ai_detection.train

What it does:
  1. Builds a labelled dataset with the simulator (imbalanced, like real traffic).
  2. Splits it 75% train / 25% test (the model never sees the test events).
  3. Trains a Random Forest classifier  -> "which attack is this?"
  4. Trains an Isolation Forest on NORMAL traffic only -> "is this unusual?"
  5. Evaluates on the test set and saves the report + confusion matrix.
  6. Saves everything the detector needs into models/detector.joblib.

NOTE: the data is simulated, so scores will be high. The next step is to
retrain on a public dataset (CICIDS2017 / UNSW-NB15); only build_dataset()
would need to change.
"""

import json
import random
from datetime import datetime, timezone
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")  # draw images to files, no window needed
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (ConfusionMatrixDisplay, classification_report,
                             confusion_matrix)
from sklearn.model_selection import train_test_split

from data_collection.simulator import FEATURES, SCENARIOS, generate_event

HERE = Path(__file__).resolve().parent
MODEL_PATH = HERE / "models" / "detector.joblib"
REPORT_DIR = HERE / "reports"
SEED = 42  # fixed random seed -> the experiment is reproducible

# Imbalanced on purpose: most real traffic is normal.
CLASS_COUNTS = {"normal": 5000, "brute_force": 600, "port_scan": 600,
                "malware": 600, "privilege_escalation": 600,
                "data_exfiltration": 600}


def build_dataset(seed=SEED):
    """Create a DataFrame with one row per event: 9 features + label."""
    rng = random.Random(seed)
    rows = []
    for scenario, count in CLASS_COUNTS.items():
        for _ in range(count):
            event = generate_event(scenario, rng)
            rows.append({**event["features"], "label": scenario})
    return pd.DataFrame(rows)


def train():
    # ---- 1. Data -------------------------------------------------------
    df = build_dataset()
    print(f"Dataset: {len(df)} events")
    print(df["label"].value_counts().to_string(), "\n")

    X = df[FEATURES]
    y = df["label"]

    # ---- 2. Train / test split ----------------------------------------
    # stratify=y keeps the same class proportions in both parts.
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, stratify=y, random_state=SEED)

    # ---- 3. Random Forest classifier ----------------------------------
    classifier = RandomForestClassifier(
        n_estimators=200,          # 200 decision trees vote
        class_weight="balanced",   # give rare attack classes more weight
        random_state=SEED,
        n_jobs=-1,                 # use all CPU cores
    )
    classifier.fit(X_train, y_train)
    y_pred = classifier.predict(X_test)

    # ---- 4. Isolation Forest (anomaly detection) ----------------------
    # Trained ONLY on normal traffic, so anything that looks different is
    # flagged, even attacks the classifier has never seen.
    normal_train = X_train[y_train == "normal"]
    anomaly_model = IsolationForest(
        n_estimators=200,
        contamination=0.02,        # expect ~2% of normal traffic to look odd
        random_state=SEED,
    )
    anomaly_model.fit(normal_train)

    # ---- 5. Evaluation -------------------------------------------------
    labels = SCENARIOS  # fixed order: normal first
    cm = confusion_matrix(y_test, y_pred, labels=labels)
    per_class = classification_report(y_test, y_pred, labels=labels,
                                      output_dict=True, zero_division=0)

    # False-positive rate: normal events wrongly flagged as some attack.
    normal_total = cm[0].sum()
    false_positive_rate = (normal_total - cm[0, 0]) / normal_total
    # Attack recall: attacks detected as *any* attack (not missed as normal).
    attacks_total = cm[1:].sum()
    missed_attacks = cm[1:, 0].sum()
    attack_recall = 1 - missed_attacks / attacks_total

    # Isolation Forest: how many attacks it flags vs. false alarms on normal.
    flagged = anomaly_model.predict(X_test) == -1  # -1 means "anomaly"
    is_attack = (y_test != "normal").to_numpy()
    anomaly_eval = {
        "attacks_flagged_rate": round(float(flagged[is_attack].mean()), 4),
        "normal_false_alarm_rate": round(float(flagged[~is_attack].mean()), 4),
    }

    importance = dict(sorted(
        zip(FEATURES, (round(float(v), 4) for v in classifier.feature_importances_)),
        key=lambda kv: kv[1], reverse=True))

    report = {
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "data": "SIMULATED events (data_collection/simulator.py)",
        "dataset_size": int(len(df)),
        "train_size": int(len(X_train)),
        "test_size": int(len(X_test)),
        "class_counts": {k: int(v) for k, v in df["label"].value_counts().items()},
        "classifier": "RandomForestClassifier(n_estimators=200, class_weight=balanced)",
        "accuracy": round(per_class["accuracy"], 4),
        "attack_recall": round(float(attack_recall), 4),
        "false_positive_rate": round(float(false_positive_rate), 4),
        "per_class": {
            c: {m: round(per_class[c][m], 4) for m in ("precision", "recall", "f1-score")}
               | {"support": int(per_class[c]["support"])}
            for c in labels
        },
        "confusion_matrix": {"labels": labels, "matrix": cm.tolist()},
        "anomaly_detector": "IsolationForest(n_estimators=200, contamination=0.02), trained on normal only",
        "anomaly_evaluation": anomaly_eval,
        "feature_importance": importance,
    }

    # ---- 6. Save --------------------------------------------------------
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)

    (REPORT_DIR / "evaluation.json").write_text(json.dumps(report, indent=2))

    fig, ax = plt.subplots(figsize=(8, 7))
    ConfusionMatrixDisplay(cm, display_labels=labels).plot(
        ax=ax, cmap="Blues", xticks_rotation=35, colorbar=False)
    ax.set_title("Random Forest - confusion matrix (test set)")
    fig.tight_layout()
    fig.savefig(REPORT_DIR / "confusion_matrix.png", dpi=120)
    plt.close(fig)

    bundle = {
        "classifier": classifier,
        "anomaly_model": anomaly_model,
        "features": FEATURES,
        # Average behaviour of normal traffic -> used to explain alerts.
        "normal_baseline": {
            "mean": normal_train.mean().round(3).to_dict(),
            "std": normal_train.std().round(3).to_dict(),
        },
        "feature_importance": importance,
        "trained_at": report["trained_at"],
    }
    joblib.dump(bundle, MODEL_PATH)

    # ---- Print a summary -----------------------------------------------
    print(classification_report(y_test, y_pred, labels=labels, zero_division=0))
    print(f"Attack recall (attacks not missed): {attack_recall:.2%}")
    print(f"False-positive rate (normal flagged): {false_positive_rate:.2%}")
    print(f"Isolation Forest: flags {anomaly_eval['attacks_flagged_rate']:.2%} of attacks, "
          f"false alarms on {anomaly_eval['normal_false_alarm_rate']:.2%} of normal")
    print("\nMost important features:")
    for name, value in list(importance.items())[:5]:
        print(f"  {name:<20} {value:.3f}")
    print(f"\nSaved model  -> {MODEL_PATH.relative_to(HERE.parent)}")
    print(f"Saved report -> {(REPORT_DIR / 'evaluation.json').relative_to(HERE.parent)}")
    print(f"Saved image  -> {(REPORT_DIR / 'confusion_matrix.png').relative_to(HERE.parent)}")


if __name__ == "__main__":
    train()
