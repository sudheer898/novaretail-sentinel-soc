"""Train the Isolation Forest sign-in anomaly model and evaluate it on labelled anomalies.

Usage:
    python train.py --data signins.csv --model model.joblib
If --data is omitted, a synthetic dataset is generated on the fly.
"""
from __future__ import annotations

import argparse
import json

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_score, recall_score, f1_score

import features as F

MODEL_VERSION = "if-v1"


def load_data(path: str | None) -> pd.DataFrame:
    if path:
        return pd.read_csv(path)
    import generate_data
    return generate_data.generate()


def train(df: pd.DataFrame, contamination: float = 0.03, seed: int = 42):
    feats = F.build_features(df)
    X = F.feature_matrix(feats)
    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        random_state=seed,
    )
    model.fit(X)
    return model, feats


def evaluate(model: IsolationForest, feats: pd.DataFrame) -> dict:
    X = F.feature_matrix(feats)
    pred = model.predict(X)  # -1 anomaly, 1 normal
    is_anomaly = (pred == -1).astype(int)
    result = {"n": len(feats), "flagged": int(is_anomaly.sum())}
    if "label" in feats.columns:
        y = feats["label"].to_numpy()
        result.update(
            precision=round(float(precision_score(y, is_anomaly, zero_division=0)), 3),
            recall=round(float(recall_score(y, is_anomaly, zero_division=0)), 3),
            f1=round(float(f1_score(y, is_anomaly, zero_division=0)), 3),
            true_anomalies=int(y.sum()),
        )
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=None)
    ap.add_argument("--model", default="model.joblib")
    ap.add_argument("--contamination", type=float, default=0.03)
    args = ap.parse_args()

    df = load_data(args.data)
    model, feats = train(df, contamination=args.contamination)
    metrics = evaluate(model, feats)

    joblib.dump({"model": model, "version": MODEL_VERSION, "features": F.FEATURE_COLUMNS}, args.model)
    print(f"Saved {args.model} (version {MODEL_VERSION})")
    print("Evaluation:", json.dumps(metrics, indent=2))
    with open("metrics.json", "w") as fh:
        json.dump(metrics, fh, indent=2)


if __name__ == "__main__":
    main()
