"""Train and evaluate a Random Forest pipeline for credit card fraud detection."""

from __future__ import annotations

import argparse
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DATA_PATH = BASE_DIR / "data" / "creditcard.csv"
DEFAULT_MODEL_PATH = BASE_DIR / "model" / "fraud_model.joblib"

FEATURE_COLUMNS = ["Time"] + [f"V{i}" for i in range(1, 29)] + ["Amount"]
TARGET_COLUMN = "Class"


def load_dataset(csv_path: Path) -> pd.DataFrame:
    """Load the credit card dataset and validate its required columns."""
    if not csv_path.exists():
        raise FileNotFoundError(
            f"Dataset not found at '{csv_path}'. "
            "Download creditcard.csv from Kaggle and place it in the data/ folder, "
            "or run 'python train.py --demo' to train a demo model on synthetic data."
        )

    df = pd.read_csv(csv_path)
    required = set(FEATURE_COLUMNS + [TARGET_COLUMN])
    missing = sorted(required - set(df.columns))
    if missing:
        raise ValueError(f"Dataset is missing required columns: {', '.join(missing)}")

    return df


def generate_demo_dataset(n_samples: int = 10000, random_state: int = 42) -> pd.DataFrame:
    """Create a synthetic dataset matching creditcard.csv for local demoing."""
    rng = np.random.default_rng(random_state)
    n_fraud = max(50, int(n_samples * 0.02))
    n_legit = n_samples - n_fraud

    legit_v = rng.normal(0.0, 1.0, size=(n_legit, 28))
    fraud_v = rng.normal(0.0, 1.2, size=(n_fraud, 28))

    # Shift key PCA-like components so fraud transactions form learnable patterns
    fraud_shifts = {0: -3.2, 1: 2.8, 2: -4.1, 3: 3.1, 9: -3.8, 11: -4.2, 13: -5.0, 16: -4.5}
    for idx, shift in fraud_shifts.items():
        fraud_v[:, idx] += shift

    v_features = np.vstack([legit_v, fraud_v])
    time_vals = np.concatenate([
        rng.uniform(0, 172800, size=n_legit),
        rng.uniform(0, 172800, size=n_fraud),
    ])
    amount_vals = np.concatenate([
        rng.exponential(scale=75.0, size=n_legit),
        rng.exponential(scale=260.0, size=n_fraud) + 50.0,
    ])
    labels = np.concatenate([np.zeros(n_legit, dtype=int), np.ones(n_fraud, dtype=int)])

    data = {"Time": np.round(time_vals, 1)}
    for i in range(28):
        data[f"V{i + 1}"] = np.round(v_features[:, i], 4)
    data["Amount"] = np.round(amount_vals, 2)
    data["Class"] = labels

    df = pd.DataFrame(data)
    return df.sample(frac=1.0, random_state=random_state).reset_index(drop=True)


def build_pipeline(random_state: int = 42) -> Pipeline:
    """Build the scaling + Random Forest classification pipeline."""
    return Pipeline([
        ("scaler", StandardScaler()),
        (
            "classifier",
            RandomForestClassifier(
                n_estimators=100,
                class_weight="balanced",
                random_state=random_state,
                n_jobs=-1,
            ),
        ),
    ])


def train_and_evaluate(df: pd.DataFrame, model_path: Path) -> Pipeline:
    """Train the pipeline, print evaluation metrics, and save it to disk."""
    X = df[FEATURE_COLUMNS]
    y = df[TARGET_COLUMN].astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42
    )

    pipeline = build_pipeline()
    pipeline.fit(X_train, y_train)

    y_pred = pipeline.predict(X_test)
    y_prob = pipeline.predict_proba(X_test)[:, 1]
    roc_auc = roc_auc_score(y_test, y_prob)

    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, digits=4))
    print(f"ROC-AUC Score: {roc_auc:.4f}")

    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, model_path)
    print(f"\nSaved model to {model_path}")
    return pipeline


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train the fraud detection model.")
    parser.add_argument(
        "--data",
        type=Path,
        default=DEFAULT_DATA_PATH,
        help="Path to creditcard.csv (default: data/creditcard.csv)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_MODEL_PATH,
        help="Path to save the trained model (default: model/fraud_model.joblib)",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Train on synthetic demo data when creditcard.csv is not yet available.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.demo:
        print("Training on synthetic DEMO data (not real banking transactions).")
        print("Download creditcard.csv from Kaggle and run 'python train.py' for real data.")
        df = generate_demo_dataset()
    else:
        df = load_dataset(args.data)
        print(f"Loaded {len(df):,} transactions from {args.data}")

    train_and_evaluate(df, args.output)


if __name__ == "__main__":
    main()
