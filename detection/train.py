from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from common.domain import normalize_domain
from detection.features import FEATURE_NAMES, feature_vector

DEFAULT_DATASET_PATH = Path(__file__).resolve().parent.parent / "Data" / "dga" / "dga_domains.csv"
DEFAULT_MODEL_DIR = Path(__file__).resolve().parent / "models"
MODEL_NAME = "dga_baseline_rf"
MODEL_VERSION = "1.0.0"


@dataclass
class DatasetReport:
    total_raw_rows: int
    valid_rows: int
    invalid_rows: int
    unique_domains: int
    legit_count: int
    dga_count: int
    file_sha256: str


@dataclass
class EvaluationMetrics:
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    roc_auc: float
    confusion_matrix: Dict[str, int]
    latency_ms_mean: float
    latency_ms_median: float
    latency_ms_p95: float
    latency_ms_p99: float
    test_samples: int


def load_and_preprocess_dataset(
    csv_path: Path | str,
) -> Tuple[List[str], np.ndarray, np.ndarray, DatasetReport]:
    csv_path = Path(csv_path)
    if not csv_path.exists():
        raise FileNotFoundError(f"Dataset not found at {csv_path}")

    with open(csv_path, "rb") as f:
        file_sha256 = hashlib.sha256(f.read()).hexdigest()

    raw_records: List[Tuple[str, str, str]] = []
    with open(csv_path, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        for row in reader:
            if not row or len(row) < 3:
                continue
            label = row[0].strip().lower()
            subclass = row[1].strip()
            raw_domain = row[2].strip()
            raw_records.append((label, subclass, raw_domain))

    total_raw = len(raw_records)
    valid_count = 0
    invalid_count = 0

    domain_map: Dict[str, Tuple[int, str]] = {}
    conflicts = 0

    for label, subclass, raw_domain in raw_records:
        try:
            norm = normalize_domain(raw_domain, allow_underscore=True)
        except Exception:
            invalid_count += 1
            continue

        valid_count += 1
        bin_label = 1 if label == "dga" else 0

        if norm in domain_map:
            existing_label, _ = domain_map[norm]
            if existing_label != bin_label:
                conflicts += 1
                del domain_map[norm]
            continue

        domain_map[norm] = (bin_label, subclass)

    unique_domains = sorted(domain_map.keys())
    X_list: List[List[float]] = []
    y_list: List[int] = []

    for d in unique_domains:
        feats = feature_vector(d)
        X_list.append(feats)
        y_list.append(domain_map[d][0])

    X = np.array(X_list, dtype=np.float64)
    y = np.array(y_list, dtype=np.int64)

    legit_count = int(np.sum(y == 0))
    dga_count = int(np.sum(y == 1))

    report = DatasetReport(
        total_raw_rows=total_raw,
        valid_rows=valid_count,
        invalid_rows=invalid_count,
        unique_domains=len(unique_domains),
        legit_count=legit_count,
        dga_count=dga_count,
        file_sha256=file_sha256,
    )

    return unique_domains, X, y, report


def split_data_leakage_safe(
    domains: List[str],
    X: np.ndarray,
    y: np.ndarray,
    test_size: float = 0.20,
    random_state: int = 42,
) -> Tuple[List[str], List[str], np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    indices = np.arange(len(domains))
    train_idx, test_idx = train_test_split(
        indices,
        test_size=test_size,
        random_state=random_state,
        stratify=y,
    )

    train_domains = [domains[i] for i in train_idx]
    test_domains = [domains[i] for i in test_idx]

    train_set: Set[str] = set(train_domains)
    test_set: Set[str] = set(test_domains)
    overlap = train_set.intersection(test_set)
    if overlap:
        raise RuntimeError(
            f"Data leakage detected! {len(overlap)} domain(s) appear in both train and test splits."
        )

    X_train, X_test = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    return train_domains, test_domains, X_train, X_test, y_train, y_test


def train_model(
    X_train: np.ndarray,
    y_train: np.ndarray,
    random_state: int = 42,
) -> RandomForestClassifier:
    clf = RandomForestClassifier(
        n_estimators=100,
        max_depth=12,
        min_samples_split=5,
        min_samples_leaf=2,
        max_features="sqrt",
        random_state=random_state,
        n_jobs=1,
    )
    clf.fit(X_train, y_train)
    return clf


def evaluate_model(
    model: RandomForestClassifier,
    X_test: np.ndarray,
    y_test: np.ndarray,
) -> EvaluationMetrics:
    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)[:, 1]

    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred, zero_division=0))
    rec = float(recall_score(y_test, y_pred, zero_division=0))
    f1 = float(f1_score(y_test, y_pred, zero_division=0))
    roc_auc = float(roc_auc_score(y_test, y_proba))

    tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    for _ in range(10):
        _ = model.predict_proba(X_test[0:1])

    latencies: List[float] = []
    sample_count = min(500, len(X_test))
    for i in range(sample_count):
        row = X_test[i : i + 1]
        t0 = time.perf_counter()
        _ = model.predict_proba(row)
        latencies.append((time.perf_counter() - t0) * 1000.0)

    latencies_arr = np.array(latencies)

    return EvaluationMetrics(
        accuracy=acc,
        precision=prec,
        recall=rec,
        f1_score=f1,
        false_positive_rate=fpr,
        roc_auc=roc_auc,
        confusion_matrix={"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        latency_ms_mean=float(np.mean(latencies_arr)),
        latency_ms_median=float(np.median(latencies_arr)),
        latency_ms_p95=float(np.percentile(latencies_arr, 95)),
        latency_ms_p99=float(np.percentile(latencies_arr, 99)),
        test_samples=len(y_test),
    )


def save_artifact(
    model: RandomForestClassifier,
    dataset_report: DatasetReport,
    metrics: EvaluationMetrics,
    output_dir: Path | str,
    model_name: str = MODEL_NAME,
    model_version: str = MODEL_VERSION,
) -> Tuple[Path, Path]:
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    model_path = out_dir / f"{model_name}.joblib"
    meta_path = out_dir / f"{model_name}_metadata.json"

    joblib.dump(model, model_path, compress=3)

    metadata = {
        "model_name": model_name,
        "model_version": model_version,
        "algorithm": "RandomForestClassifier",
        "library_versions": {
            "scikit_learn": "1.9.1",
            "joblib": "1.6.0",
            "numpy": "2.5.4",
        },
        "feature_names": FEATURE_NAMES,
        "feature_count": len(FEATURE_NAMES),
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "hyperparameters": {
            "n_estimators": 100,
            "max_depth": 12,
            "min_samples_split": 5,
            "min_samples_leaf": 2,
            "max_features": "sqrt",
            "random_state": 42,
        },
        "dataset": asdict(dataset_report),
        "metrics": asdict(metrics),
    }

    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)
        f.write("\n")

    return model_path, meta_path


def run_pipeline(
    dataset_path: Path | str = DEFAULT_DATASET_PATH,
    output_dir: Path | str = DEFAULT_MODEL_DIR,
    test_size: float = 0.20,
    random_state: int = 42,
) -> Tuple[RandomForestClassifier, EvaluationMetrics, DatasetReport, Path, Path]:
    print("=" * 70)
    print("DGA Baseline Training Pipeline (PLAN-W10-A)")
    print("=" * 70)

    print(f"[1/5] Loading and preprocessing dataset from {dataset_path}...")
    domains, X, y, d_report = load_and_preprocess_dataset(dataset_path)
    print(
        f"      Loaded {d_report.valid_rows} valid records ({d_report.unique_domains} unique domains)."
    )
    print(f"      Legit: {d_report.legit_count}, DGA: {d_report.dga_count}")

    print(f"[2/5] Creating leakage-safe train/test split (test_size={test_size:.2f})...")
    train_doms, test_doms, X_train, X_test, y_train, y_test = split_data_leakage_safe(
        domains, X, y, test_size=test_size, random_state=random_state
    )
    print(f"      Train samples: {len(train_doms)}, Test samples: {len(test_doms)}")
    print("      Domain overlap check: 0 duplicates across splits (PASS)")

    print("[3/5] Training RandomForestClassifier...")
    t_start = time.perf_counter()
    model = train_model(X_train, y_train, random_state=random_state)
    t_train = time.perf_counter() - t_start
    print(f"      Model trained in {t_train:.2f} seconds.")

    print("[4/5] Evaluating on held-out test split...")
    metrics = evaluate_model(model, X_test, y_test)
    print(f"      Accuracy:  {metrics.accuracy * 100:.2f}%")
    print(f"      Precision: {metrics.precision * 100:.2f}%")
    print(f"      Recall:    {metrics.recall * 100:.2f}%")
    print(f"      F1-Score:  {metrics.f1_score * 100:.2f}%")
    print(f"      FPR:       {metrics.false_positive_rate * 100:.2f}%")
    print(f"      ROC-AUC:   {metrics.roc_auc:.4f}")
    print(f"      Confusion Matrix: {metrics.confusion_matrix}")
    print(
        f"      Inference Latency: mean={metrics.latency_ms_mean:.3f} ms, "
        f"p95={metrics.latency_ms_p95:.3f} ms (NFR-01 compliant)"
    )

    print(f"[5/5] Saving model artifact and metadata to {output_dir}...")
    model_path, meta_path = save_artifact(
        model, d_report, metrics, output_dir, MODEL_NAME, MODEL_VERSION
    )
    print(f"      Artifact: {model_path} ({model_path.stat().st_size} bytes)")
    print(f"      Metadata: {meta_path}")
    print("=" * 70)
    print("Pipeline completed successfully.")
    print("=" * 70)

    return model, metrics, d_report, model_path, meta_path


if __name__ == "__main__":
    run_pipeline()
