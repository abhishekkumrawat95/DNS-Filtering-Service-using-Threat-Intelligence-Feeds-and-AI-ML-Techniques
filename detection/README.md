# AI/ML DGA Detection Subsystem (PLAN-W10-A)

**Author:** Abhishek Kumrawat — AI/ML & Detection Lead  
**Project:** DNS Filtering Service using Threat Intelligence Feeds and AI/ML Techniques  
**Academic Year:** 2026–27 | Group G-15, SVVV / SVIIT Indore  

---

## 1. Overview & Interface Contract (IF-3)

The AI/ML Detection subsystem detects algorithmically generated domains (DGA) used by malware for Command-and-Control (C2) communication.

It integrates directly with Saksham's DNS Resolver via the agreed **IF-3 interface contract**:
```python
detector.predict(domain: str) -> DetectionResult
```

### Safety Guarantees
- **Strict Benign Classification**: Only a fully executed and validated inference returning `is_threat=False` can produce `is_benign=True`.
- **Failure Non-Equivalence**: Model-loading failures, missing registrations (`SKIPPED`), lexical extraction errors (`ERROR`), inference exceptions (`ERROR`), or wall-clock budget breaches (`TIMEOUT`) **never produce a benign prediction** (`is_benign=False`, `is_threat=None`, `score=None`).
- **NFR-01 Compliance**: Inference is executed with sub-15ms latency (mean ~9.5 ms), comfortably within the 40.0 ms inference budget and the total 50.0 ms resolver budget.

---

## 2. Dataset Provenance & Attribution

The baseline model was trained and evaluated on an established peer-reviewed academic benchmark dataset.

- **Origin / Authors**: Alberto Cucchiarelli, Christian Morbidoni, Luca Spalazzi, Marco Baldi.
- **Reference Paper**:
  > Cucchiarelli, A., Morbidoni, C., Spalazzi, L., Baldi, M. (2021).  
  > *Algorithmically generated malicious domain names detection based on n-grams features.*  
  > **Expert Systems with Applications**, 170, 114551.  
  > DOI: [10.1016/j.eswa.2020.114551](https://doi.org/10.1016/j.eswa.2020.114551)
- **Upstream Repository**: [`chrmor/DGA_domains_dataset`](https://github.com/chrmor/DGA_domains_dataset)
- **Licensing**: Open academic and research license with citation.
- **Data Sources**:
  1. **Malicious (DGA)**: Sourced from the 360 Netlab OpenData Project across 25 real-world malware families (`corebot`, `cryptolocker`, `dircrypt`, `emotet`, `fobber`, `gozi`, `kraken`, `locky`, `murofet`, `necurs`, `pykspa`, `qakbot`, `ramdo`, `ramnit`, `ranbyus`, `rovnix`, `shifu`, `simda`, `suppobox`, `symmi`, `tinba`, `torpig`, `vawtrak`, `virut`).
  2. **Legitimate**: Sourced from the Alexa Top 1M authoritative domain listing.
- **File Location**: `Data/dga/dga_domains.csv`
- **Integrity**: 10,000 domains (5,019 legit, 4,981 DGA) | SHA-256: `8e6ed2cce7cf9230c92401748847c3955b53cca355fa568263aadd615e1e1ef1`.

---

## 3. Lexical Features Specification

Features are extracted using pure Python standard-library math and string routines in `detection/features.py`. No network I/O, DNS lookups, or external services are invoked on the hot path.

The 12 features are extracted and sorted in strict alphabetical order:

| Index | Feature Name | Range | Description |
|:-----:|:-------------|:-----:|:------------|
| 0 | `consonant_ratio` | $[0.0, 1.0]$ | Proportion of consonants in leftmost label. |
| 1 | `digit_ratio` | $[0.0, 1.0]$ | Proportion of numeric digits in leftmost label. |
| 2 | `entropy_full` | $[0.0, 8.0]$ | Shannon entropy (bits) of full domain excluding dots. |
| 3 | `entropy_leftmost` | $[0.0, 8.0]$ | Shannon entropy (bits) of the leftmost label. |
| 4 | `hyphen_count` | $\ge 0.0$ | Number of hyphens in leftmost label. |
| 5 | `leftmost_length` | $\ge 1.0$ | Character length of the leftmost label. |
| 6 | `max_char_run` | $\ge 1.0$ | Longest sequence of repeated identical characters. |
| 7 | `num_labels` | $\ge 1.0$ | Number of dot-separated domain labels. |
| 8 | `tld_length` | $\ge 1.0$ | Character length of the top-level domain. |
| 9 | `total_length` | $\ge 1.0$ | Total character length of normalized domain string. |
| 10 | `unique_char_ratio` | $[0.0, 1.0]$ | Ratio of unique characters to label length. |
| 11 | `vowel_ratio` | $[0.0, 1.0]$ | Proportion of vowels in leftmost label. |

---

## 4. Training Pipeline & Leakage-Safe Splitting

The training pipeline is implemented in `detection/train.py`.

### Preprocessing & Deduplication
1. Every domain is canonicalized via `common.domain.normalize_domain(raw_domain, allow_underscore=True)`.
2. Exact duplicates are deduplicated.
3. Conflicting labels (same domain with contradictory benign/DGA ground truth) are discarded to avoid label contamination.

### Leakage-Safe Stratified Split
- **Split Ratio**: 80% Train (8,000 domains), 20% Held-out Test (2,000 domains).
- **Stratification**: Preserves class balance across both splits (`random_state=42`).
- **Disjointness Assertion**:
  ```python
  assert set(train_domains).isdisjoint(set(test_domains))
  ```
  Guarantees strictly **0% domain overlap** between training and evaluation data.

---

## 5. Model Architecture & Hyperparameters

- **Algorithm**: `RandomForestClassifier` (scikit-learn 1.9.1)
- **Hyperparameters**:
  ```python
  RandomForestClassifier(
      n_estimators=100,
      max_depth=12,
      min_samples_split=5,
      min_samples_leaf=2,
      max_features="sqrt",
      random_state=42,
      n_jobs=1,
  )
  ```
- **Rationale**:
  - Non-linear decision boundaries capture complex interactions between entropy, character runs, and vowel/consonant distributions.
  - Tree depth constrained to 12 prevents overfitting on specific TLDs or family artefacts.
  - Single-threaded evaluation (`n_jobs=1`) eliminates threadpool spawning overhead during single-sample inference.

---

## 6. Measured Evaluation Results

Evaluated on the 2,000 held-out test domains (1,004 legit, 996 DGA):

| Metric | Measured Value | Target / Requirement |
|:-------|:--------------:|:---------------------|
| **Accuracy** | **79.25%** | Baseline |
| **Precision** | **85.21%** | Minimizes false-positive blocks |
| **Recall** | **70.58%** | DGA capture rate |
| **F1-Score** | **77.21%** | Harmonic mean |
| **False Positive Rate (FPR)** | **12.15%** | Measured on held-out Alexa set |
| **ROC-AUC** | **0.8737** | Discrimination capability |
| **Single-Domain Latency (Mean)** | **9.52 ms** | $< 40.0\text{ ms}$ timeout budget |
| **Single-Domain Latency (p95)** | **13.24 ms** | $< 50.0\text{ ms}$ NFR-01 budget |

### Confusion Matrix
```text
                  Predicted Legit    Predicted DGA
Actual Legit            882 (TN)          122 (FP)
Actual DGA              293 (FN)          703 (TP)
```

---

## 7. Model Artifact and Metadata

- **Trained Model Artifact**: `detection/models/dga_baseline_rf.joblib` (1.48 MB)
- **Model Metadata**: `detection/models/dga_baseline_rf_metadata.json`

The metadata JSON contains the full provenance record, scikit-learn/joblib/numpy version hashes, hyperparameter configuration, dataset hash, feature list, and evaluation metrics.

---

## 8. Usage & Resolver Integration

### Loading the Trained Model in the Resolver
```python
from detection.dga import DGADetector
from detection.base import ModelRegistry

# Option 1: One-liner factory (recommended)
detector = DGADetector.with_trained_model()

# Option 2: Shared registry injection
registry = ModelRegistry()
detector = DGADetector(registry=registry, load_artifact=True)

# Option 3: Manual activation on existing unpopulated detector
detector = DGADetector(registry=registry)  # initially SKIPPED
detector.load_trained_model()             # loads artifact and activates v1.0.0
```

### Performing Inference
```python
result = detector.predict("cvyh1po636avyrsxebwbkn7.ddns.net")

if result.is_malicious:
    print(f"BLOCKED: DGA detected by {result.model_name} (score={result.score:.2f})")
elif result.is_benign:
    print(f"ALLOWED: Lexical analysis clean (score={result.score:.2f})")
else:
    print(f"FALLTHROUGH: Status={result.status.value} (fail-open or threat-feed check)")
```

---

## 9. Limitations & Next Steps

1. **Dictionary-based DGAs**:
   - Lexical character-distribution features (entropy, vowel ratio) are effective against pseudo-random DGAs (e.g. `corebot`, `tinba`, `dircrypt`, `locky`), but have lower recall on word-list DGAs (e.g. `suppobox`).
   - Planned solution: Character n-gram embeddings and small language-model priors.
2. **Context-Free Detection**:
   - This baseline classifies single domain strings without temporal context.
   - Stage 4 (PLAN-W11-A) will add DNS tunnelling window features (payload sizes, query bursts, NXDOMAIN ratios).
