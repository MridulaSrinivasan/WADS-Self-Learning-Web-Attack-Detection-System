# Training Datasets

This project keeps model families separate while using one versioned safe feature contract:

- CSIC 2010 trains HTTP request classifiers.
- CICIDS2017 trains network/behavior flow classifiers.
- Isolation Forest models are trained separately where a normal class is available.

CSIC values populate request features; CICIDS values populate the compatible behavioral subset and use safe defaults for unavailable HTTP fields. Raw passwords, cookies, authorization headers, complete bodies, and personal identifiers are never model features.

## Current Raw Files

The current workspace contains:

- `datasets/raw/csic2010.csv`
- `datasets/raw/cicids2017.csv`

The ML discovery code also supports nested layouts such as:

- `datasets/raw/csic2010/*.csv`
- `datasets/raw/cicids2017/*.csv`
- CICIDS filenames containing `WorkingHours` or `ISCX`

## Pipeline Behavior

The retraining command:

1. Discovers actual dataset filenames.
2. Parses labels and normalizes class mappings.
3. Handles invalid values, NaN, infinite values, duplicate columns, and duplicate rows.
4. Maps labels to the canonical WADS attack taxonomy.
5. Splits by source file when multiple source groups exist, otherwise uses a deterministic stratified split.
6. Fits imputation, scaling, and categorical encoding only on training rows inside sklearn pipelines.
7. Trains Random Forest and XGBoost classifiers.
8. Trains Isolation Forest when a suitable normal class is present.
9. Saves artifacts, metrics, feature lists, class mappings, dataset fingerprints, and registry entries.

Metrics are saved only from real dataset rows. If files are missing or invalid, the command reports the exact dataset/files and does not claim a trained model.

## Retraining

Place CSVs at `datasets/raw/csic2010/` and `datasets/raw/cicids2017/`; the legacy flat filenames are also supported. From `backend/`:

```bash
python -m app.ml.cli --raw-dir ../datasets/raw --models-dir ../models validate
python -m app.ml.cli --raw-dir ../datasets/raw --models-dir ../models preprocess --max-rows 5000
python -m app.ml.cli --raw-dir ../datasets/raw --models-dir ../models train
```

For quick validation on real rows without full-dataset benchmarking:

```bash
python -m app.ml.cli --raw-dir ../datasets/raw --models-dir ../models train --max-rows 5000
```

`--max-rows` performs a class-aware bounded sample from real files. Treat those metrics as pipeline validation metrics, not final full-dataset results.

Use `--promote-best` to mark the best F1 candidate active in the local registry after training.

## Final Validation Note

Last validated: 2026-06-19.

The filesystem registry contains an active bounded-sample calibrated CSIC XGBoost model (`20260619180927`). Its measured macro F1 is 0.7978, attack recall is 0.5667, and benign false-positive rate is 0.0185. These are smoke-run metrics, not claims about full-dataset production performance.

Dashboard model metrics should only be treated as real when they come from saved evaluation metadata for an actual trained artifact or from persisted `model_metric` rows created by a real training/promotion flow.
