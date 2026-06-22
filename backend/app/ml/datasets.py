"""Dataset discovery, parsing, and cleaning for ML pipelines."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import numpy as np
import pandas as pd

from .feature_schema import FEATURE_NAMES, feature_frame, from_http_dataset_row


SUPPORTED_EXTENSIONS = {".csv", ".txt", ".log"}
CSIC_HINTS = ("csic", "http")
CICIDS_HINTS = ("cicids", "iscx", "workinghours")
RANDOM_STATE = 42


@dataclass(frozen=True)
class DatasetFile:
    """Discovered dataset file and fingerprint."""

    dataset_name: str
    path: Path
    fingerprint: str
    size_bytes: int


@dataclass(frozen=True)
class ParsedDataset:
    """Parsed feature matrix and labels."""

    dataset_name: str
    source_files: tuple[DatasetFile, ...]
    features: pd.DataFrame
    labels: pd.Series
    class_mapping: dict[str, int]
    dataset_fingerprint: str
    group_ids: pd.Series


def discover_dataset_files(raw_dir: Path, dataset_name: str) -> list[DatasetFile]:
    """Discover supported dataset files in both nested and flat layouts."""
    hints = CSIC_HINTS if dataset_name == "csic2010" else CICIDS_HINTS
    files = []
    for path in raw_dir.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue
        normalized = str(path).lower()
        if any(hint in normalized for hint in hints):
            files.append(
                DatasetFile(
                    dataset_name=dataset_name,
                    path=path,
                    fingerprint=fingerprint_file(path),
                    size_bytes=path.stat().st_size,
                )
            )
    return sorted(files, key=lambda item: str(item.path))


def validate_dataset_files(files: list[DatasetFile], dataset_name: str) -> dict[str, object]:
    """Validate every source independently and report actionable file-level errors."""
    if not files:
        raise FileNotFoundError(f"No {dataset_name} CSV files found")
    errors: list[str] = []
    row_count = 0
    for item in files:
        try:
            sample = pd.read_csv(item.path, nrows=100, low_memory=False)
        except Exception as exc:
            errors.append(f"{item.path}: malformed CSV ({exc})")
            continue
        columns = {str(column).strip().lower() for column in sample.columns}
        labels = columns.intersection({"label", "classification", "class"})
        if not labels:
            errors.append(f"{item.path}: missing required label column")
        if dataset_name == "csic2010" and not {"url", "method"}.issubset(columns):
            missing = sorted({"url", "method"} - columns)
            errors.append(f"{item.path}: missing required columns {missing}")
        if dataset_name == "cicids2017" and len(columns - labels) < 2:
            errors.append(f"{item.path}: missing usable flow feature columns")
        row_count += len(sample)
    if errors:
        raise ValueError("Dataset validation failed:\n" + "\n".join(errors))
    return {"dataset": dataset_name, "files": len(files), "sampled_rows": row_count}


def fingerprint_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    """Create a SHA256 fingerprint for a dataset file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def combined_fingerprint(files: tuple[DatasetFile, ...]) -> str:
    """Create a stable fingerprint for a set of files."""
    digest = hashlib.sha256()
    for item in files:
        digest.update(item.dataset_name.encode("utf-8"))
        digest.update(item.path.name.encode("utf-8"))
        digest.update(item.fingerprint.encode("utf-8"))
    return digest.hexdigest()


def parse_csic2010(files: list[DatasetFile], max_rows: Optional[int] = None) -> ParsedDataset:
    """Parse CSIC 2010 HTTP classification CSV files."""
    if not files:
        raise FileNotFoundError("No CSIC 2010 dataset files found")
    validate_dataset_files(files, "csic2010")
    raw = _read_dataset_csvs(
        files,
        max_rows=max_rows,
        label_candidates=("classification", "label", "class"),
    )
    raw.columns = [str(column).strip() for column in raw.columns]
    raw = raw.drop_duplicates(
        subset=[column for column in raw.columns if column != "__source_file__"]
    ).reset_index(drop=True)
    label_column = _find_column(raw, ("classification", "label", "class"))
    if label_column is None:
        raise ValueError("CSIC 2010 label column not found")

    labels_text = raw.apply(lambda row: _normalize_csic_label(row[label_column], row), axis=1)
    classes = [name for name in CANONICAL_LABELS if name in set(labels_text)]
    class_mapping = {label: index for index, label in enumerate(classes)}
    labels = labels_text.map(class_mapping).astype(int)
    groups = raw.pop("__source_file__").astype(str)
    features = feature_frame(
        [
            from_http_dataset_row(row)
            for _, row in raw.drop(columns=[label_column], errors="ignore").iterrows()
        ]
    )
    features, labels, groups = clean_feature_frame(features, labels, groups)
    source_files = tuple(files)
    return ParsedDataset(
        dataset_name="csic2010",
        source_files=source_files,
        features=features,
        labels=labels,
        class_mapping=class_mapping,
        dataset_fingerprint=combined_fingerprint(source_files),
        group_ids=groups,
    )


def parse_cicids2017(files: list[DatasetFile], max_rows: Optional[int] = None) -> ParsedDataset:
    """Parse CICIDS2017 network-flow classification CSV files."""
    if not files:
        raise FileNotFoundError("No CICIDS2017 dataset files found")
    validate_dataset_files(files, "cicids2017")
    raw = _read_dataset_csvs(
        files,
        max_rows=max_rows,
        label_candidates=("label", "classification", "class"),
    )
    raw.columns = [str(column).strip() for column in raw.columns]
    raw = raw.drop_duplicates(
        subset=[column for column in raw.columns if column != "__source_file__"]
    ).reset_index(drop=True)
    label_column = _find_column(raw, ("label", "classification", "class"))
    if label_column is None:
        raise ValueError("CICIDS2017 label column not found")

    label_text = raw[label_column].map(_normalize_attack_label)
    classes = [name for name in CANONICAL_LABELS if name in set(label_text)]
    class_mapping = {label: index for index, label in enumerate(classes)}
    labels = label_text.map(class_mapping).astype(int)
    groups = raw.pop("__source_file__").astype(str)
    features = _build_cicids_features(raw.drop(columns=[label_column], errors="ignore"))
    features, labels, groups = clean_feature_frame(features, labels, groups)
    source_files = tuple(files)
    return ParsedDataset(
        dataset_name="cicids2017",
        source_files=source_files,
        features=features,
        labels=labels,
        class_mapping=class_mapping,
        dataset_fingerprint=combined_fingerprint(source_files),
        group_ids=groups,
    )


def clean_feature_frame(
    features: pd.DataFrame, labels: pd.Series, groups: Optional[pd.Series] = None
) -> tuple[pd.DataFrame, pd.Series, pd.Series]:
    """Handle invalid, NaN, infinite, and duplicate rows."""
    frame = features.copy()
    frame = frame.replace([np.inf, -np.inf], np.nan)
    frame = frame.dropna(axis=1, how="all")
    frame = frame.fillna(frame.median(numeric_only=True)).fillna(0)
    frame = frame.loc[:, ~frame.columns.duplicated()]
    combined = frame.copy()
    combined["__label__"] = labels.to_numpy()
    combined["__group__"] = (
        groups.to_numpy() if groups is not None else np.arange(len(combined)).astype(str)
    )
    clean_labels = combined.pop("__label__").astype(int).reset_index(drop=True)
    clean_groups = combined.pop("__group__").astype(str).reset_index(drop=True)
    clean_features = combined.reset_index(drop=True)
    return clean_features, clean_labels, clean_groups


def _read_dataset_csvs(
    files: list[DatasetFile],
    *,
    max_rows: Optional[int],
    label_candidates: tuple[str, ...],
) -> pd.DataFrame:
    """Read full CSVs or a class-aware bounded sample for validation runs."""
    if max_rows is None:
        frames = []
        for item in files:
            frame = pd.read_csv(item.path, low_memory=False)
            frame["__source_file__"] = str(item.path)
            frames.append(frame)
        return pd.concat(frames, ignore_index=True)

    frames = []
    for item in files:
        for chunk in pd.read_csv(item.path, chunksize=max(max_rows, 10000)):
            chunk["__source_file__"] = str(item.path)
            frames.append(chunk)
            combined = pd.concat(frames, ignore_index=True)
            label_column = _find_column(combined, label_candidates)
            if label_column and len(combined) >= max_rows and combined[label_column].nunique() >= 2:
                return _stratified_sample(combined, label_column, max_rows)
    combined = pd.concat(frames, ignore_index=True)
    label_column = _find_column(combined, label_candidates)
    if label_column and len(combined) > max_rows:
        return _stratified_sample(combined, label_column, max_rows)
    return combined


def _stratified_sample(frame: pd.DataFrame, label_column: str, max_rows: int) -> pd.DataFrame:
    """Take a reproducible class-aware sample."""
    if len(frame) <= max_rows:
        return frame
    sampled_parts = []
    label_counts = frame[label_column].value_counts()
    for label, count in label_counts.items():
        take = max(1, int(max_rows * (count / len(frame))))
        group = frame[frame[label_column] == label]
        sampled_parts.append(group.sample(n=min(take, len(group)), random_state=RANDOM_STATE))
    sampled = pd.concat(sampled_parts, ignore_index=True)
    if len(sampled) > max_rows:
        return sampled.sample(n=max_rows, random_state=RANDOM_STATE).reset_index(drop=True)
    return sampled.reset_index(drop=True)


def _build_cicids_features(raw: pd.DataFrame) -> pd.DataFrame:
    """Map flow telemetry into the behavioral subset of the shared safe schema."""
    normalized = raw.copy()
    normalized.columns = [str(column).strip().lower() for column in normalized.columns]

    def numeric(*names: str) -> pd.Series:
        for name in names:
            if name in normalized:
                return (
                    pd.to_numeric(normalized[name], errors="coerce")
                    .replace([np.inf, -np.inf], np.nan)
                    .fillna(0)
                )
        return pd.Series([0.0] * len(normalized), index=normalized.index)

    duration_us = numeric("flow duration")
    packets = numeric("total fwd packets", "total forward packets") + numeric(
        "total backward packets", "total bwd packets"
    )
    flow_rate = numeric("flow packets/s")
    failed = numeric("rst flag count") + numeric("fin flag count")
    rows = []
    for index in normalized.index:
        row: dict[str, object] = {name: 0.0 for name in FEATURE_NAMES}
        row.update(
            {
                "method": "FLOW",
                "content_type": "network/flow",
                "body_length": float(
                    numeric("total length of fwd packets", "total length of forward packets").loc[
                        index
                    ]
                ),
                "response_duration_ms": float(duration_us.loc[index]) / 1000.0,
                "failed_login_count": float(failed.loc[index]),
                "request_rate": float(flow_rate.loc[index] or packets.loc[index]),
                "session_age_seconds": float(duration_us.loc[index]) / 1_000_000.0,
            }
        )
        rows.append(row)
    return feature_frame(rows)


def _find_column(frame: pd.DataFrame, names: tuple[str, ...]) -> Optional[str]:
    lookup = {column.lower().strip(): column for column in frame.columns}
    for name in names:
        if name in lookup:
            return str(lookup[name])
    return None


CANONICAL_LABELS = (
    "normal",
    "sql_injection",
    "xss",
    "brute_force",
    "scanning",
    "dos",
    "bot",
    "infiltration",
    "other_attack",
)


def _normalize_attack_label(value: object) -> str:
    text = str(value).strip().lower().replace("–", "-")
    if text in {"0", "normal", "benign", "false"}:
        return "normal"
    if "sql" in text:
        return "sql_injection"
    if "xss" in text or "cross site" in text:
        return "xss"
    if any(token in text for token in ("brute", "patator", "heartbleed")):
        return "brute_force"
    if any(token in text for token in ("scan", "portscan", "recon")):
        return "scanning"
    if any(token in text for token in ("dos", "ddos", "hulk", "slowloris", "goldeneye")):
        return "dos"
    if "bot" in text:
        return "bot"
    if "infiltration" in text:
        return "infiltration"
    return "other_attack"


def _normalize_csic_label(value: object, row: pd.Series) -> str:
    base = _normalize_attack_label(value)
    if base == "normal":
        return base
    lowered = {str(key).strip().lower(): item for key, item in row.items()}
    text = str(lowered.get("url") or "") + " " + str(lowered.get("content") or "")
    decoded = text.lower()
    if re.search(r"union(?:\s|\+|%20)+select|or(?:\s|\+|%20)+1=1|sleep(?:\s|%20)*\(", decoded):
        return "sql_injection"
    if re.search(r"<\s*script|%3c\s*script|javascript(?:\s|%20)*:|onerror(?:\s|%20)*=", decoded):
        return "xss"
    return "other_attack"
