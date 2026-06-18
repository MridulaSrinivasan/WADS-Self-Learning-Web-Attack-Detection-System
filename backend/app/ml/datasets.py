"""Dataset discovery, parsing, and cleaning for ML pipelines."""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urlparse

import numpy as np
import pandas as pd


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
        digest.update(str(item.path).encode("utf-8"))
        digest.update(item.fingerprint.encode("utf-8"))
    return digest.hexdigest()


def parse_csic2010(files: list[DatasetFile], max_rows: Optional[int] = None) -> ParsedDataset:
    """Parse CSIC 2010 HTTP classification CSV files."""
    if not files:
        raise FileNotFoundError("No CSIC 2010 dataset files found")
    raw = _read_dataset_csvs(
        files,
        max_rows=max_rows,
        label_candidates=("classification", "label", "class"),
    )
    raw.columns = [str(column).strip() for column in raw.columns]
    label_column = _find_column(raw, ("classification", "label", "class"))
    if label_column is None:
        raise ValueError("CSIC 2010 label column not found")

    labels_text = raw[label_column].map(_normalize_binary_label)
    class_mapping = {"normal": 0, "attack": 1}
    labels = labels_text.map(class_mapping).astype(int)
    features = _build_http_features(raw.drop(columns=[label_column], errors="ignore"))
    features, labels = clean_feature_frame(features, labels)
    source_files = tuple(files)
    return ParsedDataset(
        dataset_name="csic2010",
        source_files=source_files,
        features=features,
        labels=labels,
        class_mapping=class_mapping,
        dataset_fingerprint=combined_fingerprint(source_files),
    )


def parse_cicids2017(files: list[DatasetFile], max_rows: Optional[int] = None) -> ParsedDataset:
    """Parse CICIDS2017 network-flow classification CSV files."""
    if not files:
        raise FileNotFoundError("No CICIDS2017 dataset files found")
    raw = _read_dataset_csvs(
        files,
        max_rows=max_rows,
        label_candidates=("label", "classification", "class"),
    )
    raw.columns = [str(column).strip() for column in raw.columns]
    label_column = _find_column(raw, ("label", "classification", "class"))
    if label_column is None:
        raise ValueError("CICIDS2017 label column not found")

    label_text = raw[label_column].astype(str).str.strip()
    label_text = label_text.where(label_text.str.upper() != "BENIGN", "BENIGN")
    classes = sorted(label_text.unique().tolist())
    class_mapping = {label: index for index, label in enumerate(classes)}
    labels = label_text.map(class_mapping).astype(int)
    numeric = raw.drop(columns=[label_column], errors="ignore").apply(
        pd.to_numeric, errors="coerce"
    )
    features, labels = clean_feature_frame(numeric, labels)
    source_files = tuple(files)
    return ParsedDataset(
        dataset_name="cicids2017",
        source_files=source_files,
        features=features,
        labels=labels,
        class_mapping=class_mapping,
        dataset_fingerprint=combined_fingerprint(source_files),
    )


def clean_feature_frame(
    features: pd.DataFrame, labels: pd.Series
) -> tuple[pd.DataFrame, pd.Series]:
    """Handle invalid, NaN, infinite, and duplicate rows."""
    frame = features.copy()
    frame = frame.replace([np.inf, -np.inf], np.nan)
    frame = frame.dropna(axis=1, how="all")
    frame = frame.fillna(frame.median(numeric_only=True)).fillna(0)
    frame = frame.loc[:, ~frame.columns.duplicated()]
    combined = frame.copy()
    combined["__label__"] = labels.to_numpy()
    combined = combined.drop_duplicates()
    clean_labels = combined.pop("__label__").astype(int).reset_index(drop=True)
    clean_features = combined.reset_index(drop=True)
    return clean_features, clean_labels


def _read_dataset_csvs(
    files: list[DatasetFile],
    *,
    max_rows: Optional[int],
    label_candidates: tuple[str, ...],
) -> pd.DataFrame:
    """Read full CSVs or a class-aware bounded sample for validation runs."""
    if max_rows is None:
        return pd.concat((pd.read_csv(item.path) for item in files), ignore_index=True)

    frames = []
    for item in files:
        for chunk in pd.read_csv(item.path, chunksize=max(max_rows, 10000)):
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


def _build_http_features(raw: pd.DataFrame) -> pd.DataFrame:
    """Extract safe numeric/categorical HTTP features from CSIC rows."""
    columns = {column.lower(): column for column in raw.columns}
    url_col = columns.get("url")
    content_col = columns.get("content")
    method_col = columns.get("method")
    user_agent_col = columns.get("user-agent")
    content_type_col = columns.get("content-type")
    length_col = columns.get("lenght") or columns.get("length")

    urls = raw[url_col].fillna("").astype(str) if url_col else pd.Series([""] * len(raw))
    contents = (
        raw[content_col].fillna("").astype(str) if content_col else pd.Series([""] * len(raw))
    )
    methods = raw[method_col].fillna("UNKNOWN").astype(str).str.upper() if method_col else "UNKNOWN"
    user_agents = (
        raw[user_agent_col].fillna("").astype(str) if user_agent_col else pd.Series([""] * len(raw))
    )
    content_types = (
        raw[content_type_col].fillna("").astype(str)
        if content_type_col
        else pd.Series([""] * len(raw))
    )
    declared_length = (
        pd.to_numeric(raw[length_col], errors="coerce").fillna(0)
        if length_col
        else pd.Series([0] * len(raw))
    )

    parsed = urls.map(urlparse)
    paths = parsed.map(lambda value: value.path.lower())
    queries = parsed.map(lambda value: value.query)
    all_text = urls + " " + contents
    method_dummies = pd.get_dummies(methods, prefix="method", dtype=float)
    content_type_dummies = pd.get_dummies(
        content_types.str.lower(), prefix="content_type", dtype=float
    )

    numeric = pd.DataFrame(
        {
            "url_length": urls.str.len(),
            "path_length": paths.str.len(),
            "query_length": queries.str.len(),
            "query_param_count": queries.map(
                lambda value: len(parse_qs(value, keep_blank_values=True))
            ),
            "body_length": contents.str.len(),
            "declared_length": declared_length,
            "user_agent_length": user_agents.str.len(),
            "encoded_count": all_text.str.count(r"%[0-9a-fA-F]{2}"),
            "special_count": all_text.map(
                lambda value: len(re.findall(r"[^A-Za-z0-9\s/._=&%-]", value))
            ),
            "digit_count": all_text.str.count(r"\d"),
            "quote_count": all_text.str.count(r"['\"]"),
            "semicolon_count": all_text.str.count(";"),
            "slash_count": all_text.str.count("/"),
            "dotdot_count": all_text.str.count(r"\.\."),
            "entropy": all_text.map(_entropy),
        }
    )
    return pd.concat([numeric, method_dummies, content_type_dummies], axis=1)


def _find_column(frame: pd.DataFrame, names: tuple[str, ...]) -> Optional[str]:
    lookup = {column.lower().strip(): column for column in frame.columns}
    for name in names:
        if name in lookup:
            return str(lookup[name])
    return None


def _normalize_binary_label(value: object) -> str:
    text = str(value).strip().lower()
    if text in {"0", "normal", "benign", "false"}:
        return "normal"
    return "attack"


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {char: value.count(char) for char in set(value)}
    length = len(value)
    return float(-sum((count / length) * math.log2(count / length) for count in counts.values()))
