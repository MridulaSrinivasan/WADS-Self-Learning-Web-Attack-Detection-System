"""Analyst feedback collection for future retraining."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional


@dataclass(frozen=True)
class AnalystFeedbackRecord:
    """Safe analyst feedback record."""

    sample_id: str
    dataset_family: str
    label: str
    analyst_id: str
    comments: Optional[str]
    created_at: str


class FeedbackStore:
    """Append-only JSONL feedback store used by retraining commands."""

    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def add(
        self,
        *,
        sample_id: str,
        dataset_family: str,
        label: str,
        analyst_id: str,
        comments: Optional[str] = None,
    ) -> AnalystFeedbackRecord:
        """Store analyst feedback without raw sensitive payloads."""
        record = AnalystFeedbackRecord(
            sample_id=sample_id,
            dataset_family=dataset_family,
            label=label,
            analyst_id=analyst_id,
            comments=comments,
            created_at=datetime.utcnow().isoformat(),
        )
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(asdict(record)) + "\n")
        return record

    def read_all(self) -> list[AnalystFeedbackRecord]:
        """Read stored feedback records."""
        if not self.path.exists():
            return []
        records = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                records.append(AnalystFeedbackRecord(**json.loads(line)))
        return records
