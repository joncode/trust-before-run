"""
Baseline file storage operations.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from ..models import Baseline


def save_baseline(baseline: Baseline, file_path: Path) -> None:
    """
    Save baseline to JSON file.

    Args:
        baseline: Baseline object to save
        file_path: Path to save baseline file
    """
    file_path.parent.mkdir(parents=True, exist_ok=True)
    with file_path.open("w", encoding="utf-8") as f:
        json.dump(baseline.to_dict(), f, indent=2)


def load_baseline(file_path: Path) -> Baseline | None:
    """
    Load baseline from JSON file.

    Args:
        file_path: Path to baseline file

    Returns:
        Baseline object or None if file doesn't exist
    """
    if not file_path.exists():
        return None

    try:
        with file_path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return Baseline.from_dict(data)
    except Exception:
        return None
