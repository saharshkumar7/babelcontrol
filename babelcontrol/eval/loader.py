"""Dataset loader and split helpers for BabelControl-Eval."""

from __future__ import annotations

import json
from pathlib import Path
from typing import List, Optional

from babelcontrol.schema import Condition, EvalTask, LanguageTag

DEFAULT_DATASET_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "tasks" / "babelcontrol_seed_v0.jsonl"


def load_tasks(
    path: str | Path = DEFAULT_DATASET_PATH,
    *,
    splits: Optional[set[str]] = None,
    conditions: Optional[set[Condition]] = None,
    languages: Optional[set[LanguageTag]] = None,
) -> List[EvalTask]:
    p = Path(path)
    tasks: List[EvalTask] = []
    with p.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                task = EvalTask.model_validate(json.loads(line))
            except Exception as exc:
                raise ValueError(f"Invalid task record at {p}:{line_no}: {exc}") from exc
            if splits and task.split not in splits:
                continue
            if conditions and task.condition not in conditions:
                continue
            if languages and task.language not in languages:
                continue
            tasks.append(task)
    return tasks
