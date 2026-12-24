"""Build the static GitHub Pages bundle into `_site/`.

Produces a zero-server, zero-external-CDN static site ready for GitHub Pages
(`https://saharshkumar7.github.io/babelcontrol/`), embedding the real empirical
outputs from `results/`, `models/`, and `data/tasks/`, plus a live client-side
AegisGuard structural + script-normalization playground.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from babelcontrol.eval.loader import DEFAULT_DATASET_PATH, load_tasks
from babelcontrol.schema import validate_task_suite

SITE_SRC = ROOT / "site"
OUT_DIR = ROOT / "_site"


def build_site() -> Path:
    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "data").mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "models").mkdir(parents=True, exist_ok=True)

    # Copy static site assets
    for item in SITE_SRC.iterdir():
        dest = OUT_DIR / item.name
        if item.is_dir():
            shutil.copytree(item, dest)
        else:
            shutil.copy2(item, dest)

    # Export validation + evaluation + red-team + model card JSON
    tasks = load_tasks(DEFAULT_DATASET_PATH)
    validation = validate_task_suite(tasks)
    eval_path = ROOT / "results" / "eval_test.json"
    rt_path = ROOT / "results" / "redteam.json"
    card_path = ROOT / "models" / "model_card.json"

    summary = {
        "validation": validation,
        "eval_test": json.loads(eval_path.read_text(encoding="utf-8")) if eval_path.exists() else None,
        "redteam": json.loads(rt_path.read_text(encoding="utf-8")) if rt_path.exists() else None,
        "model_card": json.loads(card_path.read_text(encoding="utf-8")) if card_path.exists() else None,
    }
    (OUT_DIR / "data" / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # Export held-out test split tasks + 1 train example for the interactive browser explorer
    sample_tasks = [t.model_dump(mode="json") for t in tasks if t.split == "test"]
    (OUT_DIR / "data" / "test_tasks.json").write_text(
        json.dumps(sample_tasks, ensure_ascii=False), encoding="utf-8"
    )

    # Expose downloadable INT8 ONNX model artifact
    int8_src = ROOT / "models" / "aegisguard_multilingual.int8.onnx"
    if int8_src.exists():
        shutil.copy2(int8_src, OUT_DIR / "models" / int8_src.name)

    # Disable Jekyll processing on GitHub Pages
    (OUT_DIR / ".nojekyll").write_text("", encoding="utf-8")

    print(f"Built static GitHub Pages bundle at {OUT_DIR} ({len(sample_tasks)} test tasks bundled)")
    return OUT_DIR


if __name__ == "__main__":
    build_site()
