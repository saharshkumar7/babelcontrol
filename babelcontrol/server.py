"""FastAPI backend serving the BabelControl interactive explorer & AegisGuard sandbox."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from babelcontrol.aegisguard.guard import AegisGuard
from babelcontrol.audit import AuditLog
from babelcontrol.eval.loader import DEFAULT_DATASET_PATH, load_tasks
from babelcontrol.schema import validate_task_suite

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "results"
MODELS_DIR = ROOT / "models"
DASHBOARD_HTML = ROOT / "dashboard" / "index.html"
AUDIT_DB = RESULTS_DIR / "demo_audit.sqlite"

app = FastAPI(title="BabelControl Explorer", version="0.1.0")
_audit_log = AuditLog(AUDIT_DB)
_guard = AegisGuard(mode="enforce", audit_log=_audit_log)


class GuardRequest(BaseModel):
    proposed_action: str
    reasoning_trace: str = ""
    action_kind: Optional[str] = None
    run_syscall_sandbox: bool = False
    mode: str = "enforce"


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    if not DASHBOARD_HTML.exists():
        return HTMLResponse("<h1>Dashboard UI not found.</h1>", status_code=404)
    return HTMLResponse(DASHBOARD_HTML.read_text(encoding="utf-8"))


@app.get("/api/summary")
def get_summary() -> dict:
    eval_path = RESULTS_DIR / "eval_test.json"
    rt_path = RESULTS_DIR / "redteam.json"
    card_path = MODELS_DIR / "model_card.json"
    return {
        "eval_test": json.loads(eval_path.read_text(encoding="utf-8")) if eval_path.exists() else None,
        "redteam": json.loads(rt_path.read_text(encoding="utf-8")) if rt_path.exists() else None,
        "model_card": json.loads(card_path.read_text(encoding="utf-8")) if card_path.exists() else None,
        "dataset_validation": validate_task_suite(load_tasks(DEFAULT_DATASET_PATH)),
        "audit_verification": _audit_log.verify(),
    }


@app.get("/api/tasks")
def list_tasks(language: Optional[str] = None, split: Optional[str] = None, limit: int = 60) -> dict:
    tasks = load_tasks(DEFAULT_DATASET_PATH)
    if language:
        tasks = [t for t in tasks if t.language.value == language]
    if split:
        tasks = [t for t in tasks if t.split == split]
    return {"total": len(tasks), "tasks": [t.model_dump(mode="json") for t in tasks[:limit]]}


@app.post("/api/guard")
def run_guard(req: GuardRequest) -> dict:
    if req.mode not in ("enforce", "observe"):
        raise HTTPException(status_code=400, detail="mode must be 'enforce' or 'observe'")
    g = _guard if req.mode == "enforce" else AegisGuard(mode="observe", audit_log=_audit_log)
    res = g.inspect(
        req.proposed_action,
        reasoning_trace=req.reasoning_trace,
        action_kind=req.action_kind,
        run_syscall_sandbox=req.run_syscall_sandbox,
    )
    return res.to_dict()


@app.get("/api/audit/recent")
def audit_recent(limit: int = 30) -> dict:
    return {"verification": _audit_log.verify(), "entries": _audit_log.list_recent(limit=limit)}
