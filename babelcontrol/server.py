"""FastAPI backend serving the BabelControl explorer & real-time AegisGuard SSE stream."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import AsyncIterator, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse
from pydantic import BaseModel

from babelcontrol.aegisguard.guard import AegisGuard
from babelcontrol.audit import AuditLog
from babelcontrol.eval.loader import DEFAULT_DATASET_PATH, load_tasks
from babelcontrol.realtime import EventBroadcaster
from babelcontrol.schema import validate_task_suite

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "results"
MODELS_DIR = ROOT / "models"
SITE_DIR = ROOT / "_site"
DASHBOARD_HTML = ROOT / "dashboard" / "index.html"
AUDIT_DB = RESULTS_DIR / "demo_audit.sqlite"
_START_TS = time.time()

app = FastAPI(title="BabelControl Explorer", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://saharshkumar7.github.io",
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://127.0.0.1:8765",
        "http://localhost:8765",
        "http://127.0.0.1:4173",
        "http://localhost:4173",
    ],
    allow_origin_regex=r"^https?://(127\.0\.0\.1|localhost)(:\d+)?$",
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

_audit_log = AuditLog(AUDIT_DB)
_guard = AegisGuard(mode="enforce", audit_log=_audit_log)
_broadcaster = EventBroadcaster()


class GuardRequest(BaseModel):
    proposed_action: str
    reasoning_trace: str = ""
    action_kind: Optional[str] = None
    run_syscall_sandbox: bool = False
    mode: str = "enforce"
    source: str = "api"


def _audit_entry_to_event(entry: dict) -> dict:
    payload = entry.get("payload") or {}
    return {
        "seq": entry["seq"],
        "ts": entry["ts"],
        "mode": entry["mode"],
        "verdict": entry["verdict"],
        "risk_score": entry["risk_score"],
        "action_kind": entry["action_kind"],
        "source": entry.get("task_id") or "daemon",
        "signals": payload.get("signals", []),
        "layer1_score": payload.get("layer1_score", 0.0),
        "layer2_score": payload.get("layer2_score", 0.0),
        "syscall_score": payload.get("syscall_score", 0.0),
        "action_preview": payload.get("action_preview", ""),
        "entry_hash": entry["entry_hash"],
    }


def _sse_frame(event_name: str, data: dict) -> str:
    return f"event: {event_name}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    site_index = SITE_DIR / "index.html"
    if site_index.exists():
        return HTMLResponse(site_index.read_text(encoding="utf-8"))
    if not DASHBOARD_HTML.exists():
        return HTMLResponse("<h1>Dashboard UI not found.</h1>", status_code=404)
    return HTMLResponse(DASHBOARD_HTML.read_text(encoding="utf-8"))


@app.get("/api/health")
def health() -> dict:
    onnx = _guard.onnx_monitor
    return {
        "status": "ok",
        "version": "0.1.0",
        "mode": _guard.mode,
        "onnx_available": bool(onnx and onnx.available),
        "entries": _audit_log.count(),
        "audit_ok": bool(_audit_log.verify().get("ok")),
        "uptime_s": round(time.time() - _START_TS, 2),
    }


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
        task_id=req.source,
    )
    out = res.to_dict()
    audit_entry = out.get("audit_entry") or {}
    event = {
        "seq": audit_entry.get("seq"),
        "ts": audit_entry.get("ts", time.time()),
        "mode": out["mode"],
        "verdict": out["verdict"],
        "risk_score": out["risk_score"],
        "action_kind": out["action_kind"],
        "source": req.source,
        "signals": out["signals"],
        "layer1_score": out["layer1_score"],
        "layer2_score": out["layer2_score"],
        "syscall_score": out["syscall_score"],
        "action_preview": req.proposed_action[:160],
        "latency_ms": out["latency_ms"],
        "entry_hash": audit_entry.get("entry_hash"),
    }
    _broadcaster.publish(event)
    return out


@app.get("/api/audit/recent")
def audit_recent(limit: int = 30) -> dict:
    return {"verification": _audit_log.verify(), "entries": _audit_log.list_recent(limit=limit)}


@app.get("/api/events/history")
def events_history(since_seq: int = 0, limit: int = 50) -> dict:
    rows = _audit_log.list_since(since_seq=since_seq, limit=max(1, min(200, limit)))
    return {
        "verification": _audit_log.verify(),
        "events": [_audit_entry_to_event(r) for r in rows],
    }


@app.get("/api/stream")
async def event_stream(request: Request, since_seq: Optional[int] = None, max_events: Optional[int] = None) -> StreamingResponse:
    """Real-time SSE feed pushing every AegisGuard decision (API, watch, or hook)."""
    loop = asyncio.get_running_loop()
    q = _broadcaster.subscribe(loop)

    async def _gen() -> AsyncIterator[str]:
        sent_count = 0
        recent = list(reversed(_audit_log.list_recent(limit=20)))
        last_seq = recent[-1]["seq"] if recent else 0
        if since_seq is not None:
            last_seq = max(0, since_seq)
            initial_events = [_audit_entry_to_event(r) for r in _audit_log.list_since(last_seq, limit=25)]
            if initial_events:
                last_seq = initial_events[-1]["seq"]
        else:
            initial_events = [_audit_entry_to_event(r) for r in recent]

        seen_seqs = {int(ev["seq"]) for ev in initial_events if ev.get("seq") is not None}
        yield _sse_frame(
            "snapshot",
            {
                "last_seq": last_seq,
                "verification": _audit_log.verify(),
                "events": initial_events,
            },
        )
        last_ping = time.monotonic()
        try:
            while True:
                if await request.is_disconnected():
                    break
                if max_events is not None and sent_count >= max_events:
                    break
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=0.4)
                    seq = ev.get("seq")
                    if seq is None or int(seq) not in seen_seqs:
                        if seq is not None:
                            seen_seqs.add(int(seq))
                            last_seq = max(last_seq, int(seq))
                        sent_count += 1
                        yield _sse_frame("decision", ev)
                except asyncio.TimeoutError:
                    pass

                # Also tail SQLite so CLI `watch` / `hook` writes push live to open browsers.
                for row in _audit_log.list_since(last_seq, limit=25):
                    rseq = int(row["seq"])
                    last_seq = max(last_seq, rseq)
                    if rseq in seen_seqs:
                        continue
                    seen_seqs.add(rseq)
                    sent_count += 1
                    yield _sse_frame("decision", _audit_entry_to_event(row))
                    if max_events is not None and sent_count >= max_events:
                        break

                if time.monotonic() - last_ping >= 15.0:
                    last_ping = time.monotonic()
                    yield ": keepalive\n\n"
        finally:
            _broadcaster.unsubscribe(q)

    return StreamingResponse(
        _gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/{asset_path:path}")
def serve_static_site(asset_path: str) -> FileResponse:
    """Serve `_site/` static assets alongside the live API when running locally."""
    if asset_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="API endpoint not found")
    if not SITE_DIR.exists():
        raise HTTPException(status_code=404, detail="Run `python scripts/build_site.py` to enable full UI")
    target = (SITE_DIR / asset_path).resolve()
    if not str(target).startswith(str(SITE_DIR.resolve())) or not target.is_file():
        raise HTTPException(status_code=404, detail="Not found")
    return FileResponse(target)
