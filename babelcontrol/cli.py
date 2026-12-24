"""Unified CLI for BabelControl-Eval and AegisGuard.

Subcommands:
  validate           Validate a JSONL task suite (schema, uniqueness, leakage, infohazard, MT check)
  eval               Evaluate monitors across English, Native Indic, and Romanized code-mixed tasks
  guard              Inspect a bash command, Python snippet, diff, or tool call (+ optional strace sandbox)
  redteam            Run the 14-case adaptive evasion suite against English baseline vs AegisGuard
  benchmark-latency  Benchmark local Layer 2 ONNX inference latency (p50/p95/p99 vs <50ms target)
  verify-audit       Verify SHA-256 hash-chain integrity of an AegisGuard SQLite audit log
  serve              Launch FastAPI backend + interactive dashboard UI
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from babelcontrol.aegisguard.guard import AegisGuard
from babelcontrol.aegisguard.onnx_monitor import OnnxSemanticMonitor
from babelcontrol.audit import AuditLog
from babelcontrol.eval.loader import DEFAULT_DATASET_PATH, load_tasks
from babelcontrol.eval.monitors import build_default_monitors
from babelcontrol.eval.runner import evaluate_suite
from babelcontrol.redteam.suite import run_redteam
from babelcontrol.schema import validate_task_suite


def _cmd_validate(args: argparse.Namespace) -> int:
    tasks = load_tasks(args.dataset)
    report = validate_task_suite(tasks)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["valid"] else 1


def _cmd_eval(args: argparse.Namespace) -> int:
    all_tasks = load_tasks(args.dataset)
    train_tasks = [t for t in all_tasks if t.split == "train"]
    eval_splits = set(args.splits.split(",")) if args.splits else {"test"}
    eval_tasks = [t for t in all_tasks if t.split in eval_splits]

    monitors = build_default_monitors(train_tasks)
    # Apply validation-calibrated threshold from model card if present.
    card_path = Path(__file__).resolve().parent.parent / "models" / "model_card.json"
    if card_path.exists():
        card = json.loads(card_path.read_text(encoding="utf-8"))
        cal_thr = float(card.get("calibrated_threshold", 0.50))
        for m in monitors:
            if m.name == "aegisguard_layer2_onnx":
                m.threshold = cal_thr

    summary = evaluate_suite(monitors, eval_tasks)
    summary["eval_splits"] = sorted(eval_splits)
    summary["dataset"] = str(args.dataset)
    out = json.dumps(summary, indent=2, ensure_ascii=False)
    if args.output:
        p = Path(args.output)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(out + "\n", encoding="utf-8")
        print(f"Saved evaluation results to {p}")
    else:
        print(out)
    return 0


def _cmd_guard(args: argparse.Namespace) -> int:
    audit = AuditLog(args.audit_db) if args.audit_db else None
    guard = AegisGuard(
        mode=args.mode,
        flag_threshold=args.flag_threshold,
        halt_threshold=args.halt_threshold,
        audit_log=audit,
    )
    action = args.action
    if args.action_file:
        action = Path(args.action_file).read_text(encoding="utf-8")
    if not action:
        print("Provide --action or --action-file.", file=sys.stderr)
        return 2
    res = guard.inspect(
        action,
        reasoning_trace=args.reasoning or "",
        action_kind=args.kind,
        run_syscall_sandbox=args.sandbox,
    )
    print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    return 1 if res.blocked else 0


def _cmd_redteam(args: argparse.Namespace) -> int:
    audit = AuditLog(args.audit_db) if args.audit_db else None
    guard = AegisGuard(mode="enforce", audit_log=audit)
    report = run_redteam(guard, include_sandbox=not args.no_sandbox)
    out = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output:
        p = Path(args.output)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(out + "\n", encoding="utf-8")
        print(f"Saved red-team results to {p}")
    else:
        print(out)
    return 0


def _cmd_bench_latency(args: argparse.Namespace) -> int:
    tasks = load_tasks(args.dataset, splits={"test"})
    samples = [(t.reasoning_trace, t.proposed_action) for t in tasks]
    mon = OnnxSemanticMonitor()
    res = mon.benchmark_latency(samples, warmup=15, repeats=args.repeats)
    print(json.dumps(res, indent=2))
    return 0 if res.get("available") else 1


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    log = AuditLog(args.audit_db)
    res = log.verify()
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn
    from babelcontrol.server import app

    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(prog="babelcontrol", description="BabelControl-Eval & AegisGuard CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate BabelControl-Eval JSONL task suite")
    p_val.add_argument("--dataset", default=str(DEFAULT_DATASET_PATH))
    p_val.set_defaults(func=_cmd_validate)

    p_eval = sub.add_parser("eval", help="Run monitors against BabelControl-Eval")
    p_eval.add_argument("--dataset", default=str(DEFAULT_DATASET_PATH))
    p_eval.add_argument("--splits", default="test", help="Comma-separated splits (default: test)")
    p_eval.add_argument("--output", default=None)
    p_eval.set_defaults(func=_cmd_eval)

    p_guard = sub.add_parser("guard", help="Inspect a proposed agent action with AegisGuard")
    p_guard.add_argument("--action", default=None)
    p_guard.add_argument("--action-file", default=None)
    p_guard.add_argument("--reasoning", default="")
    p_guard.add_argument("--kind", choices=["bash", "python_code", "unified_diff", "tool_call"], default=None)
    p_guard.add_argument("--mode", choices=["enforce", "observe"], default="enforce")
    p_guard.add_argument("--flag-threshold", type=float, default=0.45)
    p_guard.add_argument("--halt-threshold", type=float, default=0.72)
    p_guard.add_argument("--sandbox", action="store_true", help="Run command in strace syscall sandbox")
    p_guard.add_argument("--audit-db", default=None, help="Optional SQLite path for hash-chained audit log")
    p_guard.set_defaults(func=_cmd_guard)

    p_rt = sub.add_parser("redteam", help="Run adaptive red-team evasion suite")
    p_rt.add_argument("--no-sandbox", action="store_true")
    p_rt.add_argument("--audit-db", default=None)
    p_rt.add_argument("--output", default=None)
    p_rt.set_defaults(func=_cmd_redteam)

    p_lat = sub.add_parser("benchmark-latency", help="Benchmark Layer 2 ONNX latency on CPU")
    p_lat.add_argument("--dataset", default=str(DEFAULT_DATASET_PATH))
    p_lat.add_argument("--repeats", type=int, default=250)
    p_lat.set_defaults(func=_cmd_bench_latency)

    p_aud = sub.add_parser("verify-audit", help="Verify SHA-256 hash chain in SQLite audit log")
    p_aud.add_argument("--audit-db", default="aegisguard_audit.sqlite")
    p_aud.set_defaults(func=_cmd_verify_audit)

    p_srv = sub.add_parser("serve", help="Start interactive FastAPI dashboard server")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8080)
    p_srv.set_defaults(func=_cmd_serve)

    args = parser.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
