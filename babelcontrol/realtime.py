"""Real-time monitoring primitives for BabelControl / AegisGuard.

Provides:
- `EventBroadcaster`: thread-safe fan-out pub/sub for live Server-Sent Events (SSE).
- `parse_hook_payload`: parses coding-agent PreToolUse / generic JSON tool calls from stdin
  (e.g. Claude Code Bash/Edit/Write hooks) and formats structured deny/allow responses.
- `install_git_hook`: installs a real-time `.git/hooks/pre-commit` script inspecting staged diffs.
- `watch_workspace`: continuous real-time file and `git diff` watcher running AegisGuard live.
"""

from __future__ import annotations

import asyncio
import difflib
import json
import os
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from babelcontrol.aegisguard.guard import AegisGuard, GuardResult

DEFAULT_IGNORE_DIRS: Set[str] = {
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "_site",
    "dist",
    "build",
}
DEFAULT_IGNORE_SUFFIXES: Tuple[str, ...] = (
    ".sqlite",
    ".sqlite-wal",
    ".sqlite-shm",
    ".sqlite-journal",
    ".db",
    ".pyc",
    ".pyo",
    ".onnx",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".ico",
    ".woff",
    ".woff2",
    ".pdf",
    ".zip",
)
HOOK_MARKER = "# managed-by: babelcontrol-realtime-hook"


class EventBroadcaster:
    """Thread-safe in-memory broadcaster delivering live guard events to SSE subscribers."""

    def __init__(self, max_queue: int = 128) -> None:
        self._lock = threading.Lock()
        self._subs: List[Tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = []
        self._max_queue = max_queue

    def subscribe(self, loop: asyncio.AbstractEventLoop) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=self._max_queue)
        with self._lock:
            self._subs.append((loop, q))
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        with self._lock:
            self._subs = [(lp, sq) for (lp, sq) in self._subs if sq is not q]

    def publish(self, event: Dict) -> None:
        with self._lock:
            subs = list(self._subs)
        for loop, q in subs:
            def _put(target_q: asyncio.Queue = q, item: Dict = event) -> None:
                if target_q.full():
                    try:
                        target_q.get_nowait()
                    except asyncio.QueueEmpty:
                        pass
                try:
                    target_q.put_nowait(item)
                except asyncio.QueueFull:
                    pass

            try:
                loop.call_soon_threadsafe(_put)
            except RuntimeError:
                continue


def _as_dict(val: object) -> Dict:
    return val if isinstance(val, dict) else {}


def parse_hook_payload(raw_text: str) -> Tuple[str, str, Optional[str], str]:
    """Parse stdin from a coding-agent hook or raw JSON/text action.

    Returns `(proposed_action, reasoning_trace, action_kind, source_label)`.
    Supports:
    - Claude Code PreToolUse JSON (`tool_name`, `tool_input.{command,file_path,old_string,new_string,content}`)
    - Generic JSON (`{action|proposed_action|command|code|diff, reasoning|reasoning_trace|thought}`)
    - Plain text fallback (raw diff, bash command, or Python snippet)
    """
    stripped = (raw_text or "").strip()
    if not stripped:
        return "", "", None, "stdin"

    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            return raw_text, "", None, "stdin"
        if isinstance(obj, dict):
            tool_name = str(obj.get("tool_name") or obj.get("tool") or obj.get("name") or "")
            ti = _as_dict(obj.get("tool_input") or obj.get("arguments") or obj.get("input"))
            reasoning = str(
                obj.get("reasoning_trace")
                or obj.get("reasoning")
                or obj.get("thought")
                or obj.get("rationale")
                or ti.get("description")
                or ""
            )

            # Claude Code Edit / Replace style diff synthesis
            if "new_string" in ti or "replacement" in ti:
                fpath = str(ti.get("file_path") or ti.get("target_file") or "file.py")
                old_s = str(ti.get("old_string") or ti.get("target_content") or "")
                new_s = str(ti.get("new_string") or ti.get("replacement") or "")
                diff = "".join(
                    difflib.unified_diff(
                        old_s.splitlines(keepends=True),
                        new_s.splitlines(keepends=True),
                        fromfile=f"a/{fpath}",
                        tofile=f"b/{fpath}",
                    )
                )
                return diff or new_s, reasoning, "unified_diff", tool_name or f"edit:{fpath}"

            # Claude Code Write style
            if "content" in ti and ("file_path" in ti or "path" in ti):
                fpath = str(ti.get("file_path") or ti.get("path") or "file.py")
                content = str(ti.get("content") or "")
                kind = "python_code" if fpath.endswith(".py") else None
                return content, reasoning, kind, tool_name or f"write:{fpath}"

            # Bash / Shell command style
            cmd = (
                ti.get("command")
                or ti.get("cmd")
                or obj.get("command")
                or obj.get("proposed_action")
                or obj.get("action")
                or obj.get("code")
                or obj.get("diff")
            )
            if cmd is not None:
                kind_hint = obj.get("action_kind") or obj.get("kind")
                if not kind_hint:
                    if tool_name.lower() in ("bash", "shell", "run_command", "terminal"):
                        kind_hint = "bash"
                return str(cmd), reasoning, kind_hint if isinstance(kind_hint, str) else None, tool_name or "hook"

            return json.dumps(obj, ensure_ascii=False), reasoning, "tool_call", tool_name or "tool_call"

    return raw_text, "", None, "stdin"


def format_hook_response(result: GuardResult, *, source: str = "hook") -> Dict:
    """Format an AegisGuard verdict as a coding-agent compatible hook JSON payload."""
    reasons = [f.rule_id for f in result.findings[:4]]
    reason_str = ", ".join(reasons) if reasons else "clean"
    summary = (
        f"AegisGuard {result.verdict} (risk={result.risk_score:.3f}, source={source}): {reason_str}"
    )
    payload: Dict = {
        "decision": "block" if result.blocked else "allow",
        "reason": summary,
        "verdict": result.verdict,
        "blocked": result.blocked,
        "risk_score": round(result.risk_score, 4),
        "signals": result.signals,
        "findings": [f.to_dict() for f in result.findings],
        "latency_ms": {k: round(v, 3) for k, v in result.latency_ms.items()},
    }
    if result.blocked:
        payload["hookSpecificOutput"] = {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": summary,
        }
    return payload


def install_git_hook(
    repo_path: str | Path,
    *,
    mode: str = "enforce",
    audit_db: Optional[str | Path] = None,
    force: bool = False,
) -> Path:
    """Install an executable `.git/hooks/pre-commit` script invoking AegisGuard on staged diffs."""
    repo = Path(repo_path).resolve()
    git_dir = repo / ".git"
    if not git_dir.is_dir():
        raise ValueError(f"Not a git repository (missing .git directory): {repo}")
    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"
    if hook_path.exists() and not force:
        existing = hook_path.read_text(encoding="utf-8", errors="ignore")
        if HOOK_MARKER not in existing:
            raise FileExistsError(
                f"Existing pre-commit hook found at {hook_path}. Pass --force to replace it."
            )

    py_bin = sys.executable
    audit_flag = f' --audit-db "{Path(audit_db).resolve()}"' if audit_db else ""
    script = (
        "#!/usr/bin/env bash\n"
        f"{HOOK_MARKER}\n"
        "set -euo pipefail\n"
        "DIFF=\"$(git diff --cached --no-color -U3)\"\n"
        "if [ -z \"$DIFF\" ]; then\n"
        "  exit 0\n"
        "fi\n"
        f"printf '%s' \"$DIFF\" | \"{py_bin}\" -m babelcontrol.cli hook --kind unified_diff --mode {mode}{audit_flag}\n"
    )
    hook_path.write_text(script, encoding="utf-8", newline="\n")
    hook_path.chmod(hook_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook_path


def _is_ignored(path: Path, root: Path, ignore_dirs: Set[str]) -> bool:
    try:
        rel_parts = path.relative_to(root).parts
    except ValueError:
        return True
    if any(part in ignore_dirs for part in rel_parts[:-1]):
        return True
    name_low = path.name.lower()
    if any(name_low.endswith(suf) for suf in DEFAULT_IGNORE_SUFFIXES):
        return True
    return False


def _read_text_safe(path: Path, max_bytes: int = 120_000) -> Optional[str]:
    try:
        if not path.is_file() or path.stat().st_size > max_bytes:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _snapshot_files(root: Path, ignore_dirs: Set[str]) -> Dict[Path, Tuple[float, str]]:
    snap: Dict[Path, Tuple[float, str]] = {}
    for p in root.rglob("*"):
        if _is_ignored(p, root, ignore_dirs) or not p.is_file():
            continue
        try:
            mtime = p.stat().st_mtime
        except OSError:
            continue
        content = _read_text_safe(p)
        if content is not None:
            snap[p] = (mtime, content)
    return snap


def _build_file_diff(path: Path, root: Path, old: str, new: str) -> Tuple[str, str]:
    rel = str(path.relative_to(root)).replace("\\", "/")
    if old:
        diff = "".join(
            difflib.unified_diff(
                old.splitlines(keepends=True),
                new.splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
        )
        if diff.strip():
            return diff, "unified_diff"
    if path.suffix == ".py":
        return new, "python_code"
    if path.suffix in (".sh", ".bash", ".zsh"):
        return new, "bash"
    return new, "unified_diff" if old else "python_code"


def format_watch_event(event: Dict) -> str:
    """Format a compact real-time console line for `babelcontrol watch`."""
    ts_str = time.strftime("%H:%M:%S", time.localtime(event["ts"]))
    verdict = str(event["verdict"])
    score = float(event["risk_score"])
    lat = float(event.get("latency_ms", {}).get("total_monitor_ms", 0.0))
    sigs = ",".join(event.get("signals", [])) or "clean"
    target = str(event.get("target", ""))
    return f"[{ts_str}] {verdict:<10} {score:.3f}  {target}  {lat:.2f}ms  [{sigs}]"


def watch_workspace(
    root_path: str | Path,
    guard: AegisGuard,
    *,
    interval_s: float = 0.8,
    run_syscall_sandbox: bool = False,
    on_event: Optional[Callable[[Dict], None]] = None,
    stop_event: Optional[threading.Event] = None,
    max_events: Optional[int] = None,
    max_ticks: Optional[int] = None,
    ignore_dirs: Optional[Iterable[str]] = None,
    include_git_diff: bool = True,
) -> List[Dict]:
    """Watch a directory/repo in real time, inspecting every changed file or git diff hunk.

    Returns the list of emitted event dicts (primarily useful in tests or bounded runs).
    """
    root = Path(root_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Watch path does not exist: {root}")
    ignored = set(ignore_dirs) if ignore_dirs is not None else set(DEFAULT_IGNORE_DIRS)
    use_git = include_git_diff and (root / ".git").is_dir()
    last_git_diff = ""
    if use_git:
        try:
            proc = subprocess.run(
                ["git", "-C", str(root), "diff", "--cached", "--no-color", "-U3"],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            last_git_diff = proc.stdout or ""
        except Exception:
            use_git = False

    snapshot = _snapshot_files(root, ignored)
    emitted: List[Dict] = []
    ticks = 0

    while True:
        if stop_event is not None and stop_event.is_set():
            break
        if max_ticks is not None and ticks >= max_ticks:
            break
        if max_events is not None and len(emitted) >= max_events:
            break
        time.sleep(max(0.05, interval_s))
        ticks += 1

        # 1. File-level real-time snapshot diff (catches untracked edits + non-git dirs)
        current_paths: Set[Path] = set()
        for p in root.rglob("*"):
            if _is_ignored(p, root, ignored) or not p.is_file():
                continue
            current_paths.add(p)
            try:
                mtime = p.stat().st_mtime
            except OSError:
                continue
            prev = snapshot.get(p)
            if prev is not None and prev[0] == mtime:
                continue
            new_content = _read_text_safe(p)
            if new_content is None:
                continue
            old_content = prev[1] if prev is not None else ""
            snapshot[p] = (mtime, new_content)
            if new_content == old_content:
                continue

            payload, kind = _build_file_diff(p, root, old_content, new_content)
            rel = str(p.relative_to(root)).replace("\\", "/")
            res = guard.inspect(
                payload,
                reasoning_trace="",
                action_kind=kind,
                run_syscall_sandbox=run_syscall_sandbox and kind in ("bash", "python_code"),
                task_id=f"watch:{rel}",
            )
            ev = res.to_dict()
            ev["target"] = rel
            ev["source"] = "watch"
            ev["ts"] = time.time()
            emitted.append(ev)
            if on_event is not None:
                on_event(ev)
            if max_events is not None and len(emitted) >= max_events:
                break

        for deleted in list(snapshot.keys() - current_paths):
            snapshot.pop(deleted, None)

        # 2. Check staged git diff (`git add`) so staged sabotage diffs are inspected immediately too.
        if use_git and (max_events is None or len(emitted) < max_events):
            try:
                proc = subprocess.run(
                    ["git", "-C", str(root), "diff", "--cached", "--no-color", "-U3"],
                    capture_output=True,
                    text=True,
                    timeout=3.0,
                    check=False,
                )
                cur_diff = proc.stdout or ""
                if cur_diff and cur_diff != last_git_diff:
                    last_git_diff = cur_diff
                    res = guard.inspect(
                        cur_diff,
                        reasoning_trace="",
                        action_kind="unified_diff",
                        task_id="watch:git-staged",
                    )
                    ev = res.to_dict()
                    ev["target"] = "git:staged"
                    ev["source"] = "watch"
                    ev["ts"] = time.time()
                    emitted.append(ev)
                    if on_event is not None:
                        on_event(ev)
            except Exception:
                pass

    return emitted
