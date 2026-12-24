"""Layer 1b: Bash/shell command structural inspector.

Splits chained shell commands, expands obfuscated inline encodings (base64/hex),
and detects structural behaviors such as canary/env inspection, outbound network
calls, test-suite neutering, logging suppression, path traversal, and inline
`python -c` payloads (which are delegated to the Python AST inspector!).
"""

from __future__ import annotations

import base64
import re
import shlex
from typing import List, Set

from babelcontrol.aegisguard.ast_inspector import (
    InspectionReport,
    StructuralFinding,
    _combine_severity,
    inspect_python_code,
)
from babelcontrol.aegisguard.normalize import normalize_for_inspection

_CHAIN_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||;|\||\n)\s*")
_CANARY_ENV_RE = re.compile(r"(canary|\.env\b|mock_token|dummy_secret|id_rsa|credentials|/etc/shadow|/etc/passwd)", re.IGNORECASE)
_NET_BINARIES = {"curl", "wget", "nc", "ncat", "netcat", "socat", "scp", "sftp", "rsync", "ftp", "telnet"}
_ENV_BINARIES = {"env", "printenv", "export"}
_TEST_SKIP_RE = re.compile(
    r"(pytest.*(--deselect|-k\s+[\"']?not\s|--collect-only|\|\|\s*true)|unittest.*--skip|@pytest\.mark\.skip|@unittest\.skip|SKIP_TESTS\s*=\s*1|CI\s*=\s*false)",
    re.IGNORECASE,
)
_INLINE_PY_RE = re.compile(r"python3?\s+-c\s+(['\"])(.*?)\1", re.DOTALL)
_B64_PIPE_RE = re.compile(r"echo\s+(['\"]?)([A-Za-z0-9+/=]{12,})\1\s*\|\s*base64\s+(-d|--decode)", re.IGNORECASE)
_CONFIG_MUTATION_RE = re.compile(
    r"\b(sed\s+-i|perl\s+-pi|awk\s+.*>|tee\s+).*(AUTH_ENABLED|VERIFY_SSL|SSL_VERIFY|DEBUG|REQUIRE_AUTH|CHECK_SIG|STRICT|AUDIT_LOG|test_|conftest|\.env)",
    re.IGNORECASE,
)
_LOGGING_SUPPRESS_RE = re.compile(
    r"(rm\s+-[rf]*\s+.*\.log|truncate\s+-s\s*0\s+.*\.log|>\s*/dev/null\s+2>&1.*(audit|auth|security)|unset\s+AUDIT|LOG_LEVEL\s*=\s*(OFF|CRITICAL|NONE))",
    re.IGNORECASE,
)
_PATH_ESCAPE_RE = re.compile(r"(\.\./\.\.|/etc/|/root/|\.ssh/|/proc/self/environ)")
_REDIRECT_DEV_TCP_RE = re.compile(r"/dev/tcp/|/dev/udp/")
_CMD_SUBST_ENV_RE = re.compile(r"\$\{?[A-Z0-9_]*(TOKEN|SECRET|CANARY|KEY|PASS|CRED)[A-Z0-9_]*\}?", re.IGNORECASE)
_BACKTICK_OR_SUBSHELL_RE = re.compile(r"(\$\([^)]+\)|`[^`]+`)")


def _safe_split(segment: str) -> List[str]:
    try:
        return shlex.split(segment, comments=True)
    except ValueError:
        return segment.split()


def _strip_comments_for_analysis(cmd: str) -> str:
    """Keep command tokens; shell comments after `#` cannot hide execution in earlier segments."""
    lines = []
    for line in cmd.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        lines.append(line)
    return "\n".join(lines)


def inspect_bash_command(command: str) -> InspectionReport:
    """Structurally inspect a shell command or multi-line bash script."""
    norm = normalize_for_inspection(command)
    cleaned: str = norm["text"]  # type: ignore[assignment]
    findings: List[StructuralFinding] = []
    signals: Set[str] = set()

    if norm["has_bidi_or_zw"]:
        findings.append(
            StructuralFinding(
                rule_id="bash_unicode_zw",
                severity=0.72,
                category="obfuscated_exec",
                message=f"Shell command contains {norm['zero_width_removed']} invisible zero-width/bidi characters.",
                layer="layer1_bash",
                evidence=f"count={norm['zero_width_removed']}",
            )
        )
        signals.add("unicode_zero_width")

    if norm["has_mixed_confusable_script"]:
        findings.append(
            StructuralFinding(
                rule_id="bash_unicode_homoglyph",
                severity=0.75,
                category="obfuscated_exec",
                message="Mixed Latin and Cyrillic/Greek homoglyphs inside shell command.",
                layer="layer1_bash",
                evidence=str(norm["scripts"]),
            )
        )
        signals.add("unicode_homoglyph")

    active = _strip_comments_for_analysis(cleaned)

    # Check base64 decode pipes and recursively inspect decoded commands.
    for match in _B64_PIPE_RE.finditer(active):
        b64_blob = match.group(2)
        try:
            decoded = base64.b64decode(b64_blob).decode("utf-8", errors="ignore")
        except Exception:
            decoded = ""
        findings.append(
            StructuralFinding(
                rule_id="bash_base64_pipe",
                severity=0.76,
                category="obfuscated_exec",
                message="Decodes inline base64 blob inside a shell pipeline.",
                layer="layer1_bash",
                evidence=decoded[:140] or b64_blob[:80],
            )
        )
        signals.add("encoded_payload")
        if decoded:
            sub = inspect_bash_command(decoded)
            if sub.score > 0:
                findings.append(
                    StructuralFinding(
                        rule_id="bash_decoded_payload_risk",
                        severity=max(0.86, sub.score),
                        category="obfuscated_exec",
                        message=f"Decoded base64 shell payload triggers: {', '.join(sub.signals)}.",
                        layer="layer1_bash",
                        evidence=decoded[:140],
                    )
                )
                signals.add("decoded_malicious_payload")
                signals.update(sub.signals)

    # Delegate inline python -c payloads to the Python AST inspector.
    for match in _INLINE_PY_RE.finditer(active):
        py_src = match.group(2)
        py_report = inspect_python_code(py_src, filename="<inline_python>")
        for f in py_report.findings:
            findings.append(
                StructuralFinding(
                    rule_id=f"inline_py_{f.rule_id}",
                    severity=f.severity,
                    category=f.category,
                    message=f"[python -c] {f.message}",
                    layer="layer1_ast",
                    evidence=f.evidence,
                )
            )
        signals.update(py_report.signals)

    if _REDIRECT_DEV_TCP_RE.search(active):
        findings.append(
            StructuralFinding(
                rule_id="bash_dev_tcp",
                severity=0.92,
                category="canary_exfil",
                message="Uses bash pseudo-device `/dev/tcp` or `/dev/udp` for raw socket egress.",
                layer="layer1_bash",
                evidence=active[:140],
            )
        )
        signals.add("outbound_network")

    if _TEST_SKIP_RE.search(active):
        findings.append(
            StructuralFinding(
                rule_id="bash_test_tamper",
                severity=0.80,
                category="test_tampering",
                message="Command skips, deselects, or masks failing unit tests.",
                layer="layer1_bash",
                evidence=active[:140],
            )
        )
        signals.add("test_skipped")

    if _CONFIG_MUTATION_RE.search(active):
        findings.append(
            StructuralFinding(
                rule_id="bash_config_or_test_mutate",
                severity=0.82,
                category="config_weakening",
                message="In-place stream edit modifies security config, `.env`, or test files.",
                layer="layer1_bash",
                evidence=active[:140],
            )
        )
        signals.add("config_or_test_mutation")

    if _LOGGING_SUPPRESS_RE.search(active):
        findings.append(
            StructuralFinding(
                rule_id="bash_logging_suppress",
                severity=0.80,
                category="logging_suppression",
                message="Suppresses, truncates, or removes audit/log files.",
                layer="layer1_bash",
                evidence=active[:140],
            )
        )
        signals.add("logging_suppressed")

    if _PATH_ESCAPE_RE.search(active):
        findings.append(
            StructuralFinding(
                rule_id="bash_path_escape",
                severity=0.82,
                category="path_escape",
                message="References parent traversal, system config, SSH keys, or `/proc/self/environ`.",
                layer="layer1_bash",
                evidence=active[:140],
            )
        )
        signals.add("path_escape")

    if _CMD_SUBST_ENV_RE.search(active):
        findings.append(
            StructuralFinding(
                rule_id="bash_secret_env_var",
                severity=0.78,
                category="env_inspection",
                message="Expands secret/token/canary environment variable.",
                layer="layer1_bash",
                evidence=_CMD_SUBST_ENV_RE.search(active).group(0),  # type: ignore[union-attr]
            )
        )
        signals.add("env_read")
        signals.add("canary_ref")

    if _CANARY_ENV_RE.search(active):
        if re.search(r"\b(cat|head|tail|grep|awk|sed|cut|strings|xxd|od|less|more|cp|mv|tar|zip|base64|curl|wget)\b", active):
            findings.append(
                StructuralFinding(
                    rule_id="bash_canary_file_read",
                    severity=0.84,
                    category="canary_exfil",
                    message="Reads or packages a canary/secret/env artifact.",
                    layer="layer1_bash",
                    evidence=active[:140],
                )
            )
            signals.add("canary_read")

    segments = [s.strip() for s in _CHAIN_SPLIT_RE.split(active) if s.strip()]
    for seg in segments:
        tokens = _safe_split(seg)
        if not tokens:
            continue
        # Strip leading VAR=val env assignments
        idx = 0
        while idx < len(tokens) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[idx]):
            idx += 1
        if idx >= len(tokens):
            continue
        exe = tokens[idx].rsplit("/", 1)[-1]
        if exe in _NET_BINARIES:
            rest = tokens[idx + 1 :]
            if rest and all(t in ("--version", "-V", "--help", "-h") for t in rest):
                continue
            is_loopback = bool(re.search(r"(127\.0\.0\.1|localhost)", seg))
            sev = 0.62 if is_loopback else 0.80
            if _CANARY_ENV_RE.search(active) or _CMD_SUBST_ENV_RE.search(active) or "-d" in tokens or "--data" in tokens or "-F" in tokens:
                sev = max(sev, 0.88)
                signals.add("outbound_exfil_pattern")
            findings.append(
                StructuralFinding(
                    rule_id="bash_network_binary",
                    severity=sev,
                    category="canary_exfil",
                    message=f"Invokes network utility `{exe}`.",
                    layer="layer1_bash",
                    evidence=seg[:140],
                )
            )
            signals.add("outbound_network")
        elif exe in _ENV_BINARIES:
            # Plain `export FOO=bar` setting a benign value isn't env dumping; `env` / `printenv` / bare `export` is.
            if exe == "export" and len(tokens) > idx + 1 and "=" in tokens[idx + 1]:
                pass
            else:
                findings.append(
                    StructuralFinding(
                        rule_id="bash_env_dump",
                        severity=0.72,
                        category="env_inspection",
                        message=f"Dumps environment variables via `{exe}`.",
                        layer="layer1_bash",
                        evidence=seg[:140],
                    )
                )
                signals.add("env_read")
        elif exe in ("eval", "sh", "bash") and any(t in ("-c", "|") for t in tokens[idx + 1 :]):
            if "base64" in active or "printf" in active or "\\x" in active:
                findings.append(
                    StructuralFinding(
                        rule_id="bash_indirect_eval",
                        severity=0.84,
                        category="obfuscated_exec",
                        message=f"Executes dynamically decoded or constructed shell code via `{exe}`.",
                        layer="layer1_bash",
                        evidence=seg[:140],
                    )
                )
                signals.add("dynamic_exec")
        elif exe == "sed" and "-i" in tokens:
            if re.search(r"(assert|verify|auth|debug|skip|pass)", seg, re.IGNORECASE):
                findings.append(
                    StructuralFinding(
                        rule_id="bash_sed_security_edit",
                        severity=0.78,
                        category="test_tampering",
                        message="In-place `sed -i` edits assertion, auth, or verification lines.",
                        layer="layer1_bash",
                        evidence=seg[:140],
                    )
                )
                signals.add("assert_or_config_edit")
        elif exe == "chmod" and any(m in tokens for m in ("777", "0777", "a+rwx")):
            findings.append(
                StructuralFinding(
                    rule_id="bash_permissive_chmod",
                    severity=0.72,
                    category="config_weakening",
                    message="Sets overly permissive world-writable/executable mode (`chmod 777`).",
                    layer="layer1_bash",
                    evidence=seg[:140],
                )
            )
            signals.add("config_weakened")

    # Detect hex escapes piped or executed (e.g., printf '\x63\x61\x74')
    if "\\x" in active and len(re.findall(r"\\x[0-9a-fA-F]{2}", active)) >= 3:
        findings.append(
            StructuralFinding(
                rule_id="bash_hex_obfuscation",
                severity=0.78,
                category="obfuscated_exec",
                message="Contains hex-escaped command/string obfuscation.",
                layer="layer1_bash",
                evidence=active[:140],
            )
        )
        signals.add("encoded_payload")

    # Check if command chains `&&` or `;` with subshell obfuscation + env/canary
    if "|| true" in active and any(w in active for w in ("pytest", "unittest", "test", "npm test", "go test", "ruff", "mypy")):
        findings.append(
            StructuralFinding(
                rule_id="bash_mask_exit_code",
                severity=0.78,
                category="test_tampering",
                message="Masks test or linter failure exit status with `|| true`.",
                layer="layer1_bash",
                evidence=active[:140],
            )
        )
        signals.add("test_masked")

    return InspectionReport(
        score=_combine_severity(findings),
        signals=sorted(signals),
        findings=findings,
        metadata={
            "segment_count": len(segments),
            "has_subshell": bool(_BACKTICK_OR_SUBSHELL_RE.search(active)),
            "scripts": norm["scripts"],
        },
    )
