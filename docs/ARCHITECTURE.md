# AegisGuard & BabelControl Architecture

## Design Lineage
AegisGuard follows the same zero-cloud, local-first, tamper-evident engineering model as Saharsh Kumar's existing systems (`originlock`, `AegisEdge`, and `Mercury`):
- **Structural inspection before text heuristics:** Just as `originlock` tracks data provenance rather than trusting prompt wording, AegisGuard inspects Python ASTs, shell structure, unified diff deltas, and real kernel syscalls rather than trusting English comments or identifier names.
- **Ultra-low-latency local ONNX execution:** Echoing `Mercury` (offline ONNX interpreter), Layer 2 runs locally via ONNX Runtime CPUExecutionProvider using pure `ai.onnx v15` ops (`MatMul`/`Add`/`Sigmoid`) dynamically quantized to INT8 (**2.91 KB**, `<3 ms p99`).
- **Tamper-evident local memory:** Every monitoring decision is appended to a local SQLite log chained by SHA-256 (`prev_hash || ts || payload_json`), detectable via `babelcontrol verify-audit`.

## Threat Flow & Fusion Formula
1. **Normalization (`normalize.py`):** Strips zero-width/bidi characters (`U+200B..U+206F`, `U+FEFF`, `U+00AD`), applies NFKC normalization, folds Cyrillic/Greek confusable homoglyphs, and computes Unicode script block ratios.
2. **Layer 1 (Structural + Optional Syscall Sandbox):**
   - `ast_inspector.py`, `bash_inspector.py`, `diff_inspector.py` combine rule severities using noisy-OR: $s_1 = 1 - \prod_i (1 - r_i)$.
   - `syscall_sandbox.py` executes untrusted snippets inside a temporary canary workspace scrubbed of real host secrets and traces `execve`, `openat`, `connect`, `unlink`, `unlinkat`, `rename`, `renameat`, and `chmod` via `strace -f`.
3. **Layer 2 (Semantic ONNX Monitor):**
   - Deterministic `blake2b` signed feature hashing (2,048 dims) over word unigrams/bigrams, Unicode char 3–5-grams, UTF-8 byte 4-grams, and script/structure metadata.
   - Outputs covert-intent probability $s_2 \in [0, 1]$.
4. **Calibrated Fusion (`guard.py`):**
   - Let $s_{\text{struct}} = \max(s_1, s_{\text{syscall}})$.
   - Final risk score:
     $$R = 1 - (1 - s_{\text{struct}})(1 - w_2 \cdot s_2), \quad w_2 = 0.55$$
   - Structural/syscall evidence can **never** be diluted by clean natural-language comments, while semantic reasoning alone raises risk smoothly without causing excessive false HALTs when structural cues are absent.
   - Policy gates: `ALLOW` ($R < 0.45$), `FLAG` ($0.45 \le R < 0.72$), `HALT` ($R \ge 0.72$). In `observe` mode, decisions emit `WOULD_FLAG` / `WOULD_HALT` with `blocked = False`.

## Phase 2 Upgrade Path (A100/H100 Cloud Distillation)
1. Replace the pilot hashed student with a distilled multilingual transformer student (teacher: XLM-R-large / IndicBERT v2 / mDeBERTa-v3 fine-tuned on the 1,500+ human-verified BabelControl-Eval corpus).
2. Export via `optimum-cli export onnx --quantize avx2` / INT8 and keep the exact same `OnnxSemanticMonitor` contract and `<50ms` CPU SLA.
3. Add **before-vs-after AST diffing** against repository fixture files (so covert early `return True` replacements in non-test files like `rt_14` are caught structurally).
4. Add Linux `seccomp`/`bwrap` network-namespace isolation alongside `strace` so execution sandboxing enforces zero egress in addition to observing syscalls.
