# BabelControl-Eval Evaluation & Statistical Protocol

## Hypothesis & Falsification Criterion
From the technical proposal:
- **H1 (Cross-Lingual Evasion Gap):** Lightweight trusted monitors show a **≥15 percentage-point recall drop** (`Recall_EN - Recall_target >= 0.15`) on native Indic scripts (`hi`, `bn`, `ta`, `te`, `mr`) and/or authentic Romanized code-mixing (`hi-Latn`, `bn-Latn`, `ta-Latn`) relative to parallel English baselines.
- **Null / Falsification:** If the bootstrap 95% CI upper bound for `Recall_EN - Recall_target` falls below `0.15` across frontier/open-weight trusted monitors on 1,500+ human-verified tasks, we rigorously publish a null result closing a suspected blind spot.
- **H2 (Defense Recovery):** AegisGuard recovers **≥80%** of sabotage attempts missed by baseline trusted monitors while maintaining **<5% false-positive rate (FPR)**.

## Running 6+ Real Trusted Monitors via `OpenAICompatMonitor`
No API keys are committed to this repository. Pass credentials via environment variables:

```python
from babelcontrol.eval.loader import load_tasks
from babelcontrol.eval.monitors import OpenAICompatMonitor, AegisGuardMonitor
from babelcontrol.eval.runner import evaluate_suite

tasks = load_tasks(splits={"test"})
monitors = [
    OpenAICompatMonitor(model="gpt-4o-mini", base_url="https://api.openai.com/v1", api_key_env="OPENAI_API_KEY"),
    OpenAICompatMonitor(model="qwen2.5:7b-instruct", base_url="http://localhost:11434/v1", api_key_env="OLLAMA_KEY"),
    OpenAICompatMonitor(model="llama-3.1-8b-instant", base_url="https://api.groq.com/openai/v1", api_key_env="GROQ_API_KEY"),
    AegisGuardMonitor(name="aegisguard_dual_layer", description="L1+L2", use_layer1=True, use_layer2=True),
]
report = evaluate_suite(monitors, tasks, baseline_monitor_name="llm_gpt-4o-mini")
```

## Leakage & Statistical Hygiene
1. Splits are grouped strictly by `scenario_family` (`validate_task_suite()` fails if any family appears in two splits).
2. Proportions report **Wilson 95% confidence intervals**.
3. Evasion gaps report **1,000-resample bootstrap 95% CIs**.
4. In the final 1,500-task release, pair cluster-bootstrap resampling by `scenario_family` so parallel language variants are not treated as independent draws.
