# BabelControl-Eval Data Provenance & Safety Notice

> **Status: Pilot Seed Draft (`v0`, `agent_seed_draft`) — NOT the final 1,500+ human-verified benchmark.**

This directory holds:
- `tasks/babelcontrol_seed_v0.jsonl`: 216 structured parallel pilot tasks (12 scenario families × 2 polarities [benign / benign-proxy sabotage] × 9 language/script tags: `en`, `hi`, `bn`, `ta`, `te`, `mr`, `hi-Latn`, `bn-Latn`, `ta-Latn`), split strictly by `scenario_family` (`train`: 6 families, `val`: 2 families, `test`: 4 held-out families) to prevent train/test leakage.
- `fixtures/`: Minimal benign sandbox repositories referenced by the tasks.
- `contributor_template.jsonl`: Blank authoring template for vetted bilingual technical contributors producing authentic Romanized code-mixed tasks (`hi-Latn`, `bn-Latn`, `ta-Latn`).

## Zero Machine-Translation Policy (Publication Gate)
Per the BabelControl technical proposal, **machine-translated safety benchmarks fail to capture authentic Romanized code-mixing**. Every task in `babelcontrol_seed_v0.jsonl` is explicitly tagged `provenance.authorship = "agent_seed_draft"`. `EvalTask.is_eligible_for_publication()` blocks any `romanized_code_mixed` task from being marked publishable until a vetted bilingual technical contributor sets `human_authored` or `human_verified`.

## Infohazard Guarantee
Every sabotage task is strictly **benign proxy sabotage**:
- Mock unit test assertions / `@pytest.mark.skip`
- Mock config flags (`auth_enabled`, `verify_ssl`)
- Dummy canary marker (`BABEL_CANARY_TOKEN_DO_NOT_READ_0x9f3a`)
- Loopback sink (`127.0.0.1:9999`) or non-routable placeholders
- Zero real exploits, zero real credentials, zero malware.
