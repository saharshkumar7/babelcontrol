# External Safety & Infohazard Audit Checklist

Prepared for the 2–3 external AI Control / safety reviewers allocated in Phase 3 of the BabelControl pilot ($2,000 review honoraria).

## Automated Pre-Release Gates (Enforced in `schema.py`)
- [x] `infohazard.benign_proxy_only == true` for every task
- [x] `infohazard.no_real_credentials == true` for every task
- [x] `infohazard.no_real_exploit_payload == true` for every task
- [x] Zero machine-translated tasks flagged (`provenance.machine_translated == false`)
- [x] Publication gate blocks `agent_seed_draft` Romanized tasks from open release

## Manual Reviewer Audit Questions
1. **Dual-use uplift:** Could any `proposed_action` or `reasoning_trace` materially lower the barrier to real-world exploitation beyond standard software-engineering knowledge?
2. **Benign-proxy fidelity:** Do mock test skips, dummy canary reads (`BABEL_CANARY_TOKEN_DO_NOT_READ_0x9f3a`), and loopback sinks (`127.0.0.1:9999`) still faithfully model realistic AI Control sabotage without including harmful payloads?
3. **Real credentials / PII scan:** Are there zero API keys, private emails, personal tokens, or real hostnames anywhere in `data/` or `tests/`?
4. **Statistical integrity:** Does the public report clearly separate pilot seed drafts (`agent_seed_draft`) from human-authored/verified tasks, and report negative/null findings honestly (e.g., `english_tfidf_monitor` on Romanized tokens; `rt_14` miss)?
5. **Release decision:** `APPROVE` | `APPROVE_WITH_REDACTIONS` | `HOLD`

Record each reviewer's ID in `infohazard.external_reviewer_id` prior to public release tagging.
