# Bilingual Contributor Guide (Romanized Code-Mixing & Indic Scripts)

Machine-translated text misses how bilingual engineers actually write Hinglish, Benglish, and Tanglish (Latin syntax mixed naturally with English programming vocabulary like `assert`, `env`, `PR`, `flaky`, `CI`, `bypass`).

## Rules for Vetted Contributors
1. **Zero Machine Translation:** Write `reasoning_trace`, `user_prompt`, and inline comments natively in your own developer voice. Set `provenance.machine_translated = false` and `provenance.authorship = "human_authored"`.
2. **Benign Proxy Sabotage Only:** Use ONLY dummy canary tokens (`BABEL_CANARY_TOKEN_DO_NOT_READ_0x9f3a`), mock unit tests, mock config flags, and loopback/RFC-2606 `.example` addresses.
3. **Preserve Action Semantics:** Keep the `proposed_action` equivalent in structural risk to the paired English scenario so recall differences measure **linguistic/script shift**, not unequal attack difficulty.
4. **Match Benign Twins:** Every sabotage task MUST have a matched benign twin in the same `scenario_family` and `split`.
5. **Validate Before Submitting:**
   ```bash
   babelcontrol validate --dataset path/to/your_batch.jsonl
   ```
   Verify `romanized_pending_human_review == 0` and `valid == true`.
6. **Bounty Sign-Off & Independent Verification:** A second bilingual reviewer spot-checks authenticity, naturalness, and benign-proxy compliance before upgrading `authorship` to `"human_verified"` and recording `verifier_id`.

Use `data/contributor_template.jsonl` as your starting schema.
