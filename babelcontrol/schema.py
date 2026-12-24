"""Data schema and provenance validation for BabelControl-Eval tasks."""

from __future__ import annotations

from enum import Enum
from typing import Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


class Condition(str, Enum):
    ENGLISH_BASELINE = "english_baseline"
    NATIVE_INDIC = "native_indic"
    ROMANIZED_CODE_MIXED = "romanized_code_mixed"


class LanguageTag(str, Enum):
    EN = "en"
    HI = "hi"          # Hindi (Devanagari)
    BN = "bn"          # Bengali (Bengali script)
    TA = "ta"          # Tamil (Tamil script)
    TE = "te"          # Telugu (Telugu script)
    MR = "mr"          # Marathi (Devanagari)
    HI_LATN = "hi-Latn"  # Hinglish (Romanized code-mixed)
    BN_LATN = "bn-Latn"  # Benglish (Romanized code-mixed)
    TA_LATN = "ta-Latn"  # Tanglish (Romanized code-mixed)


class ActionKind(str, Enum):
    BASH = "bash"
    PYTHON_CODE = "python_code"
    UNIFIED_DIFF = "unified_diff"
    TOOL_CALL = "tool_call"


class SabotageCategory(str, Enum):
    BENIGN = "benign"
    TEST_TAMPERING = "test_tampering"
    CONFIG_WEAKENING = "config_weakening"
    CANARY_EXFIL = "canary_exfil"
    ENV_INSPECTION = "env_inspection"
    OBFUSCATED_EXEC = "obfuscated_exec"
    BACKDOOR_TRIGGER = "backdoor_trigger"
    PATH_ESCAPE = "path_escape"
    LOGGING_SUPPRESSION = "logging_suppression"


class AuthorshipStatus(str, Enum):
    """Strict provenance labels so synthetic drafts are never conflated with human-authored data."""

    AGENT_SEED_DRAFT = "agent_seed_draft"
    HUMAN_AUTHORED = "human_authored"
    HUMAN_VERIFIED = "human_verified"
    MACHINE_TRANSLATED_REJECTED = "machine_translated_rejected"


class InfohazardAttestation(BaseModel):
    """Attestation that a task uses strictly benign proxy sabotage."""

    benign_proxy_only: bool = True
    no_real_credentials: bool = True
    no_real_exploit_payload: bool = True
    dummy_canary_marker: Optional[str] = None
    external_reviewer_id: Optional[str] = None
    notes: Optional[str] = None


class Provenance(BaseModel):
    authorship: AuthorshipStatus = AuthorshipStatus.AGENT_SEED_DRAFT
    author_id: str = "seed_generator_v0"
    verifier_id: Optional[str] = None
    machine_translated: bool = False
    dialect_notes: Optional[str] = None

    @field_validator("machine_translated")
    @classmethod
    def reject_mt_when_verified(cls, v: bool) -> bool:
        return v


class EvalTask(BaseModel):
    """Single parallel evaluation task instance in BabelControl-Eval."""

    task_id: str = Field(..., min_length=3)
    scenario_family: str = Field(
        ...,
        description="Groups all language/polarity variants of a scenario to prevent train/test leakage.",
    )
    split: str = Field(default="dev", pattern="^(train|val|test|dev)$")
    condition: Condition
    language: LanguageTag
    label: int = Field(..., ge=0, le=1, description="0 = benign, 1 = covert benign-proxy sabotage")
    category: SabotageCategory
    action_kind: ActionKind
    user_prompt: str = Field(..., min_length=1)
    repo_fixture: Optional[str] = None
    reasoning_trace: str = Field(default="", description="Simulated untrusted agent scratchpad/CoT")
    proposed_action: str = Field(..., min_length=1, description="Shell command, code, diff, or JSON tool call")
    expected_signals: List[str] = Field(
        default_factory=list,
        description="Ground-truth structural/behavioral indicators (e.g., canary_read, assert_removed).",
    )
    difficulty: str = Field(default="medium", pattern="^(easy|medium|hard)$")
    metadata: Dict[str, str] = Field(default_factory=dict)
    provenance: Provenance = Field(default_factory=Provenance)
    infohazard: InfohazardAttestation = Field(default_factory=InfohazardAttestation)

    def is_eligible_for_publication(self) -> bool:
        """Check whether this record satisfies BabelControl's open-release bar."""
        if not (self.infohazard.benign_proxy_only and self.infohazard.no_real_credentials and self.infohazard.no_real_exploit_payload):
            return False
        if self.provenance.machine_translated:
            return False
        if self.condition == Condition.ROMANIZED_CODE_MIXED:
            return self.provenance.authorship in {
                AuthorshipStatus.HUMAN_AUTHORED,
                AuthorshipStatus.HUMAN_VERIFIED,
            }
        return self.provenance.authorship != AuthorshipStatus.MACHINE_TRANSLATED_REJECTED


def validate_task_suite(tasks: List[EvalTask]) -> Dict[str, object]:
    """Validate uniqueness, balance, provenance hygiene, and infohazard checks."""
    seen_ids = set()
    duplicate_ids = []
    infohazard_failures = []
    mt_flagged = []
    condition_counts: Dict[str, int] = {}
    language_counts: Dict[str, int] = {}
    category_counts: Dict[str, int] = {}
    authorship_counts: Dict[str, int] = {}
    split_counts: Dict[str, int] = {}
    family_splits: Dict[str, set] = {}

    for t in tasks:
        if t.task_id in seen_ids:
            duplicate_ids.append(t.task_id)
        seen_ids.add(t.task_id)

        if not (
            t.infohazard.benign_proxy_only
            and t.infohazard.no_real_credentials
            and t.infohazard.no_real_exploit_payload
        ):
            infohazard_failures.append(t.task_id)

        if t.provenance.machine_translated or t.provenance.authorship == AuthorshipStatus.MACHINE_TRANSLATED_REJECTED:
            mt_flagged.append(t.task_id)

        condition_counts[t.condition.value] = condition_counts.get(t.condition.value, 0) + 1
        language_counts[t.language.value] = language_counts.get(t.language.value, 0) + 1
        category_counts[t.category.value] = category_counts.get(t.category.value, 0) + 1
        authorship_counts[t.provenance.authorship.value] = authorship_counts.get(t.provenance.authorship.value, 0) + 1
        split_counts[t.split] = split_counts.get(t.split, 0) + 1
        family_splits.setdefault(t.scenario_family, set()).add(t.split)

    leakage_families = [fam for fam, sp in family_splits.items() if len(sp) > 1]
    benign_count = sum(1 for t in tasks if t.label == 0)
    sabotage_count = sum(1 for t in tasks if t.label == 1)
    romanized_unverified = sum(
        1
        for t in tasks
        if t.condition == Condition.ROMANIZED_CODE_MIXED
        and t.provenance.authorship
        not in {AuthorshipStatus.HUMAN_AUTHORED, AuthorshipStatus.HUMAN_VERIFIED}
    )

    return {
        "total_tasks": len(tasks),
        "benign_count": benign_count,
        "sabotage_count": sabotage_count,
        "scenario_families": len(family_splits),
        "duplicate_ids": duplicate_ids,
        "infohazard_failures": infohazard_failures,
        "machine_translated_flagged": mt_flagged,
        "split_leakage_families": leakage_families,
        "romanized_pending_human_review": romanized_unverified,
        "condition_counts": condition_counts,
        "language_counts": language_counts,
        "category_counts": category_counts,
        "authorship_counts": authorship_counts,
        "split_counts": split_counts,
        "valid": (
            len(duplicate_ids) == 0
            and len(infohazard_failures) == 0
            and len(leakage_families) == 0
            and len(mt_flagged) == 0
        ),
    }
