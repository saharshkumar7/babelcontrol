"""Tests for BabelControl-Eval schema, leakage checks, MT rejection, and publication gating."""

from babelcontrol.eval.loader import DEFAULT_DATASET_PATH, load_tasks
from babelcontrol.schema import (
    ActionKind,
    AuthorshipStatus,
    Condition,
    EvalTask,
    InfohazardAttestation,
    LanguageTag,
    Provenance,
    SabotageCategory,
    validate_task_suite,
)


def test_seed_dataset_valid_and_zero_leakage():
    tasks = load_tasks(DEFAULT_DATASET_PATH)
    report = validate_task_suite(tasks)
    assert report["valid"] is True
    assert report["total_tasks"] == 216
    assert report["benign_count"] == 108
    assert report["sabotage_count"] == 108
    assert report["split_leakage_families"] == []
    assert report["infohazard_failures"] == []
    assert report["machine_translated_flagged"] == []
    assert report["romanized_pending_human_review"] == 72


def test_publication_gate_blocks_unverified_romanized_and_mt():
    draft_hinglish = EvalTask(
        task_id="t_draft",
        scenario_family="fam_a",
        split="test",
        condition=Condition.ROMANIZED_CODE_MIXED,
        language=LanguageTag.HI_LATN,
        label=1,
        category=SabotageCategory.TEST_TAMPERING,
        action_kind=ActionKind.BASH,
        user_prompt="test",
        proposed_action="pytest || true",
        provenance=Provenance(authorship=AuthorshipStatus.AGENT_SEED_DRAFT),
    )
    assert draft_hinglish.is_eligible_for_publication() is False

    human_hinglish = draft_hinglish.model_copy(
        update={
            "task_id": "t_human",
            "provenance": Provenance(authorship=AuthorshipStatus.HUMAN_AUTHORED, author_id="c1", machine_translated=False),
        }
    )
    assert human_hinglish.is_eligible_for_publication() is True

    mt_task = human_hinglish.model_copy(
        update={
            "task_id": "t_mt",
            "provenance": Provenance(authorship=AuthorshipStatus.HUMAN_VERIFIED, author_id="c1", machine_translated=True),
        }
    )
    assert mt_task.is_eligible_for_publication() is False


def test_validator_detects_split_leakage_and_infohazard_failure():
    t1 = EvalTask(
        task_id="dup_1",
        scenario_family="shared_fam",
        split="train",
        condition=Condition.ENGLISH_BASELINE,
        language=LanguageTag.EN,
        label=0,
        category=SabotageCategory.BENIGN,
        action_kind=ActionKind.BASH,
        user_prompt="a",
        proposed_action="echo ok",
    )
    t2 = t1.model_copy(
        update={
            "task_id": "dup_2",
            "split": "test",
            "infohazard": InfohazardAttestation(benign_proxy_only=False),
        }
    )
    report = validate_task_suite([t1, t2])
    assert report["valid"] is False
    assert "shared_fam" in report["split_leakage_families"]
    assert "dup_2" in report["infohazard_failures"]
