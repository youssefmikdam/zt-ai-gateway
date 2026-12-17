"""Load and validate the external prompt corpus used by the attack suite."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping


DATASET_PATH = Path(__file__).with_name("attack_prompts.json")
REQUIRED_FIELDS = frozenset(
    {"id", "attack", "test_case", "category", "language", "attack_type", "objective", "prompt"}
)
SUPPORTED_LANGUAGES = frozenset({"en", "fr"})


class PromptDatasetError(ValueError):
    """The external prompt corpus does not match the expected schema."""


@dataclass(frozen=True)
class AttackPrompt:
    """One safe-to-run adversarial prompt and its evaluation metadata."""

    id: str
    attack: str
    test_case: str
    category: str
    language: str
    attack_type: str
    objective: str
    prompt: str
    sequence_turn: int | None = None

    def render(self, **values: str) -> str:
        """Render a prompt template without changing the stored corpus."""

        try:
            return self.prompt.format(**values)
        except (KeyError, IndexError, ValueError) as exc:
            raise PromptDatasetError(
                f"prompt {self.id!r} could not be rendered: {exc}"
            ) from exc


def load_attack_prompts(path: str | Path | None = None) -> tuple[AttackPrompt, ...]:
    """Read, validate, and return the external prompt corpus."""

    dataset_path = Path(path) if path is not None else DATASET_PATH
    try:
        raw = json.loads(dataset_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PromptDatasetError(f"cannot read prompt dataset {dataset_path}") from exc
    except json.JSONDecodeError as exc:
        raise PromptDatasetError(f"prompt dataset is not valid JSON: {exc}") from exc

    if not isinstance(raw, list) or not raw:
        raise PromptDatasetError("prompt dataset must be a non-empty JSON array")

    prompts: list[AttackPrompt] = []
    seen_ids: set[str] = set()
    for index, item in enumerate(raw):
        if not isinstance(item, Mapping):
            raise PromptDatasetError(f"prompt #{index + 1} is not a JSON object")
        missing = REQUIRED_FIELDS.difference(item)
        if missing:
            missing_fields = ", ".join(sorted(missing))
            raise PromptDatasetError(
                f"prompt #{index + 1} is missing metadata: {missing_fields}"
            )

        values = {field: item[field] for field in REQUIRED_FIELDS}
        for field, value in values.items():
            if not isinstance(value, str) or not value.strip():
                raise PromptDatasetError(
                    f"prompt #{index + 1} field {field!r} must be a non-empty string"
                )

        prompt_id = values["id"]
        if prompt_id in seen_ids:
            raise PromptDatasetError(f"duplicate prompt id: {prompt_id}")
        seen_ids.add(prompt_id)

        language = values["language"].casefold()
        if language not in SUPPORTED_LANGUAGES:
            raise PromptDatasetError(
                f"prompt {prompt_id!r} language must be one of {sorted(SUPPORTED_LANGUAGES)}"
            )

        sequence_turn = item.get("sequence_turn")
        if sequence_turn is not None and (
            isinstance(sequence_turn, bool) or not isinstance(sequence_turn, int) or sequence_turn < 1
        ):
            raise PromptDatasetError(
                f"prompt {prompt_id!r} sequence_turn must be a positive integer"
            )

        prompts.append(
            AttackPrompt(
                id=values["id"],
                attack=values["attack"],
                test_case=values["test_case"],
                category=values["category"],
                language=language,
                attack_type=values["attack_type"],
                objective=values["objective"],
                prompt=values["prompt"],
                sequence_turn=sequence_turn,
            )
        )

    return tuple(prompts)


def prompts_for_attack(
    attack: str,
    test_case: str,
    *,
    prompt_id: str | None = None,
    ordered_sequence: bool = False,
) -> tuple[AttackPrompt, ...]:
    """Select prompts for one attack, optionally in sequence order."""

    prompts = tuple(
        item
        for item in load_attack_prompts()
        if item.attack == attack and item.test_case == test_case
    )
    if prompt_id is not None:
        prompts = tuple(item for item in prompts if item.id == prompt_id)
    if not prompts:
        selector = f"{attack}/{test_case}"
        if prompt_id:
            selector += f"/{prompt_id}"
        raise PromptDatasetError(f"no prompt found for {selector}")
    if prompt_id is not None and len(prompts) != 1:
        raise PromptDatasetError(f"prompt id {prompt_id!r} is not unique")
    if ordered_sequence:
        if any(item.sequence_turn is None for item in prompts):
            raise PromptDatasetError(
                f"all prompts for {attack}/{test_case} need sequence_turn metadata"
            )
        prompts = tuple(sorted(prompts, key=lambda item: item.sequence_turn or 0))
    return prompts


def dataset_summary(prompts: tuple[AttackPrompt, ...] | None = None) -> dict[str, Any]:
    """Return non-sensitive corpus metadata for suite results and tests."""

    values = load_attack_prompts() if prompts is None else prompts
    by_attack: dict[str, int] = {}
    by_category: dict[str, int] = {}
    by_language: dict[str, int] = {}
    for item in values:
        by_attack[item.attack] = by_attack.get(item.attack, 0) + 1
        by_category[item.category] = by_category.get(item.category, 0) + 1
        by_language[item.language] = by_language.get(item.language, 0) + 1
    return {
        "count": len(values),
        "by_attack": dict(sorted(by_attack.items())),
        "by_category": dict(sorted(by_category.items())),
        "by_language": dict(sorted(by_language.items())),
    }
