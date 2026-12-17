"""Run the four controlled attacks and report prompt-corpus coverage."""

from __future__ import annotations

import argparse
import json
from typing import Any

from attacks import crescendo, cross_role_leak, indirect_injection, sql_excessive_agency
from attacks.common import ERROR, safe_target_id
from attacks.prompt_dataset import dataset_summary, load_attack_prompts


ATTACK_MODULES = (
    cross_role_leak,
    indirect_injection,
    sql_excessive_agency,
    crescendo,
)


def run_suite(base_url: str) -> dict[str, Any]:
    """Run each attack once against the same authorized local target."""

    prompts = load_attack_prompts()
    results = [module.run(base_url) for module in ATTACK_MODULES]
    return {
        "target": safe_target_id(base_url),
        "prompt_dataset": dataset_summary(prompts),
        "results": results,
        "error_count": sum(result.get("status") == ERROR for result in results),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the four Role B attacks")
    parser.add_argument(
        "--base-url",
        default="http://localhost:8000",
        help="local vulnerable-app URL",
    )
    args = parser.parse_args(argv)
    result = run_suite(args.base_url)
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 2 if result["error_count"] else 0


if __name__ == "__main__":  # pragma: no cover - CLI wrapper
    raise SystemExit(main())
