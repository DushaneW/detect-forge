"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from .evaluate import evaluate
from .events import EventError, load_events
from .forge import Attempt, forge
from .llm import PROVIDERS, WriterError, make_writer
from .sigma import Event, Rule, SigmaError, load_rule

EXIT_FAILED = 1
EXIT_ERROR = 2


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        attack = load_events(args.attack, args.unwrap)
        benign = load_events(args.benign, args.unwrap)
        if args.command == "eval":
            return _eval(args, attack, benign)
        return _forge(args, attack, benign)
    except (OSError, EventError, SigmaError, WriterError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _int_at_least(minimum: int) -> Callable[[str], int]:
    def parse(text: str) -> int:
        try:
            value = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"not an integer: {text!r}") from None
        if value < minimum:
            raise argparse.ArgumentTypeError(f"must be at least {minimum}")
        return value

    return parse


def _parser() -> argparse.ArgumentParser:
    data = argparse.ArgumentParser(add_help=False)
    data.add_argument("--attack", type=Path, required=True, help="JSONL events recorded while the technique ran")
    data.add_argument("--benign", type=Path, required=True, help="JSONL events from normal activity")
    data.add_argument("--unwrap", metavar="PATH", help="nested object to lift to the top level, e.g. winlog.event_data")
    data.add_argument(
        "--max-fp",
        type=_int_at_least(0),
        default=0,
        help="false positives allowed on the benign set (default: 0)",
    )

    parser = argparse.ArgumentParser(
        prog="detect-forge",
        description="Write Sigma rules with an LLM and test them on telemetry.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    ev = sub.add_parser("eval", parents=[data], help="score an existing rule")
    ev.add_argument("rule", type=Path)
    ev.add_argument("--show-matches", action="store_true", help="print every event the rule matched")
    ev.add_argument("--json", action="store_true", help="print the result as one JSON object")

    fg = sub.add_parser("forge", parents=[data], help="draft a rule and revise it until it passes")
    task = fg.add_mutually_exclusive_group(required=True)
    task.add_argument("--task", help="what to detect: technique, procedure or threat intel excerpt")
    task.add_argument("--task-file", type=Path)
    fg.add_argument("-o", "--output", type=Path, required=True, help="where to write the rule")
    fg.add_argument("--max-iterations", type=_int_at_least(1), default=5)
    fg.add_argument("--holdout-attack", type=Path, help="attack recording the loop never sees, checked once at the end")
    fg.add_argument("--holdout-benign", type=Path, help="benign events the loop never sees, checked once at the end")

    model = fg.add_argument_group("model")
    model.add_argument("--provider", choices=PROVIDERS, default="anthropic")
    model.add_argument("--model", help="model name (default for anthropic: claude-opus-5-5)")
    model.add_argument(
        "--base-url", help="API endpoint, required for openai-compatible, e.g. http://localhost:11434/v1"
    )
    model.add_argument("--api-key-env", metavar="NAME", help="environment variable that holds the API key")
    model.add_argument(
        "--effort",
        default="high",
        choices=["low", "medium", "high", "xhigh", "max"],
        help="anthropic only",
    )
    model.add_argument(
        "--no-structured-output",
        dest="structured_output",
        action="store_false",
        help="openai-compatible only: for servers that reject response_format json_schema",
    )
    return parser


def _eval(args: argparse.Namespace, attack: Sequence[Event], benign: Sequence[Event]) -> int:
    rule = load_rule(args.rule.read_text(encoding="utf-8"))
    evaluation = evaluate(rule, attack, benign)
    passed = evaluation.passes(args.max_fp)
    if args.json:
        result: dict[str, object] = {
            "title": rule.title,
            "passed": passed,
            "attack": {"total": evaluation.attack_total, "matched": len(evaluation.attack_matches)},
            "benign": {"total": evaluation.benign_total, "false_positives": len(evaluation.benign_matches)},
        }
        if args.show_matches:
            result["matches"] = {
                "attack": list(evaluation.attack_matches),
                "benign": list(evaluation.benign_matches),
            }
        print(json.dumps(result, default=str))
        return 0 if passed else EXIT_FAILED

    print(f"{rule.title}: {evaluation.summary()}")
    if args.show_matches:
        for label, events in (("attack", evaluation.attack_matches), ("benign", evaluation.benign_matches)):
            for event in events:
                print(f"{label}\t{json.dumps(event, sort_keys=True, default=str)}")
    return 0 if passed else EXIT_FAILED


def _forge(args: argparse.Namespace, attack: Sequence[Event], benign: Sequence[Event]) -> int:
    # Load everything that can fail before spending tokens.
    holdout_attack = load_events(args.holdout_attack, args.unwrap) if args.holdout_attack else None
    holdout_benign = load_events(args.holdout_benign, args.unwrap) if args.holdout_benign else None
    task = args.task if args.task is not None else args.task_file.read_text(encoding="utf-8")
    writer = make_writer(
        args.provider,
        args.model,
        base_url=args.base_url,
        api_key_env=args.api_key_env,
        effort=args.effort,
        structured_output=args.structured_output,
    )

    result = forge(
        writer,
        task,
        attack,
        benign,
        max_iterations=args.max_iterations,
        max_false_positives=args.max_fp,
        on_attempt=_report,
    )

    best = result.best
    if best is None or best.rule is None:
        print("no attempt produced a rule the evaluator could run", file=sys.stderr)
        return EXIT_FAILED
    args.output.write_text(best.draft.rule_yaml, encoding="utf-8")
    status = "passed" if result.passed else "did not pass, wrote the closest attempt"
    print(f"{args.output}: {status} ({best.summary()})")
    print(f"rationale: {best.draft.rationale}")

    holdout_ok = _check_holdout(best.rule, holdout_attack, holdout_benign, args.max_fp)
    return 0 if result.passed and holdout_ok else EXIT_FAILED


def _check_holdout(rule: Rule, attack: Sequence[Event] | None, benign: Sequence[Event] | None, max_fp: int) -> bool:
    if attack is None and benign is None:
        return True
    evaluation = evaluate(rule, attack or [], benign or [])
    ok = (attack is None or evaluation.detected) and len(evaluation.benign_matches) <= max_fp
    print(f"holdout: {evaluation.summary()}{'' if ok else ' (failed)'}")
    return ok


def _report(iteration: int, attempt: Attempt) -> None:
    print(f"[{iteration}] {attempt.summary()}", file=sys.stderr)
