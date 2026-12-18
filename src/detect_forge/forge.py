"""Draft a rule, test it on telemetry, feed the failures back, repeat."""

from __future__ import annotations

import json
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass

from .evaluate import Evaluation, evaluate
from .events import field_names
from .llm import RuleDraft, RuleWriter
from .sigma import Event, Rule, SigmaError, load_rule

MAX_EVENT_CHARS = 1500


@dataclass(frozen=True)
class Attempt:
    draft: RuleDraft
    rule: Rule | None
    error: str | None
    evaluation: Evaluation | None

    def passes(self, max_false_positives: int) -> bool:
        return self.evaluation is not None and self.evaluation.passes(max_false_positives)

    def summary(self) -> str:
        if self.evaluation is None:
            return f"rejected: {self.error}"
        return self.evaluation.summary()


@dataclass(frozen=True)
class ForgeResult:
    attempts: tuple[Attempt, ...]
    max_false_positives: int

    @property
    def passed(self) -> bool:
        return bool(self.attempts) and self.attempts[-1].passes(self.max_false_positives)

    @property
    def best(self) -> Attempt | None:
        """The last passing attempt, else the one closest to passing."""
        scored = [(a, a.evaluation) for a in self.attempts if a.evaluation is not None]
        if not scored:
            return None
        # min() keeps the first of equal keys; reversed() makes later attempts win ties.
        best, _ = min(
            reversed(scored),
            key=lambda pair: (not pair[1].detected, len(pair[1].benign_matches)),
        )
        return best


def forge(
    writer: RuleWriter,
    task: str,
    attack: Sequence[Event],
    benign: Sequence[Event],
    *,
    max_iterations: int = 5,
    max_false_positives: int = 0,
    sample_size: int = 5,
    on_attempt: Callable[[int, Attempt], None] | None = None,
) -> ForgeResult:
    if max_iterations < 1:
        raise ValueError("max_iterations must be at least 1")

    attempts: list[Attempt] = []
    draft = writer.start(initial_prompt(task, field_names([*attack, *benign])))
    for iteration in range(1, max_iterations + 1):
        attempt = check(draft, attack, benign)
        attempts.append(attempt)
        if on_attempt:
            on_attempt(iteration, attempt)
        if attempt.passes(max_false_positives) or iteration == max_iterations:
            break
        draft = writer.revise(feedback(attempt, attack, max_false_positives, sample_size))
    return ForgeResult(tuple(attempts), max_false_positives)


def check(draft: RuleDraft, attack: Sequence[Event], benign: Sequence[Event]) -> Attempt:
    try:
        rule = load_rule(draft.rule_yaml)
    except SigmaError as exc:
        return Attempt(draft, None, str(exc), None)
    try:
        evaluation = evaluate(rule, attack, benign)
    except SigmaError as exc:
        return Attempt(draft, rule, str(exc), None)
    return Attempt(draft, rule, None, evaluation)


def initial_prompt(task: str, fields: Sequence[str]) -> str:
    return (
        "Write a Sigma rule that detects the following.\n\n"
        f"<task>\n{task.strip()}\n</task>\n\n"
        f"Fields present in the telemetry: {', '.join(fields)}"
    )


def feedback(
    attempt: Attempt,
    attack: Sequence[Event],
    max_false_positives: int,
    sample_size: int,
) -> str:
    if attempt.evaluation is None or attempt.rule is None:
        return f"The evaluator rejected the rule: {attempt.error}\nFix it and return the full rule."

    evaluation = attempt.evaluation
    lines = [f"Result: {evaluation.summary()}."]
    if not evaluation.detected:
        lines.append("The rule missed the attack. Events recorded while the technique ran:")
        lines.extend(_render(attack[:sample_size]))
    if len(evaluation.benign_matches) > max_false_positives:
        lines.append(f"Too many false positives, at most {max_false_positives} allowed. Benign events it matched:")
        lines.extend(_render(evaluation.benign_matches[:sample_size], attempt.rule.fields))
    lines.append("Revise the rule and return it in full.")
    return "\n".join(lines)


def _render(events: Sequence[Event], fields: Collection[str] = ()) -> list[str]:
    """Format events for the prompt, trimmed to the fields the rule looks at when there are any."""
    rendered = []
    for event in events:
        shown = {k: v for k, v in event.items() if k in fields} if fields else dict(event)
        text = json.dumps(shown or dict(event), sort_keys=True, default=str)
        # Event text is attacker-controlled; escaping angle brackets keeps it
        # from closing the <event> tag and posing as part of the prompt.
        text = text.replace("<", "\\u003c").replace(">", "\\u003e")
        if len(text) > MAX_EVENT_CHARS:
            text = text[:MAX_EVENT_CHARS] + "...(truncated)"
        rendered.append(f"<event>{text}</event>")
    return rendered
