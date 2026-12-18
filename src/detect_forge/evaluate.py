"""Score a rule against attack and benign telemetry."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from .sigma import Event, Rule


@dataclass(frozen=True)
class Evaluation:
    attack_total: int
    attack_matches: tuple[Event, ...]
    benign_total: int
    benign_matches: tuple[Event, ...]

    @property
    def detected(self) -> bool:
        return bool(self.attack_matches)

    def passes(self, max_false_positives: int) -> bool:
        return self.detected and len(self.benign_matches) <= max_false_positives

    def summary(self) -> str:
        return (
            f"attack {len(self.attack_matches)}/{self.attack_total} matched, "
            f"benign {len(self.benign_matches)}/{self.benign_total} false positives"
        )


def evaluate(rule: Rule, attack: Sequence[Event], benign: Sequence[Event]) -> Evaluation:
    return Evaluation(
        attack_total=len(attack),
        attack_matches=tuple(e for e in attack if rule.matches(e)),
        benign_total=len(benign),
        benign_matches=tuple(e for e in benign if rule.matches(e)),
    )
