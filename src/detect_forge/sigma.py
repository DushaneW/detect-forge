"""Evaluate Sigma rules against JSON events.

Covers single-event detection: field maps, lists, keywords, wildcards, the
modifiers in MODIFIERS, and conditions built from and/or/not, parentheses and
"N of" / "all of". Aggregations and correlations raise SigmaError instead of
being ignored, so a caller can report them back to whoever wrote the rule.

Rules come from a model and events from monitored hosts, so neither is
trusted: wildcards are matched without regex backtracking, user regexes run
under a timeout, and rule size and condition nesting are bounded.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

import regex
import yaml

Event = Mapping[str, Any]
Predicate = Callable[[Event], bool]

MODIFIERS = frozenset({"contains", "startswith", "endswith", "all", "re", "cased", "exists"})
MAX_RULE_CHARS = 64_000
MAX_NESTING = 64
REGEX_TIMEOUT_SECONDS = 0.1
_POSITIONAL = ("contains", "startswith", "endswith")
_TOKEN = re.compile(r"\(|\)|[^\s()]+")


class SigmaError(ValueError):
    """The rule is malformed, unsupported, or too expensive to evaluate."""


@dataclass(frozen=True)
class Rule:
    title: str
    level: str | None
    tags: tuple[str, ...]
    fields: frozenset[str]
    predicate: Predicate = field(repr=False, compare=False)

    def matches(self, event: Event) -> bool:
        return self.predicate(event)


def load_rule(text: str) -> Rule:
    if len(text) > MAX_RULE_CHARS:
        raise SigmaError(f"rule is longer than {MAX_RULE_CHARS} characters")
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise SigmaError(f"invalid YAML: {exc}") from exc
    if not isinstance(doc, dict):
        raise SigmaError("rule must be a YAML mapping")
    for key in ("title", "logsource", "detection"):
        if key not in doc:
            raise SigmaError(f"missing required key '{key}'")

    detection = doc["detection"]
    if not isinstance(detection, dict) or "condition" not in detection:
        raise SigmaError("detection must be a mapping with a condition")
    if "timeframe" in detection:
        raise SigmaError("timeframe (correlation) rules are not supported")

    fields: set[str] = set()
    selections = {
        str(name): _compile_selection(str(name), body, fields)
        for name, body in detection.items()
        if name != "condition"
    }
    if not selections:
        raise SigmaError("detection has no selections")

    conditions = detection["condition"]
    if isinstance(conditions, str):
        conditions = [conditions]
    if not conditions or not isinstance(conditions, list) or not all(isinstance(c, str) for c in conditions):
        raise SigmaError("condition must be a string or a list of strings")
    predicate = _any_of(_parse_condition(c, selections) for c in conditions)

    return Rule(
        title=str(doc["title"]),
        level=doc.get("level"),
        tags=tuple(str(t) for t in doc.get("tags") or ()),
        fields=frozenset(fields),
        predicate=predicate,
    )


def _compile_selection(name: str, body: Any, fields: set[str]) -> Predicate:
    if isinstance(body, dict):
        return _compile_map(name, body, fields)
    if isinstance(body, list) and body:
        if all(isinstance(item, dict) for item in body):
            return _any_of(_compile_map(name, item, fields) for item in body)
        if not any(isinstance(item, (dict, list)) for item in body):
            return _compile_keywords(body)
    raise SigmaError(f"selection '{name}' must be a mapping, a list of mappings or a list of keywords")


def _compile_map(name: str, body: dict[Any, Any], fields: set[str]) -> Predicate:
    if not body:
        raise SigmaError(f"selection '{name}' is empty")
    checks = []
    for spec, value in body.items():
        field_name, *modifiers = str(spec).split("|")
        if not field_name:
            raise SigmaError(f"selection '{name}': field name missing in '{spec}'")
        unknown = set(modifiers) - MODIFIERS
        if unknown:
            raise SigmaError(f"selection '{name}': unsupported modifier(s): {', '.join(sorted(unknown))}")
        fields.add(field_name)
        checks.append(_compile_field(field_name, modifiers, value))
    return _all_of(checks)


def _compile_field(name: str, modifiers: list[str], value: Any) -> Predicate:
    values = value if isinstance(value, list) else [value]
    if not values:
        raise SigmaError(f"field '{name}' has an empty value list")

    if "exists" in modifiers:
        if modifiers != ["exists"] or len(values) != 1 or not isinstance(values[0], bool):
            raise SigmaError(f"field '{name}': exists takes a single true or false")
        expected = values[0]
        return lambda event: (name in event) == expected

    matchers = [_value_matcher(name, v, modifiers) for v in values]
    combine = all if "all" in modifiers else any

    def check(event: Event) -> bool:
        actual = event.get(name)
        candidates = actual if isinstance(actual, list) else [actual]
        return combine(any(match(c) for c in candidates) for match in matchers)

    return check


def _value_matcher(name: str, value: Any, modifiers: list[str]) -> Callable[[Any], bool]:
    if value is None:
        return lambda actual: actual is None
    if isinstance(value, (dict, list)):
        raise SigmaError(f"field '{name}': nested values are not allowed")

    text = _to_text(value)
    positional = [m for m in modifiers if m in _POSITIONAL]
    if len(positional) > 1:
        raise SigmaError(f"field '{name}': {' and '.join(positional)} cannot be combined")

    if "re" in modifiers:
        if positional:
            raise SigmaError(f"field '{name}': re cannot be combined with {positional[0]}")
        return _regex_matcher(name, text)

    if positional == ["contains"]:
        text = f"*{text}*"
    elif positional == ["startswith"]:
        text = f"{text}*"
    elif positional == ["endswith"]:
        text = f"*{text}"
    wildcard = Wildcard(text, cased="cased" in modifiers)
    return lambda actual: actual is not None and wildcard.matches(_to_text(actual))


def _regex_matcher(name: str, text: str) -> Callable[[Any], bool]:
    try:
        pattern = regex.compile(text)
    except regex.error as exc:
        raise SigmaError(f"field '{name}': invalid regex: {exc}") from exc

    def match(actual: Any) -> bool:
        if actual is None:
            return False
        try:
            return pattern.search(_to_text(actual), timeout=REGEX_TIMEOUT_SECONDS) is not None
        except TimeoutError as exc:
            raise SigmaError(f"field '{name}': regex took longer than {REGEX_TIMEOUT_SECONDS}s on one value") from exc

    return match


def _compile_keywords(keywords: list[Any]) -> Predicate:
    wildcards = [Wildcard(f"*{_to_text(k)}*", cased=False) for k in keywords]

    def check(event: Event) -> bool:
        texts = [_to_text(v) for v in event.values() if v is not None]
        return any(w.matches(t) for w in wildcards for t in texts)

    return check


class Wildcard:
    """A Sigma wildcard value: * is any run, ? one character, backslash escapes them.

    Matching splits the pattern on * and places the pieces left to right,
    which is O(len(text) * len(pattern)) with no backtracking blowup.
    """

    def __init__(self, pattern: str, cased: bool = False) -> None:
        self._cased = cased
        self._segments = _parse_wildcard(pattern if cased else pattern.lower())

    def matches(self, text: str) -> bool:
        if not self._cased:
            text = text.lower()
        segments = self._segments
        if len(segments) == 1:
            return _segment_len(segments[0]) == len(text) and _segment_at(text, segments[0], 0)

        first, *middle, last = segments
        end = len(text) - _segment_len(last)
        if not _segment_at(text, first, 0) or end < _segment_len(first) or not _segment_at(text, last, end):
            return False
        pos = _segment_len(first)
        for segment in middle:
            pos = _find_segment(text, segment, pos, end)
            if pos < 0:
                return False
            pos += _segment_len(segment)
        return True


# A segment is the text between two stars: literal runs, with None standing for "?".
Segment = tuple[str | None, ...]


def _parse_wildcard(pattern: str) -> tuple[Segment, ...]:
    segments: list[list[str | None]] = [[]]
    i = 0
    while i < len(pattern):
        char = pattern[i]
        if char == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            _append_literal(segments[-1], pattern[i + 1])
            i += 2
            continue
        if char == "*":
            segments.append([])
        elif char == "?":
            segments[-1].append(None)
        else:
            _append_literal(segments[-1], char)
        i += 1
    return tuple(tuple(s) for s in segments)


def _append_literal(segment: list[str | None], char: str) -> None:
    if segment and isinstance(segment[-1], str):
        segment[-1] += char
    else:
        segment.append(char)


def _segment_len(segment: Segment) -> int:
    return sum(1 if part is None else len(part) for part in segment)


def _segment_at(text: str, segment: Segment, pos: int) -> bool:
    for part in segment:
        if part is None:
            if pos >= len(text):
                return False
            pos += 1
        elif text.startswith(part, pos):
            pos += len(part)
        else:
            return False
    return True


def _find_segment(text: str, segment: Segment, start: int, end: int) -> int:
    """Leftmost position >= start where segment fits without running past end, or -1."""
    for pos in range(start, end - _segment_len(segment) + 1):
        if _segment_at(text, segment, pos):
            return pos
    return -1


def _to_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _any_of(predicates: Iterable[Predicate]) -> Predicate:
    preds = tuple(predicates)
    if len(preds) == 1:
        return preds[0]
    return lambda event: any(p(event) for p in preds)


def _all_of(predicates: Iterable[Predicate]) -> Predicate:
    preds = tuple(predicates)
    if len(preds) == 1:
        return preds[0]
    return lambda event: all(p(event) for p in preds)


def _parse_condition(text: str, selections: dict[str, Predicate]) -> Predicate:
    if "|" in text:
        raise SigmaError("aggregation conditions (count, near, ...) are not supported")
    return _ConditionParser(text, selections).parse()


class _ConditionParser:
    """Recursive descent over: or < and < not < atom."""

    def __init__(self, text: str, selections: dict[str, Predicate]) -> None:
        self._tokens: list[str] = _TOKEN.findall(text)
        self._pos = 0
        self._depth = 0
        self._selections = selections

    def parse(self) -> Predicate:
        if not self._tokens:
            raise SigmaError("condition is empty")
        predicate = self._or()
        if self._pos != len(self._tokens):
            raise SigmaError(f"unexpected '{self._tokens[self._pos]}' in condition")
        return predicate

    def _peek(self) -> str | None:
        return self._tokens[self._pos].lower() if self._pos < len(self._tokens) else None

    def _take(self) -> str:
        if self._pos >= len(self._tokens):
            raise SigmaError("condition ends unexpectedly")
        token = self._tokens[self._pos]
        self._pos += 1
        return token

    def _or(self) -> Predicate:
        parts = [self._and()]
        while self._peek() == "or":
            self._pos += 1
            parts.append(self._and())
        return _any_of(parts)

    def _and(self) -> Predicate:
        parts = [self._not()]
        while self._peek() == "and":
            self._pos += 1
            parts.append(self._not())
        return _all_of(parts)

    def _nested(self, parse: Callable[[], Predicate]) -> Predicate:
        # Bounded so a hostile condition cannot exhaust the Python stack.
        self._depth += 1
        if self._depth > MAX_NESTING:
            raise SigmaError(f"condition is nested deeper than {MAX_NESTING} levels")
        try:
            return parse()
        finally:
            self._depth -= 1

    def _not(self) -> Predicate:
        if self._peek() == "not":
            self._pos += 1
            inner = self._nested(self._not)
            return lambda event: not inner(event)
        return self._atom()

    def _atom(self) -> Predicate:
        token = self._take()
        if token == "(":
            inner = self._nested(self._or)
            if self._take() != ")":
                raise SigmaError("missing ')' in condition")
            return inner
        if self._peek() == "of":
            self._pos += 1
            return self._quantifier(token.lower(), self._take())
        if token in self._selections:
            return self._selections[token]
        raise SigmaError(f"condition references unknown selection '{token}'")

    def _quantifier(self, quantity: str, target: str) -> Predicate:
        if target.lower() == "them":
            names = [n for n in self._selections if not n.startswith("_")]
        else:
            names = [n for n in self._selections if fnmatch.fnmatchcase(n, target)]
        if not names:
            raise SigmaError(f"'{quantity} of {target}' matches no selection")
        preds = [self._selections[n] for n in names]

        if quantity == "all":
            return _all_of(preds)
        if quantity == "any":
            quantity = "1"
        if not quantity.isdigit() or int(quantity) < 1:
            raise SigmaError(f"invalid quantifier '{quantity} of'")
        needed = int(quantity)
        return lambda event: sum(1 for p in preds if p(event)) >= needed
