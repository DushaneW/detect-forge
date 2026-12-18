from detect_forge.forge import forge
from detect_forge.llm import RuleDraft

ATTACK = [
    {"Image": r"C:\Windows\System32\cmd.exe", "CommandLine": "cmd.exe /c whoami"},
    {"Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "CommandLine": "powershell -enc AAAA"},
]
BENIGN = [
    {
        "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "CommandLine": "powershell -enc BBBB",
        "ParentImage": r"C:\Windows\CCM\CcmExec.exe",
    },
    {"Image": r"C:\Windows\System32\cmd.exe", "CommandLine": "cmd.exe /c dir"},
]

HEADER = "title: t\nlogsource: {product: windows}\ndetection:\n"
TOO_BROAD = HEADER + "  sel:\n    CommandLine|contains: ' -enc '\n  condition: sel\n"
MISSES = HEADER + "  sel:\n    CommandLine|contains: 'mimikatz'\n  condition: sel\n"
FILTERED = HEADER + (
    "  sel:\n    CommandLine|contains: ' -enc '\n"
    "  filter:\n    ParentImage|endswith: '\\CcmExec.exe'\n"
    "  condition: sel and not filter\n"
)


class ScriptedWriter:
    def __init__(self, *rules: str) -> None:
        self._rules = list(rules)
        self.prompts: list[str] = []

    def start(self, prompt: str) -> RuleDraft:
        return self._next(prompt)

    def revise(self, feedback: str) -> RuleDraft:
        return self._next(feedback)

    def _next(self, prompt: str) -> RuleDraft:
        self.prompts.append(prompt)
        return RuleDraft(rule_yaml=self._rules.pop(0), rationale="")


def test_revises_until_rule_passes():
    writer = ScriptedWriter("title: [broken", MISSES, TOO_BROAD, FILTERED)
    result = forge(writer, "encoded powershell", ATTACK, BENIGN)

    assert result.passed
    assert len(result.attempts) == 4
    assert result.best is result.attempts[-1]

    initial, after_error, after_miss, after_fp = writer.prompts
    assert "encoded powershell" in initial
    assert "CommandLine, Image, ParentImage" in initial
    assert "invalid YAML" in after_error
    assert "missed the attack" in after_miss and "whoami" in after_miss
    assert "false positives" in after_fp and "BBBB" in after_fp


def test_false_positive_feedback_shows_only_rule_fields():
    writer = ScriptedWriter(TOO_BROAD, FILTERED)
    forge(writer, "x", ATTACK, BENIGN)
    feedback = writer.prompts[1]
    assert "CommandLine" in feedback
    assert "ParentImage" not in feedback


def test_stops_at_max_iterations_and_keeps_closest_attempt():
    writer = ScriptedWriter(MISSES, TOO_BROAD, MISSES)
    result = forge(writer, "x", ATTACK, BENIGN, max_iterations=3)

    assert not result.passed
    assert len(result.attempts) == 3
    assert result.best is result.attempts[1]


def test_false_positive_budget():
    writer = ScriptedWriter(TOO_BROAD)
    result = forge(writer, "x", ATTACK, BENIGN, max_false_positives=1)
    assert result.passed
    assert len(writer.prompts) == 1


def test_no_loadable_rule_has_no_best():
    writer = ScriptedWriter("nope", "still: [nope")
    result = forge(writer, "x", ATTACK, BENIGN, max_iterations=2)
    assert result.best is None
