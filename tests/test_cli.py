import json
from pathlib import Path

import pytest

from detect_forge import cli
from detect_forge.cli import main
from detect_forge.llm import RuleDraft

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
ATTACK = str(EXAMPLES / "data" / "t1059.001_attack.jsonl")
BENIGN = str(EXAMPLES / "data" / "benign.jsonl")
DATA = ["--attack", ATTACK, "--benign", BENIGN]
EXAMPLE_RULE = (EXAMPLES / "rules" / "powershell_encoded_command.yml").read_text(encoding="utf-8")


class OneShotWriter:
    def start(self, prompt):
        return RuleDraft(rule_yaml=EXAMPLE_RULE, rationale="encoded command flag")

    def revise(self, feedback):
        raise AssertionError("should pass on the first attempt")


def test_eval_example_rule_passes(capsys):
    code = main(["eval", str(EXAMPLES / "rules" / "powershell_encoded_command.yml"), *DATA])
    assert code == 0
    assert "attack 1/3 matched, benign 0/4 false positives" in capsys.readouterr().out


def test_eval_show_matches(capsys):
    main(["eval", str(EXAMPLES / "rules" / "powershell_encoded_command.yml"), *DATA, "--show-matches"])
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 2
    label, event = lines[1].split("\t")
    assert label == "attack"
    assert json.loads(event)["CommandLine"].startswith("powershell.exe -nop -w hidden -enc")


def test_eval_json(capsys):
    rule = str(EXAMPLES / "rules" / "powershell_encoded_command.yml")
    assert main(["eval", rule, *DATA, "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result == {
        "title": "PowerShell started with an encoded command",
        "passed": True,
        "attack": {"total": 3, "matched": 1},
        "benign": {"total": 4, "false_positives": 0},
    }

    main(["eval", rule, *DATA, "--json", "--show-matches"])
    matches = json.loads(capsys.readouterr().out)["matches"]
    assert len(matches["attack"]) == 1
    assert matches["benign"] == []


def test_eval_failing_rule_exits_1(tmp_path):
    rule = tmp_path / "broad.yml"
    rule.write_text(
        "title: t\nlogsource: {}\ndetection:\n  sel:\n    CommandLine|contains: ' -enc '\n  condition: sel\n",
        encoding="utf-8",
    )
    # Two benign hits: the SCCM client and an unrelated `echo -enc`.
    assert main(["eval", str(rule), *DATA]) == 1
    assert main(["eval", str(rule), *DATA, "--max-fp", "2"]) == 0


def test_bad_input_exits_2(tmp_path, capsys):
    assert main(["eval", str(tmp_path / "missing.yml"), *DATA]) == 2
    assert "error:" in capsys.readouterr().err


def test_forge_writes_rule_and_checks_holdout(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "make_writer", lambda *args, **kwargs: OneShotWriter())
    output = tmp_path / "rule.yml"
    holdout = tmp_path / "holdout_benign.jsonl"
    holdout.write_text(
        '{"Image": "C:\\\\Tools\\\\pwsh.exe", "CommandLine": "pwsh -enc AAAA", "ParentImage": "C:\\\\agent.exe"}\n',
        encoding="utf-8",
    )

    args = ["forge", "--task", "x", "-o", str(output), *DATA]
    assert main(args) == 0
    assert output.read_text(encoding="utf-8") == EXAMPLE_RULE

    assert main([*args, "--holdout-benign", str(holdout)]) == 1
    assert "holdout: attack 0/0 matched, benign 1/1 false positives (failed)" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("flag", "value", "message"),
    [("--max-iterations", "0", "at least 1"), ("--max-fp", "-1", "at least 0"), ("--max-fp", "x", "not an integer")],
)
def test_rejects_bad_numbers(tmp_path, capsys, flag, value, message):
    with pytest.raises(SystemExit) as exc:
        main(["forge", "--task", "x", "-o", str(tmp_path / "r.yml"), *DATA, flag, value])
    assert exc.value.code == 2
    assert message in capsys.readouterr().err


def test_forge_needs_model_settings_for_openai_compatible(tmp_path, capsys):
    args = ["forge", "--task", "x", "-o", str(tmp_path / "r.yml"), *DATA, "--provider", "openai-compatible"]
    assert main(args) == 2
    assert "--base-url and --model" in capsys.readouterr().err
