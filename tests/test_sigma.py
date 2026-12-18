import textwrap

import pytest

from detect_forge.sigma import SigmaError, load_rule


def rule(detection: str):
    body = textwrap.indent(textwrap.dedent(detection).strip(), "  ")
    return load_rule(f"title: t\nlogsource:\n  product: windows\ndetection:\n{body}\n")


POWERSHELL = {
    "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    "CommandLine": "powershell.exe -nop -enc SQBFAFgA",
    "ParentImage": r"C:\Windows\System32\cmd.exe",
}


def test_plain_value_is_exact_and_case_insensitive():
    r = rule("""
        sel:
          ParentImage: 'c:\\windows\\system32\\CMD.EXE'
        condition: sel
    """)
    assert r.matches(POWERSHELL)
    assert not r.matches({**POWERSHELL, "ParentImage": r"C:\Windows\System32\cmd.exe.bak"})


@pytest.mark.parametrize(
    ("spec", "value", "expected"),
    [
        ("CommandLine|contains", "-ENC", True),
        ("CommandLine|startswith", "powershell", True),
        ("CommandLine|startswith", "-nop", False),
        ("Image|endswith", "\\powershell.exe", True),
        ("CommandLine|re", "-enc [A-Za-z0-9+/=]{8,}", True),
        ("CommandLine|re", "-ENC", False),
        ("CommandLine|contains|cased", "-ENC", False),
        ("CommandLine", "powershell.exe *-enc*", True),
        ("CommandLine", "powershell.exe -no?", False),
    ],
)
def test_modifiers(spec, value, expected):
    r = load_rule(
        "title: t\nlogsource: {}\ndetection:\n"
        f"  sel:\n    '{spec}': '{value}'\n  condition: sel\n"
    )
    assert r.matches(POWERSHELL) is expected


def test_value_list_is_or_unless_all():
    any_rule = rule("""
        sel:
          CommandLine|contains: ['-enc', '-nothere']
        condition: sel
    """)
    all_rule = rule("""
        sel:
          CommandLine|contains|all: ['-enc', '-nothere']
        condition: sel
    """)
    assert any_rule.matches(POWERSHELL)
    assert not all_rule.matches(POWERSHELL)


def test_escaped_wildcard_is_literal():
    r = rule(r"""
        sel:
          CommandLine: 'echo \*'
        condition: sel
    """)
    assert r.matches({"CommandLine": "echo *"})
    assert not r.matches({"CommandLine": "echo anything"})


def test_null_matches_missing_field():
    r = rule("""
        sel:
          User: null
        condition: sel
    """)
    assert r.matches(POWERSHELL)
    assert not r.matches({**POWERSHELL, "User": "alice"})


def test_exists():
    r = rule("""
        sel:
          User|exists: true
        condition: sel
    """)
    assert r.matches({"User": None})
    assert not r.matches(POWERSHELL)


def test_numbers_compare_as_text():
    r = rule("""
        sel:
          EventID: 1
        condition: sel
    """)
    assert r.matches({"EventID": 1})
    assert r.matches({"EventID": "1"})
    assert not r.matches({"EventID": 11})


def test_list_valued_event_field_matches_any_element():
    r = rule("""
        sel:
          Tags: beta
        condition: sel
    """)
    assert r.matches({"Tags": ["alpha", "beta"]})


def test_list_of_maps_is_or():
    r = rule("""
        sel:
          - Image|endswith: '\\pwsh.exe'
          - Image|endswith: '\\powershell.exe'
        condition: sel
    """)
    assert r.matches(POWERSHELL)


def test_keywords_search_all_values():
    r = rule("""
        keywords:
          - 'SQBFAFgA'
        condition: keywords
    """)
    assert r.matches(POWERSHELL)
    assert not r.matches({"CommandLine": "dir"})


def test_condition_precedence_and_parentheses():
    detection = """
        a:
          Image|endswith: '\\powershell.exe'
        b:
          CommandLine|contains: 'nothere'
        c:
          ParentImage|endswith: '\\cmd.exe'
        condition: {}
    """
    assert rule(detection.format("a or b and not c")).matches(POWERSHELL)
    assert not rule(detection.format("(a or b) and not c")).matches(POWERSHELL)
    assert rule(detection.format("not not a")).matches(POWERSHELL)


def test_quantifiers():
    detection = """
        sel_image:
          Image|endswith: '\\powershell.exe'
        sel_flag:
          CommandLine|contains: 'nothere'
        _helper:
          CommandLine|contains: 'nothere'
        condition: {}
    """
    assert rule(detection.format("1 of sel_*")).matches(POWERSHELL)
    assert not rule(detection.format("all of sel_*")).matches(POWERSHELL)
    assert not rule(detection.format("2 of sel_*")).matches(POWERSHELL)
    assert rule(detection.format("1 of them")).matches(POWERSHELL)
    assert not rule(detection.format("all of them")).matches(POWERSHELL)


def test_condition_list_is_or():
    r = rule("""
        a:
          Image|endswith: '\\pwsh.exe'
        b:
          Image|endswith: '\\powershell.exe'
        condition:
          - a
          - b
    """)
    assert r.matches(POWERSHELL)


def test_collects_referenced_fields():
    r = rule("""
        sel:
          Image|endswith: x
          CommandLine|contains: y
        filter:
          ParentImage: z
        condition: sel and not filter
    """)
    assert r.fields == {"Image", "CommandLine", "ParentImage"}


@pytest.mark.parametrize(
    ("detection", "message"),
    [
        ("sel:\n  Image|base64: x\ncondition: sel", "unsupported modifier"),
        ("sel:\n  Image: x\ncondition: sel | count() > 5", "aggregation"),
        ("sel:\n  Image: x\ncondition: other", "unknown selection"),
        ("sel:\n  Image: x\ncondition: (sel", "ends unexpectedly"),
        ("sel:\n  Image: x\ncondition: sel sel", "unexpected 'sel'"),
        ("sel:\n  Image: x\ncondition: 1 of nope_*", "matches no selection"),
        ("sel:\n  Image: x\ntimeframe: 5m\ncondition: sel", "timeframe"),
        ("sel:\n  Image|re: '('\ncondition: sel", "invalid regex"),
        ("sel:\n  Image|contains|endswith: x\ncondition: sel", "cannot be combined"),
        ("sel: {}\ncondition: sel", "empty"),
        ("sel:\n  Image: x", "condition"),
    ],
)
def test_rejects(detection, message):
    with pytest.raises(SigmaError, match=message):
        rule(detection)


def test_rejects_missing_keys_and_bad_yaml():
    with pytest.raises(SigmaError, match="logsource"):
        load_rule("title: t\ndetection:\n  sel: {a: b}\n  condition: sel\n")
    with pytest.raises(SigmaError, match="invalid YAML"):
        load_rule("title: [unclosed")
