# detect-forge

[![ci](https://github.com/DushaneW/detect-forge/actions/workflows/ci.yml/badge.svg)](https://github.com/DushaneW/detect-forge/actions/workflows/ci.yml)

LLM-written detection rules usually look right and are never run. detect-forge
runs them.

It asks a model for a [Sigma](https://github.com/SigmaHQ/sigma) rule, runs the
rule against telemetry you recorded, and sends the failures back until the rule
catches the attack without firing on normal activity. What comes out has been
tested on data, not just read by a model.

## How it works

```mermaid
flowchart LR
    task[Technique or<br>threat intel] --> model[LLM drafts<br>Sigma rule]
    model --> evaluator{Evaluator}
    attack[(Attack<br>telemetry)] --> evaluator
    benign[(Benign<br>telemetry)] --> evaluator
    evaluator -- missed the attack --> model
    evaluator -- false positives --> model
    evaluator -- invalid rule --> model
    evaluator -- passes --> rule[rule.yml]
    rule --> holdout{Holdout sets}
```

You give it two recordings:

- **attack**: events captured while the technique ran in a lab, for example an
  Atomic Red Team test on a VM with Sysmon. The rule must match at least one.
- **benign**: events from normal activity on the same kind of host. Every
  match is a false positive.

Each failed attempt goes back to the model with what went wrong: the benign
events it matched (trimmed to the fields the rule uses), samples from the
attack when it missed, or the parse error when the rule did not load. The loop
stops when a rule passes or the iteration limit is reached.

## Quick start

Requires Python 3.11+.

```sh
git clone https://github.com/DushaneW/detect-forge
cd detect-forge
pip install -e ".[anthropic]"
```

Score the example rule against the example data:

```console
$ detect-forge eval examples/rules/powershell_encoded_command.yml \
    --attack examples/data/t1059.001_attack.jsonl \
    --benign examples/data/benign.jsonl
PowerShell started with an encoded command: attack 1/3 matched, benign 0/4 false positives
```

Have a model write one:

```sh
detect-forge forge \
    --task "T1059.001: PowerShell launched with a base64 encoded command" \
    --attack examples/data/t1059.001_attack.jsonl \
    --benign examples/data/benign.jsonl \
    -o rule.yml
```

`forge` prints one line per attempt to stderr, then the file it wrote and the
model's rationale for the rule.

The files in `examples/data` are small hand-written samples for trying the
tool, not a benchmark.

## Commands

### `eval`

Scores an existing rule.

| flag | meaning |
|---|---|
| `--show-matches` | print every matched event, prefixed with `attack` or `benign` |
| `--json` | print the result as one JSON object |

```console
$ detect-forge eval rule.yml --attack attack.jsonl --benign benign.jsonl --json
{"title": "PowerShell started with an encoded command", "passed": true, "attack": {"total": 3, "matched": 1}, "benign": {"total": 4, "false_positives": 0}}
```

With both flags the JSON gets a `matches` object holding the events.

### `forge`

Drafts a rule and revises it until it passes.

| flag | meaning |
|---|---|
| `--task` / `--task-file` | what to detect: a technique, a procedure, a threat intel excerpt |
| `-o`, `--output` | where to write the rule |
| `--max-iterations` | attempts before giving up (default 5) |
| `--holdout-attack`, `--holdout-benign` | sets the loop never sees, checked once at the end |

When no attempt passes, `forge` still writes the closest one: a rule that
detects beats one that misses, then fewer false positives wins.

### Shared flags

| flag | meaning |
|---|---|
| `--attack`, `--benign` | JSONL telemetry files, both required |
| `--max-fp` | false positives allowed on the benign set (default 0) |
| `--unwrap` | nested object to lift to the top level, e.g. `winlog.event_data` |

Exit codes: `0` the rule passed, `1` it did not, `2` bad input or a model
backend error.

## Model providers

| `--provider` | talks to | needs |
|---|---|---|
| `anthropic` (default) | Anthropic Messages API | `ant auth login` or `ANTHROPIC_API_KEY` |
| `openai-compatible` | any `/chat/completions` endpoint | `--base-url` and `--model` |

`openai-compatible` works with OpenAI, Azure OpenAI, OpenRouter, Gemini's
compatibility endpoint, and local servers such as Ollama, LM Studio, llama.cpp
and vLLM. A local model keeps your telemetry on your machine:

```sh
detect-forge forge --provider openai-compatible \
    --base-url http://localhost:11434/v1 --model qwen3:32b \
    --task "..." --attack attack.jsonl --benign benign.jsonl -o rule.yml
```

For hosted endpoints, put the key in an environment variable and pass its
name, e.g. `--api-key-env OPENAI_API_KEY`. Keys are never taken on the command
line and are not sent over plain `http` to anything but localhost.

The rule is requested as JSON through `response_format` with a JSON schema. If
a server rejects that, add `--no-structured-output` and the reply is parsed
from plain text instead. `--effort` (`low` to `max`) applies to the Anthropic
provider only.

## Holdout sets

A rule that passes the data it was tuned on can still be overfitted, for
example keyed on the username or the payload in the recording.
`--holdout-attack` and `--holdout-benign` take sets the loop never sees. The
final rule is scored on them once, and `forge` exits 1 if it fails there.
Record the holdout attack with different parameters (another user, another
payload, a renamed binary), or the check proves little.

## Telemetry format

JSON Lines, one flat object per event, with the field names Sigma rules use
(`Image`, `CommandLine`, `ParentImage`, ...):

```json
{"EventID": 1, "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -nop -enc SQBFAFgA", "ParentImage": "C:\\Windows\\System32\\cmd.exe"}
```

For Winlogbeat or Elastic Agent output, `--unwrap winlog.event_data` lifts the
Sysmon fields to the top level.

## Supported Sigma

The evaluator implements single-event rules:

- selections as field maps, lists of maps (OR) and keyword lists
- `*` and `?` wildcards, case-insensitive by default; `\*`, `\?` and `\\` escape
- modifiers `contains`, `startswith`, `endswith`, `all`, `re`, `cased`, `exists`
- conditions with `and`, `or`, `not`, parentheses, `N of sel_*`, `all of sel_*`
  and `1 of them`

Aggregations (`| count()`), `near`, `timeframe` and correlation rules are
rejected with an error. `logsource` is not used for filtering, so give each run
the telemetry the rule is meant for. Keywords match as substrings of any field
value rather than a raw log line.

## Security

Both inputs to the evaluator are untrusted: rules are written by a model, and
events come from hosts that may be compromised.

- Wildcards are matched without regular expressions, in time proportional to
  pattern length times value length.
- `re` values run on the [`regex`](https://pypi.org/project/regex/) engine with
  a 100 ms timeout per value. A timeout counts as a rule error and goes back to
  the model.
- Rules over 64,000 characters and conditions nested deeper than 64 levels are
  rejected. YAML is loaded with `safe_load`.
- Events quoted in prompts are JSON-encoded with `<` and `>` escaped, so a
  command line cannot close the `<event>` tag around it.

Escaping does not stop an attacker from writing log text that tries to
persuade the model, for example to add a filter that excludes their own
tooling. Such a filter passes every check in the loop. Read every filter in
the final rule before deploying it, and use holdout sets.

With a hosted provider, telemetry quoted in revision requests leaves your
machine. Do not use logs you are not allowed to share.

## Limitations

- A benign set only shows there are no false positives on that data. Record
  it on hosts that look like the ones the rule will run on.
- Matching one attack recording does not mean the rule generalises. See
  holdout sets above.

## Development

```sh
pip install -e ".[dev]"
pytest
ruff check . && ruff format --check .
mypy
```

CI runs the same checks on Linux and Windows for Python 3.11 to 3.13.
