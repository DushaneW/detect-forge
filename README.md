# detect-forge

LLM-written detection rules usually look right and are never run. detect-forge
runs them. It asks a model for a Sigma rule, evaluates the rule against two
sets of recorded telemetry, and sends the failures back as a revision request:

- **attack set**: events captured while the technique was executed in a lab
  (for example an Atomic Red Team test on a VM with Sysmon). The rule has to
  match at least one of them.
- **benign set**: events from normal activity on the same kind of host. Every
  match here is a false positive.

The loop stops when a rule fires on the attack set and stays within the
false-positive budget, or when it runs out of iterations. Revision requests
include the benign events the rule matched (trimmed to the fields the rule
uses) or, on a miss, samples from the attack set. Rules the evaluator cannot
load or run go back with the error.

## Install

Requires Python 3.11+.

```sh
pip install -e ".[dev]"
```

The `anthropic` extra is only needed for the Anthropic provider:
`pip install -e ".[anthropic]"`.

## Usage

Score an existing rule:

```sh
detect-forge eval examples/rules/powershell_encoded_command.yml \
    --attack examples/data/t1059.001_attack.jsonl \
    --benign examples/data/benign.jsonl
```

Draft one from a description:

```sh
detect-forge forge \
    --task "T1059.001: PowerShell launched with a base64 encoded command" \
    --attack examples/data/t1059.001_attack.jsonl \
    --benign examples/data/benign.jsonl \
    -o rule.yml
```

`--task-file` takes the description from a file, for example a threat intel
excerpt. `--max-fp` sets the false-positive budget (default 0),
`--max-iterations` the number of attempts (default 5). Progress goes to stderr,
one line per attempt.

Exit codes: 0 when the rule passes, 1 when it does not, 2 on bad input or a
backend error. When no attempt passes, `forge` still writes the closest one:
detected beats missed, then fewer false positives.

## Model providers

`--provider` picks the backend:

| provider | talks to | needs |
|---|---|---|
| `anthropic` (default) | Anthropic Messages API | `ant auth login` or `ANTHROPIC_API_KEY` |
| `openai-compatible` | any `/chat/completions` endpoint | `--base-url`, `--model` |

`openai-compatible` covers OpenAI, Azure OpenAI, OpenRouter, Gemini's
compatibility endpoint and local servers such as Ollama, LM Studio, llama.cpp
and vLLM. A local model keeps the telemetry on your machine:

```sh
detect-forge forge --provider openai-compatible \
    --base-url http://localhost:11434/v1 --model qwen3:32b \
    --task "..." --attack attack.jsonl --benign benign.jsonl -o rule.yml
```

For hosted endpoints, put the key in an environment variable and pass its name:
`--api-key-env OPENAI_API_KEY`. Keys are never read from the command line, and
are refused over plain `http` to anything but localhost.

The rule is requested as JSON through `response_format` with a JSON schema. If
a server rejects that, add `--no-structured-output`; the reply is then parsed
from plain text, with or without a code fence. `--effort` applies to the
Anthropic provider only.

## Holdout sets

A rule that passes the sets it was tuned on can still be overfitted, for example
keyed on the username or the payload from the recording. `--holdout-attack`
and `--holdout-benign` take sets the loop never sees. The final rule is scored
on them once, and `forge` exits 1 if it fails there. Record the holdout attack
with different parameters (other user, other payload, renamed binary) for the
check to mean anything.

## Telemetry format

JSON Lines, one flat object per event, with field names as Sigma rules use them
(`Image`, `CommandLine`, `ParentImage`, ...). For Winlogbeat or Elastic Agent
output, `--unwrap winlog.event_data` lifts the Sysmon fields to the top level.

The files under `examples/data` are small hand-written samples for trying the
tool. They are not a benchmark.

## Supported Sigma

The evaluator covers single-event rules:

- selections as field maps, lists of maps (OR), and keyword lists
- `*` and `?` wildcards, case-insensitive by default; `\*`, `\?` and `\\` escape
- modifiers `contains`, `startswith`, `endswith`, `all`, `re`, `cased`, `exists`
- conditions with `and`, `or`, `not`, parentheses, `N of sel_*`, `all of sel_*`,
  `1 of them`

Aggregations (`| count()`), `near`, `timeframe` and correlation rules are
rejected with an error. `logsource` is not used for filtering; give each run
the telemetry the rule is meant for. Keywords match as substrings of any field
value, not a raw log line.

## Security

Both inputs to the evaluator are untrusted: rules are written by a model and
events come from hosts that may be compromised.

- Wildcards are matched without regular expressions, in time proportional to
  pattern length times value length.
- `re` values run on the [`regex`](https://pypi.org/project/regex/) engine with
  a 100 ms timeout per value. A timeout counts as a rule error and is reported
  back to the model.
- Rules over 64,000 characters and conditions nested more than 64 levels deep
  are rejected. YAML is loaded with `safe_load`.
- Events quoted in prompts are JSON-encoded with `<` and `>` escaped, so a
  command line cannot close the `<event>` tag around it.

Escaping does not stop an attacker from writing text that tries to persuade
the model, for example to add a filter that excludes their own tooling. A
filter like that passes every check in the loop. Read every filter in the
final rule before you deploy it, and run the holdout sets.

With a hosted provider, telemetry quoted in revision requests leaves your
machine. Do not use logs you are not allowed to share.

## Limitations

- A benign set only proves the absence of false positives on that data. Record
  it on hosts that look like the ones the rule will run on.
- Matching one attack event does not mean the rule generalises; see holdout
  sets above.

## Tests

```sh
pytest
```
