# L1 candidate generator implementation and first validation

## Objective and approach

Based on ADR-005, ADR-007, IR-05–IR-07 and the trust boundaries in `architecture.md`, I implemented the first candidate generation component for the L1 assisted pull-request architecture. I selected DeepSeek-V4.1-Flash-1017, accessed using `deepseek-flash`, because it supports reasoning and structured JSON at a low API cost. This is a feasibility decision, not evidence that the model repairs vulnerabilities more effectively than alternatives. I keep model, prompt version and reasoning configuration fixed for the initial experiment.

## Implementation

`agent_l1.py` reads a final remediation request and reproduces it through the existing builder using the selected inventory, sanitized draft, reviewed context plan and repository snapshot. A preview is rejected before network access. Human confirmation of source provenance, context and external transmission is required. The model receives only the compact request and fixed English system instructions; no scanner artifacts, tools, API credentials or GitHub permissions are given to the model. The client makes one HTTPS request to DeepSeek Chat Completions, with JSON output, thinking enabled, low reasoning effort and `max_tokens=4096`. The local input size limit is 65,536 bytes (not a token limit). The provider alias may change its underlying model over time; the returned model identifier and request configuration are recorded. There are no automatic retries.

The response contains a status (`candidate` or `needs_review`), rationale and structured replacement edits (`path`, `old_text`, `new_text`). The controller checks response shape, permitted paths, exact unique matches in supplied context and basic sensitive-value screening. V1 permits one replacement per file. The result is a candidate representation, not an applied Git patch. No command execution, source changes, commits, PR creation or merge are implemented. The separate trusted PR controller and functional/security validation remain pending. A candidate is not a confirmed repair. Prompt instructions and regex screening are not security boundaries.

A synthetic smoke mode uses a fixed toy integer validator independent of the corpus. Dry run is the default; `--send` explicitly authorizes one paid call. The actual corpus requires a final verified request and must not be sent using the smoke mode. Logs contain model identifiers, prompt and request digests, token counts, elapsed time and status, but not the prompt content, key or reasoning content. Candidate output is stored locally for human review.

## Requirements and acceptance evidence

| Requirement | Implementation | Result |
| --- | --- | --- |
| IR-05 | Reproduce final reviewed request; reject previews | 3/3 real previews rejected; mocked reproduction equality test passed; partial (baseline unavailable) |
| IR-06 | Explicit transmission, fixed endpoint, no tools, basic response screening and path scope | Offline component tests pass; comprehensive redaction, provenance authentication and output security review pending |
| IR-07 | Candidate edits and usage metadata for future validation | Mock response passed; actual patch application, tests, re-scans and PR controller pending |

## First run results

| Metric | Result |
| --- | ---: |
| New agent tests | 12/12 passed |
| Actual pilot preview files rejected | 3/3 |
| Synthetic dry run | Passed; 0 API calls |
| Simulated API candidate round trip | Passed |
| Real DeepSeek API calls (synthetic smoke) | 1 |
| Real token use / estimated peak uncached cost | 638 tokens / $0.0003579 |
| Applied patches / PRs | 0 / 0 |

Executed in Python 3.13.5 using existing jsonschema and Python standard-library HTTPS. Tests were run locally against the current schemas and builder, not the complete regression suite. The synthetic mocked response validates the software path, not model quality. Exact historical scan provenance remains unknown and blocks actual corpus requests.

## Live synthetic smoke test iteration 1

### Objective and procedure

I executed the live smoke test to verify that the Python candidate generator could communicate with the DeepSeek API and process a real structured model response. I used the fixed synthetic payload from `smoke_payload()` rather than the scanner corpus because the exact common scan baseline has not yet been established. The dry run and live run use the same prompt and payload. The smoke case is a component/integration check for SQ3, not a vulnerability repair experiment for SQ4.

```bash
python 03-workshop/scripts/agent_l1.py --smoke -o ../pilot-local/agent-smoke-dry
python 03-workshop/scripts/agent_l1.py --smoke --send -o ../pilot-local/agent-smoke-live
```

The synthetic finding describes an integer validator that accepts negative integers. The functional expectation is to accept non-negative integers and reject negative integers while retaining the existing type check. The model receives one synthetic finding and one source fragment, with `target-app/smoke.py` as the only allowed path. This file is a synthetic path, not a discovered vulnerability location in the target application.

### Observed response

The returned status was `candidate`, with one replacement edit. The original source and the proposed source were:

```python
# Original
def valid(n):
    return isinstance(n, int)

# Proposed
def valid(n):
    return isinstance(n, int) and n >= 0
```

The model explained that the original type check allowed negative integers and that the additional condition preserves the existing type check. It also noted that `bool` is a subclass of `int` in Python, so the existing acceptance of booleans remains unchanged. This is a plausible minimal change for the supplied expectation; the code has not been applied or functionally tested. The uploaded candidate was independently rechecked using the shipped agent's `validate_candidate()` and passed the structural, allowed-path, unique-source-match and basic output-screening checks. These checks do not establish semantic or security correctness.

### Recorded live metrics

| Metric | Observed value |
| --- | ---: |
| Mode | synthetic_smoke |
| API calls attempted | 1 |
| Model requested / returned | deepseek-flash / deepseek-flash |
| Prompt version | l1-pilot-1 |
| Thinking / reasoning effort | enabled / low |
| Maximum completion tokens | 4,096 |
| Compact user payload bytes | 472 |
| Input tokens | 453 |
| Input cache hits / misses | 0 / 453 |
| Completion tokens | 185 |
| Reasoning tokens (included in completion) | 53 |
| Total tokens | 638 |
| Elapsed time (seconds) | 1.734 |
| Estimated peak uncached cost (USD) | 0.0003579 |
| Candidate edits | 1 |
| Patch applied / PR created | false / false |

Cost estimate: `(453 × 0.30 + 185 × 1.20) / 1,000,000 = USD 0.0003579`, using the rates configured in `usage_metrics()`. This is not a verified billing charge. The returned model identifier is a provider alias and does not establish an immutable model version.

## Cost and reproducibility

Official pricing checked on 2026-12-06: Flash input cache miss $0.30/M peak ($0.15/M off-peak); output $1.20/M peak ($0.60/M off-peak); cache hit $0.006/M peak ($0.003/M off-peak). A hypothetical call with 4,000 input and 4,000 output tokens costs $0.006 at peak without cache discounts. This is a budget scenario, not measured usage. The script reports a conservative estimated peak uncached cost from actual API token counts when supplied. Reasoning tokens are part of completion tokens; do not count them twice. Record actual provider billing separately. The model alias is not an immutable version pin. Keep configuration consistent and record dates/version in Lab.

## Limitations and next iteration

The sanitization rules are preliminary. Before sending the actual corpus, review all outgoing content and applicable provider data handling terms and institutional requirements. 

## References

- DeepSeek, Models & Pricing: https://api-docs.deepseek.com/quick_start/pricing/
- DeepSeek, Your First API Call: https://api-docs.deepseek.com/
- DeepSeek, JSON Output: https://api-docs.deepseek.com/guides/json_mode/
- DeepSeek, Thinking Mode: https://api-docs.deepseek.com/guides/thinking_mode/
- ICT Research Methods, Prototyping: https://www.ictresearchmethods.nl/workshop/prototyping/
- ICT Research Methods, Component test: https://v2.ictresearchmethods.nl/lab/component-test/
