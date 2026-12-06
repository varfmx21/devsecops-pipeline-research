# SAST reducer implementation and first validation

## Objective and approach

Based on the report analysis in `01-library/report-format-analysis.md`, the input requirements in `01-library/input-requirements.md` and ADR-007, I developed an adaptation of the Semgrep reducer. The objective is to generate an inventory compatible with the common JSON contract, reduce unnecessary metadata and preserve every original detection and its evidence. I keep the original location-aware grouping approach, but separate individual findings from remediation units.

## Implementation

Input: Semgrep OSS 1.186.0, SARIF 2.1.0, `artifacts/baseline-corpus/sast/semgrep.sarif`.

Output: `artifacts/normalized-corpus/sast-inventory.json`, an internal SAST-only inventory conforming to the existing inventory and finding schemas. The output is not sent to the LLM.

The reducer checks the report version and invocation completion, joins results to rule metadata, extracts native severity, confidence tags, CWE and OWASP classifications and preserves source locations and snippets. Each result-location pair receives its own ID based on the SHA-256 of the original report and its JSON pointer. Rule and result pointers are retained separately. The existing clustering hypothesis groups related detections by file, compatible rules and locations, retaining the original findings as separate records. JSON Schema and group membership checks run before output is written. The output file must not already exist. Rule help stays in the original report, retrievable by pointer; guidance is null because this reducer does not extract a separate recommendation from the result message.

## Requirements and acceptance evidence

| Requirement | Implementation | Result |
| --- | --- | --- |
| IR-01 | Native rule ID, message, severity and confidence/classifications | All 11 records compared against source; pass |
| IR-02 | File, lines, columns, snippet; guidance retained in result message where present | All 11 compared against source; pass |
| IR-03 | Individual records, separate candidate groups, schema checks and deterministic serialization | 11/11 preserved; 9 units; repeated output identical; pass |
| IR-04 | Report SHA-256, source pointers, tool version, completion and diagnostic summaries | All 11 pointers resolve; 2 warnings recorded; baseline untouched; partial (scanned commit and workflow run not established) |
| IR-05 | Group references support future selection | Group partition verified; enrichment and request generation pending |
| IR-06 | Reject unsupported paths and failed/missing execution; no LLM transmission | Path and execution checks pass; sanitization and authorization pending |
| IR-07 | Baseline evidence retained for later comparison | Post-patch validation pending |

## First run results

| Metric | Result |
| --- | ---: |
| Original rule catalog | 334 |
| Rules associated with results | 11 |
| Original SARIF results / locations | 11 / 11 |
| Normalized individual findings | 11 |
| Source pointer conservation | 11/11 (100%) |
| Candidate units with grouping | 9 |
| Candidate units without grouping | 11 |
| Original report bytes | 638,377 |
| New readable inventory bytes | 27,074 |
| Readable inventory reduction | 95.76% |
| Compact inventory bytes | 18,859 |
| Compact inventory reduction | 97.05% |
| Readable inventory without grouping bytes | 27,503 |
| Existing contract tests passed | 12/12 |
| New reducer tests passed | 14/14 |
| Total tests passed | 26/26 |

Reduction = (1 - output bytes / original bytes) × 100. 

Detection conservation = correctly referenced original locations / original locations × 100. 

Equal counts alone are insufficient, so the component tests also compare the pointers, code evidence, locations, rule identifiers, message, severity, confidence and classifications. The three SQL-related detections form one candidate unit; eight other detections remain separate.

## Limitations and next iteration

The reducer is limited to the supported Semgrep SARIF profile, not a general SARIF implementation. It rejects unsupported location URI forms; it does not resolve arbitrary URI bases or inspect the repository filesystem. The grouping heuristic is a candidate common-fix hypothesis, not a confirmation of common root cause. Identifiers are scoped to the original report, not stable across scans or commits. The scan completed with two warnings; coverage is not guaranteed. The internal inventory may contain hardcoded sensitive values and must stay local/restricted. Sanitization, context enrichment, agent integration and patch validation are not implemented in this iteration. The original reduced output and selector are still in the legacy format; they are retained until the common selector is implemented.

## References

- ICT Research Methods, Prototyping (Workshop): https://www.ictresearchmethods.nl/workshop/prototyping/
- ICT Research Methods, Component test (Lab): https://v2.ictresearchmethods.nl/lab/component-test/
- ICT Research Methods, Unit test (Lab): https://v2.ictresearchmethods.nl/lab/unit-test/
- OASIS, SARIF 2.1.0: https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html
- JSON Schema, Combining schemas: https://json-schema.org/understanding-json-schema/reference/combining
