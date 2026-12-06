# DAST reducer implementation and first validation

## Objective and approach

Based on the report analysis in `01-library/report-format-analysis.md`, Sections 4.3–4.5 and 5, the requirements in `01-library/input-requirements.md` and ADR-007, I developed the ZAP reducer using the same methodology as the SAST and SCA components. The objective is to generate an inventory compatible with the common JSON contract, discard unnecessary report metadata and preserve every reported alert instance and its relevant evidence. 

## Implementation

Input: ZAP 2.17.0 Traditional JSON, `artifacts/baseline-corpus/dast/report_json.json`.

Output: `artifacts/normalized-corpus/dast-inventory.json`, an internal DAST-only inventory conforming to the existing inventory and finding schemas. The output is not sent to the LLM.

The reducer checks the report identity, site structure and alert counts. I preserve one individual finding for every entry in `instances[]`, including its alert reference, plugin ID, name, description, original risk and confidence codes and labels, available CWE and WASC identifiers, remediation guidance and the systemic flag. The duplicate alert name and combined `riskdesc` are not repeated. The original code values are retained.

The HTTP location is represented by the target site, encoded route, query parameter names, method and affected parameter. The reducer extracts names but does not copy query values or fragments from the original URI into the location fields. The original URI is still available through its source pointer. The attack, evidence and other information fields are retained as untrusted text without executing them. Alert-level description, solution and other information retain their original markup as text to avoid losing content in this internal inventory. This is not HTML rendering or sanitization. The original report remains necessary for audit-only fields, full URLs, report timestamps, references and additional diagnostic information.

The grouping is based on the combination of site and `alertRef`. This preserves the three alert variants of plugin 90004 as separate candidate units. The systemic flag and original alert instance count are kept for future selection. These groups are not confirmed common root causes: for non-systemic alerts the selector may need to split a group according to route, method or parameter, while for systemic alerts a shared configuration change could address multiple instances.

As with SCA, the report does not include an explicit execution-success flag for this profile, so I record `completion: unknown` unless external evidence has been verified. ZAP Full Scan exit codes 1 and 2 can indicate findings that meet FAIL/WARN policy, whereas 3 indicates another failure [12].

## Requirements and acceptance evidence

| Requirement | Implementation | Result |
| --- | --- | --- |
| IR-01 | Native alert reference, plugin ID, title, description, risk and confidence codes and labels, CWE and WASC | All 81 normalized records compared against source; pass |
| IR-02 | Site, route, query parameter names, method, parameter, attack, evidence, other information and solution | All 81 instances compared against source; pass |
| IR-03 | Individual records, site/alertRef groups, systemic flag, schema validation and deterministic serialization | 81/81 preserved; 24 units; deterministic output; pass for conservation and grouping. Size reduction not achieved with current contract. |
| IR-04 | Report SHA-256, instance/site/alert pointers, scanner version, target and insights reference | All 81 pointers resolve; 11 diagnostic insight records retrievable; partial (scanned commit, workflow run and execution completion not established) |
| IR-05 | Candidate alert groups and per-instance location/evidence for future selection | Group membership verified; source mapping, enrichment and request generation pending |
| IR-06 | Structural checks, unsupported URL and failed scan rejection, no network/LLM execution | Input/output protection tests pass; sanitization and external authorization pending |
| IR-07 | Baseline instance evidence, risk, target and coverage references | Functional tests of the application and comparable post-patch DAST scan pending |

## First run results

| Metric | Result |
| --- | ---: |
| Scanned sites represented in the report | 1 |
| Original alert groups | 24 |
| Distinct plugin IDs | 22 |
| Distinct alert references | 24 |
| Original alert instances | 81 |
| Normalized individual findings | 81 |
| Source pointer conservation | 81/81 (100%) |
| Systemic alert groups | 7 |
| Diagnostic insight records retrievable | 11 |
| Candidate units with grouping | 24 |
| Candidate units without grouping | 81 |
| Original report bytes | 105,074 |
| Readable inventory bytes | 300,413 |
| Readable inventory reduction | -185.91% |
| Compact inventory bytes | 239,102 |
| Compact inventory reduction | -127.56% |
| Readable inventory without grouping bytes | 312,545 |
| Existing contract tests passed | 12/12 |
| Existing SAST reducer tests passed | 14/14 |
| Existing SCA reducer tests passed | 14/14 |
| New DAST reducer tests passed | 14/14 |
| Total tests passed | 54/54 |

Reduction = (1 - output bytes / original bytes) × 100.

Detection conservation = correctly referenced original instances / original instances × 100.

As with SAST and SCA, the tests compare the content of each normalized finding against the original instance and its parent alert, rather than only comparing the total counts. The original risk distribution (14 High, 22 Medium, 28 Low, 17 Informational instances) is preserved. The 34 non-empty evidence fields, 27 attack fields and 35 other-information fields at instance level remain represented. The 47 instances with an empty evidence field are not discarded. The three variants 90004-1, 90004-2 and 90004-3 remain separate (three instances each).

### Inventory size observation

Unlike SAST and SCA, the DAST normalized inventory is larger than the original report, even in compact form. The readable output increases by 185.91% and the compact output increases by 127.56%. I keep these negative reduction results rather than changing the measurement or dropping evidence to obtain a positive reduction.

The original ZAP JSON already groups instances under a shared alert definition. The common finding contract requires each individual instance to contain its alert-level description, guidance and other information. This introduces repetition when one alert has multiple instances. For example, the combined UTF-8 text size of `desc`, `solution` and alert-level `otherinfo` is 50,077 bytes when counted once per original alert, but 129,109 bytes when counted once per instance in the normalized representation. 

## Limitations and next iteration

The reducer supports the Traditional JSON profile used in this research; it is not a general ZAP report validator. It rejects non-empty sequences, duplicate site or alert definitions, unsupported URL forms, instances from a different origin, inconsistent instance counts and unsupported risk/confidence codes. Multi-site reports are supported when their sites have distinct origins, but the baseline contains one site. Source IDs and pointers are scoped to the original report, not stable across scans or commits.

The internal inventory contains untrusted HTTP evidence and may contain sensitive values, including in paths, parameter names or evidence text; removing URL query values is not comprehensive sanitization. No new scan, network access to the target, LLM request, source-code change or post-patch validation was performed in this iteration. These component tests establish structural feasibility and evidence conservation, not the truth of the alerts, remediation effectiveness or safe autonomy. A candidate unit can require multiple patches; a patch can also address multiple units.

## References

- ICT Research Methods, Prototyping (Workshop): https://www.ictresearchmethods.nl/workshop/prototyping/
- ICT Research Methods, Component test (Lab): https://v2.ictresearchmethods.nl/lab/component-test/
- ICT Research Methods, Unit test (Lab): https://v2.ictresearchmethods.nl/lab/unit-test/
- ZAP, Full Scan (Library reference [12]): https://www.zaproxy.org/docs/docker/full-scan/
- ZAP, Traditional JSON Report (Library reference [15]): https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json/
- ZAP, Alerts (Library reference [16]): https://www.zaproxy.org/docs/desktop/start/features/alerts/
- ZAP, Generate Fix Prompt (Library reference [17]): https://www.zaproxy.org/docs/desktop/addons/common-library/generate-fix-prompt/
- ZAP, Traditional JSON Report with Requests and Responses (Library reference [18]): https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json-plus/
- JSON Schema, Combining schemas: https://json-schema.org/understanding-json-schema/reference/combining
