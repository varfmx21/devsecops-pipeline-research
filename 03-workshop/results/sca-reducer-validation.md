# SCA reducer implementation and first validation

## Objective and approach

Based on the report analysis in `01-library/report-format-analysis.md`, Sections 3.5–3.7 and 5, the requirements in `01-library/input-requirements.md` and ADR-006/ADR-007, I developed the Grype reducer using the same approach as SAST. The objective is to generate an inventory compatible with the common JSON contract, reduce unnecessary metadata and preserve every active match and its relevant evidence. For SCA, I group the matches by artifact identity within the report rather than by source-code location.

## Implementation

Input: Grype 0.110.0 native JSON, `artifacts/baseline-corpus/sca/grype.json`.

Output: `artifacts/normalized-corpus/sca-inventory.json`, an internal SCA-only inventory conforming to the existing inventory and finding schemas.

The reducer checks the report structure and scanner identity, then extracts one finding for every entry in `matches[]`. It preserves the vulnerability ID and namespace, original description and severity, available CWE classifications, related advisory identifiers, installed package, artifact ID, PURL, package locations and layers, upstream packages and distribution. It also preserves the fixed version candidates, fix state, match type, matcher, searched package/CPE evidence, found vulnerability ID, version constraints and match-specific suggested versions. The full `searchedBy` and `found` objects and other audit-only metadata can still be retrieved from the original match.

Each finding receives a deterministic ID based on the SHA-256 of the original report and the JSON pointer `/matches/<index>`. I keep `ignoredMatches[]` in the original report, referenced by the inventory, including the applied ignore rules.

The grouping uses `artifact.id`, preserving each vulnerability and its own fix information. The two installations of `wheel` remain separate. The reducer validates the existing JSON Schemas and checks the finding identities, source pointers and group membership before writing the output.

Unlike Semgrep SARIF, Grype JSON does not provide an explicit successful-execution flag in this corpus. The default completion status is `unknown`.

## Requirements and acceptance evidence

| Requirement | Implementation | Result |
| --- | --- | --- |
| IR-01 | Native advisory ID, namespace, description, severity, matching types and CWE classifications | All 392 records compared against source; pass |
| IR-02 | Artifact identity, package metadata, locations, upstreams, distro, fix versions and matching evidence | All 392 matches and 444 match detail records compared against source; pass |
| IR-03 | Individual records, separate artifact groups, schema checks and deterministic serialization | 392/392 preserved; 38 units; repeated output identical; pass |
| IR-04 | SHA-256, source pointers, target identity, tool version, configuration, database and filtered-match references | All 392 active pointers resolve; all 218 filtered matches and applied ignore rules remain retrievable; partial (scanned commit, workflow run and execution completion not established) |
| IR-05 | Artifact groups support future selection and context enrichment | Group membership verified; enrichment and request generation pending |
| IR-06 | Structural checks, invalid database and failed scan rejection; no LLM transmission | Input/output protection tests pass; sanitization and authorization pending |
| IR-07 | Baseline package, fix and matching evidence retained for later comparison | Rebuild, functional tests and post-patch re-scan pending |

## First run results

| Metric | Result |
| --- | ---: |
| Original active matches (`matches[]`) | 392 |
| Filtered matches (`ignoredMatches[]`) | 218 |
| Total active and filtered records | 610 |
| Distinct active advisory IDs | 193 |
| Distinct artifact IDs | 38 |
| Original match detail records | 444 |
| Normalized individual findings | 392 |
| Source pointer conservation | 392/392 (100%) |
| Filtered records retained through original report reference | 218/218 |
| Candidate units with grouping | 38 |
| Candidate units without grouping | 392 |
| Original report bytes | 3,340,368 |
| Readable inventory bytes | 1,868,790 |
| Readable inventory reduction | 44.05% |
| Compact inventory bytes | 1,293,824 |
| Compact inventory reduction | 61.27% |
| Readable inventory without grouping bytes | 1,943,092 |
| Existing contract tests passed | 12/12 |
| Existing SAST reducer tests passed | 14/14 |
| New SCA reducer tests passed | 14/14 |
| Total tests passed | 40/40 |

Reduction = (1 - output bytes / original bytes) × 100.

Detection conservation = correctly referenced original active matches / original active matches × 100.

The reduction is lower than the SAST reduction because the Grype input is already compact and contains a large amount of per-match evidence that needs to be preserved. The common schema also repeats some package metadata across individual findings. These results measure the size of the internal inventory, not the size or token cost of an actual LLM request.

The 38 groups are candidate remediation units, not confirmed unique vulnerabilities or independent fixes. The largest groups contain 57 findings, so the selector may need to limit or split the context for an individual remediation attempt.

## Limitations and next iteration

The reducer supports the Grype native JSON profile used in this research; it is not a general validator for every Grype release. Source pointers and IDs are scoped to this original report, not stable across scans or commits The inventory contains untrusted text and package paths and should remain internal until sanitization is implemented. No new scan, LLM request, dependency update, rebuild or patch validation was performed in this iteration.
z1
## References

- ICT Research Methods, Prototyping (Workshop): https://www.ictresearchmethods.nl/workshop/prototyping/
- ICT Research Methods, Component test (Lab): https://v2.ictresearchmethods.nl/lab/component-test/
- ICT Research Methods, Unit test (Lab): https://v2.ictresearchmethods.nl/lab/unit-test/
- Anchore, Working with JSON (Library reference [8]): https://oss.anchore.com/docs/guides/vulnerability/json/
- Anchore, Filter scan results (Library reference [10]): https://oss.anchore.com/docs/guides/vulnerability/filter-results/
- JSON Schema, Combining schemas: https://json-schema.org/understanding-json-schema/reference/combining
