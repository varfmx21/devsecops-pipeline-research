# Common inventory implementation and first validation

## Objective and approach

Based on the cross-scanner analysis in `01-library/report-format-analysis.md`, the input requirements and ADR-007 (Option C), I implemented a component to combine the three normalized inventories into a common inventory. The objective is to provide a single input for the selection component while preserving the original findings, candidate remediation units and audit references.

## Implementation

Inputs: `artifacts/normalized-corpus/sast-inventory.json`, `sca-inventory.json` and `dast-inventory.json` from the same directory.

Output: `artifacts/normalized-corpus/normalized-findings.json`, conforming to the existing inventory and finding schemas (version 1.0.0).

The component validates each inventory with the committed JSON schemas, checks that exactly one inventory per scanner is supplied and that the repositories and known scan commits are compatible.

## Requirements and acceptance evidence

| Requirement | Implementation | Result |
| --- | --- | --- |
| IR-01 | Preserve individual native metadata without changes | Exact record comparison, 484/484; pass |
| IR-02 | Preserve locations, component information, evidence and guidance | All normalized finding objects unchanged; pass for integration |
| IR-03 | Common inventory, deterministic serialization, no new grouping | 484 findings, 71 units, exact membership and schema validation; pass for integration |
| IR-04 | Original report hashes, complete source pointer coverage and retained audit metadata | 3/3 hashes, 484 primary pointers and 1,752 related pointers resolved; 218 ignored matches accessible; partial (scan provenance unknown) |
| IR-05 | Common input for later unit selection | All unit IDs and memberships retained; selection and enrichment pending |
| IR-06 | Local-only processing, restricted report paths and rejection of invalid input | Component checks pass; sanitization and authorization pending |
| IR-07 | Retain baseline evidence for future validation | Post-patch validation pending |

## First run results

| Scanner | Input findings | Combined findings | Input units | Combined units |
| --- | ---: | ---: | ---: | ---: |
| SAST | 11 | 11 | 9 | 9 |
| SCA | 392 | 392 | 38 | 38 |
| DAST | 81 | 81 | 24 | 24 |
| Total | 484 | 484 | 71 | 71 |

| Metric | Result |
| --- | ---: |
| Input inventories / original reports | 3 / 3 |
| Finding conservation | 484/484 (100%) |
| Candidate unit conservation | 71/71 (100%) |
| Original report hashes verified | 3/3 |
| Source pointer conservation | 484/484 (100%) |
| Related pointers resolved | 1,752 |
| Ignored SCA matches accessible for audit | 218 |
| Sum of readable input inventory bytes | 2,196,277 |
| Combined readable inventory bytes | 2,195,719 |
| Readable size reduction | 0.03% (558 bytes) |
| Sum of compact input inventory bytes | 1,551,785 |
| Combined compact inventory bytes | 1,551,303 |
| Compact size reduction compared to compact inputs | 0.03% (482 bytes) |
| Existing tests passed | 54/54 |
| New combination tests passed | 14/14 |
| Total tests passed | 68/68 |

## Limitations and next iteration

The combiner supports the three report profiles and the current schemas. It assumes audit references point to their corresponding report; external audit references are not supported in this prototype. The tests verify preservation of normalized records, complete source-pointer coverage and resolvability, not the semantic correctness of every normalized field (which is addressed by the reducer tests). 

## References

- ICT Research Methods, Prototyping (Workshop): https://www.ictresearchmethods.nl/workshop/prototyping/
- ICT Research Methods, Component test (Lab): https://v2.ictresearchmethods.nl/lab/component-test/
- ICT Research Methods, Unit test (Lab): https://v2.ictresearchmethods.nl/lab/unit-test/
- JSON Schema, Modular JSON Schema combination: https://json-schema.org/understanding-json-schema/structuring
- IETF, RFC 6901, JSON Pointer: https://www.rfc-editor.org/rfc/rfc6901
