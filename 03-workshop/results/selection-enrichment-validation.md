# Selection and context enrichment implementation and first validation

## Objective and approach

Based on `01-library/report-format-analysis.md`, Sections 5.4 and 5.5, IR-05 and ADR-007 (Option C), I implemented a selector and a context collection component for the common inventory. I want to preserve the complete selected remediation unit and retrieve only the repository information relevant to it. This is a Workshop prototyping activity for SQ3, supported by Lab component and unit tests. I do not evaluate patch quality or autonomy at this stage.

## Pilot selection

I used purposive sampling: one candidate unit per scanner, selected before attempting any LLM repair. The three cases exercise different data and context requirements rather than represent all 71 units or rank scanners by severity. The exact case identifiers, unit IDs, rationales, file ranges, file blob hashes, proposed functional expectations and scope of allowed modifications are recorded in `examples/pilot-units.json`. The plan is tied to the SHA-256 of the current combined inventory. The same plan can be reused for each autonomy condition later, provided that the scanned revision and context are first established. This is a pilot, not the final SQ4 evaluation sample.

| Case | Native finding/group | Native severity | Findings | Reason |
| --- | --- | --- | ---: | --- |
| sast-sqli | Three SQL-related Semgrep rules, app.py lines 51–52 | error (SARIF) | 3 | Test complete selection of a code-region group and retrieval of the containing function, imports and DB setup. Rule detections are not three independently confirmed vulnerabilities. |
| sca-flask | Flask 2.3.3, GHSA-68rp-wp8r-4726 | Low (Grype) | 1 | Test direct dependency context from the manifest and image build, rather than a transitive OS package. Severity is not the selection criterion. |
| dast-csp | CSP Header Not Set, alertRef 10038-1 | Medium (ZAP) | 5 | Test systemic multi-instance evidence and a candidate shared response configuration. |

## Implementation

`select-findings.py` reads `artifacts/normalized-corpus/normalized-findings.json` and reuses the combination component's schema and membership validation. It lists units with optional scanner/native-severity filters and selects one exact unit ID or a pinned pilot case. It returns the original unit, selected finding records and their source references, the associated report metadata, inventory hash and baseline identity. It does not re-group, rank across native scales, or copy unrelated findings. It relies on the earlier combiner for raw-report integrity checks; it does not re-run the raw pointer audit. The original inventory is not modified.

`enrich-context.py` reselects the unit from the original inventory and compares the complete selection before collecting context. A reviewed local plan defines the specific paths and inclusive line ranges to retrieve. It reads actual UTF-8 content rather than just filenames, checks each file against the reviewed Git blob SHA, rejects unsafe paths, symlink paths, missing or changed files, invalid ranges, over-limit content and unreviewed allowed paths. It does not execute the application or follow links. The plan and checked-out root must be trusted by the controller; these checks are not a sandbox or defense against concurrent filesystem changes. The path allowlist is a proposed patch scope, not an authorization for a model to write files.

The selected SAST context contains imports/initialization, database setup and the complete affected handler. The selected SCA context contains the complete requirements manifest and Dockerfile, plus Flask initialization and startup snippets; the allowed patch path is restricted to requirements.txt. The selected DAST context contains app initialization, the index and XSS handlers, and startup code; the original alert evidence remains in the selected findings. No additional HTTP request/response messages are invented, and `context.http_evidence` remains empty. The app has no explicit robots.txt or sitemap.xml routes; I need to check the original target response behavior before asserting a root cause. The proposed expectations are not executed tests. For this prototype the mappings are human-reviewed, not automatically inferred from CVEs or URLs.

The enriched output is an internal draft using the `path`, `start_line`, `end_line`, `content`, `http_evidence` and `functional_expectations` fields already defined by the remediation request contract. It deliberately does not conform to the final request schema: `context.status` is `incomplete`, `baseline_commit` is null, `llm_ready` is false, and audit metadata remains present. The context snapshot commit identifies the reviewed files, not the scanned application revision. Sanitization, context sufficiency review, provenance verification and final request construction are still required. SAST context includes synthetic credentials; do not commit generated outputs, log their content or send them to an LLM.

## Requirements and acceptance evidence

| Requirement | Implementation | Result |
| --- | --- | --- |
| IR-01 / IR-02 | Preserve selected native finding fields and evidence; add actual file content | 9/9 selected records unchanged; all 11 requested context fragments reproduced exactly |
| IR-03 | Exact unit selection; deterministic output, no new grouping | 3/3 selected units; no unrelated findings |
| IR-04 | Inventory hash, source references and reviewed file blob identities | Partial; scan commit/run provenance remains unknown |
| IR-05 | Unit selection and scanner-specific file/context collection | Partial; selection and reviewed context retrieval pass; sufficiency and final request pending |
| IR-06 | Local-only drafts, restricted paths, fail-closed read checks | Partial; sanitization and external authorization remain pending |
| IR-07 | Proposed functional expectations and candidate allowed paths | Pending execution, patch validation and comparable re-scans |

## First run results

| Metric | SAST | SCA | DAST |
| --- | ---: | ---: | ---: |
| Selected findings | 3 | 1 | 5 |
| Selection bytes | 8,385 | 4,870 | 14,497 |
| Unique source files | 1 | 3 | 1 |
| Context fragments | 3 | 4 | 4 |
| Actual context text bytes | 874 | 704 | 1,273 |
| Enriched draft bytes | 8,880 | 5,541 | 14,930 |
| Ready for LLM | No | No | No |

## References

- `01-library/report-format-analysis.md`, Section 5.4–5.5 and references [2], [3], [4], [17].
- Antal et al. (2025), Identifying Helpful Context for LLM-based Vulnerability Repair: A Preliminary Study. https://doi.org/10.1145/3756681.3757078
- ZAP, Generate Fix Prompt: https://www.zaproxy.org/docs/desktop/addons/common-library/generate-fix-prompt/
- ICT Research Methods, Prototyping (Workshop): https://www.ictresearchmethods.nl/workshop/prototyping/
- ICT Research Methods, Component test (Lab): https://v2.ictresearchmethods.nl/lab/component-test/
- ICT Research Methods, Unit test (Lab): https://v2.ictresearchmethods.nl/lab/unit-test/
