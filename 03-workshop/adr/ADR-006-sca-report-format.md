# ADR-0006: Choose Grype native JSON for SCA remediation

Status: Proposed

Context: The SCA preprocessing component needs to extract the affected package, installed version, fixed versions and vulnerability evidence for the LLM. The initial workflow uses Grype SARIF, but some important information is inside human-readable fields and some severity information is simplified. In the comparison documented in the Library research, both formats contain the same 392 active matches, but the native JSON report also preserves 218 filtered matches and their exclusion reasons.

Options:
- (A) Use SARIF as the SCA preprocessing input. Standard format and smaller original report (1,699,508 bytes), but requires joining rule metadata and extracting some information from text.
- (B) Use Grype native JSON as the SCA preprocessing input. Provides structured package, fix and match information, but the original file is larger (3,340,368 bytes) and the parser is specific to Grype.

Decision: Proposed option (B). I will use native JSON as the input for the SCA reducer because the package identity, original severity, fix versions and matching evidence can be extracted from structured fields. SARIF can still be generated if needed for security reporting (option A), but it is not required as an input for the LLM.

Consequences:
- (+) Less dependency on the formatting of human-readable descriptions when extracting remediation information.
- (+) Better preservation of original severity, package identity and filtered match information.
- (-) Larger baseline artifact and dependency on the Grype-specific JSON structure.
- (-) Requires a deterministic reducer, format validation and version-compatible tests.
- (-) The format comparison does not demonstrate lower token consumption or better remediation results yet.

Evidence:
- `research/01-library/report-format-analysis.md`, Sections 3.3–3.7.
- Grype SARIF and native JSON comparison artifacts.
- Anchore, Understanding Grype results: https://oss.anchore.com/docs/guides/vulnerability/interpreting-results/
- Anchore, Working with JSON: https://oss.anchore.com/docs/guides/vulnerability/json/
- Anchore, Filter scan results: https://oss.anchore.com/docs/guides/vulnerability/filter-results/