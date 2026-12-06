# ADR-007 — Common Finding Representation

Status: Proposed (Option C)

Context: Semgrep SARIF, Grype native JSON and ZAP Traditional JSON represent different types of security findings. The analysis in `01-library/report-format-analysis.md`, Sections 5.1–5.5, identified common information categories and scanner-specific evidence. The remediation component needs a consistent interface but should not receive unrelated findings or lose the original detection evidence (IR-01 to IR-06).

Options:
- (A) Independent scanner representations. Simple initially, but the remediation agent must understand three different structures.
- (B) Single aggregated LLM input. Common format, but the model receives unrelated findings and a larger context.
- (C) Common representation with selective remediation. The scanner adapters use the same core structure and scanner-specific details. A separate selection step builds the request for the LLM.

Decision: I propose option (C). The common inventory will contain individual findings and references to candidate remediation units. The LLM will receive only one selected unit with its relevant sanitized context. I will preserve the original severity and reliability scales, without automatically merging findings from different scanner types.

Consequences:
- (+) The remediation agent does not need to parse three native report formats.
- (+) Each original detection remains traceable even when findings are grouped.
- (+) Selection and context enrichment can be evaluated independently of autonomy.
- (-) Each scanner needs an adapter and compatibility tests; grouping may still produce incorrect candidate units.
- (-) The inventory may repeat metadata; a unified file does not guarantee smaller prompts or better remediation.
- (-) Schema validation checks structure, not the correctness of a vulnerability, the completeness of evidence or the safety of a patch.

Evidence:
- `01-library/report-format-analysis.md`, Sections 2–5 (especially 5.1–5.4 and references [1], [2], [19], [20]).
- `01-library/input-requirements.md`, IR-01–IR-07.
- ADR-006 (Grype native JSON).
- JSON Schema: https://json-schema.org/understanding-json-schema/reference/combining and https://json-schema.org/draft/2020-12/json-schema-core

Validation: Check source references and record conservation, schema validity, deterministic output, grouping membership, selected context and sensitive-data handling. Then evaluate token consumption, fix rate, functional integrity and security delta in Lab. No safe autonomy level is established by this decision alone.
