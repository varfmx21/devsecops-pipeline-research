# LLM Remediation Input Requirements

## 1. Objective

Based on the findings from `report-format-analysis.md`, Sections 2–5, I consolidated the 18 scanner-specific requirements into seven common requirements for the preprocessing and remediation input. These requirements define what the system needs to support, not the final JSON structure or autonomy policy. The original scanner-specific requirements remain the detailed source of evidence.

## 2. Consolidated requirements and minimum validation

| ID | Requirement | Derived from | Minimum acceptance check |
| --- | --- | --- | --- |
| IR-01 | Preserve the scanner identity, native finding identifiers, description, original severity or risk, available reliability information and security classifications. Represent unavailable values explicitly. | SAST-R01; SCA-R01; DAST-R01; Section 5.2 | Compare fields against original reports. |
| IR-02 | Preserve the affected location or component, relevant evidence and available remediation guidance, including scanner-specific fields required for the selected finding. | SAST-R02; SCA-R01, R02; DAST-R02; Sections 5.2–5.3 | Verify scanner-specific information. |
| IR-03 | Reduce redundant data deterministically and group related findings without losing their individual identities and evidence. Use a common validated representation with scanner-specific fields.  | SAST-R03; SCA-R03; DAST-R03; Sections 5.1–5.3 | Detection conservation and deterministic output. |
| IR-04 | Retain original reports, run and target metadata, diagnostic information, and filtered matches with reasons for traceability. | SAST-R04, R06; SCA-R04; DAST-R04 | Resolve every processed record to its source. |
| IR-05 | Support selecting a remediation unit and adding relevant repository or HTTP context according to the scanner type. Mark incomplete context explicitly and exclude unrelated findings from the request. | SAST-R05; SCA-R05; DAST-R05; Section 5.4 | Maybe, generate scanner-specific remediation requests. |
| IR-06 | Sanitize sensitive information before transmission, treat report and repository content as untrusted data, and keep authorization and execution controls outside the model. | SAST-R06; SCA-R06; DAST-R06; references [3, 4] in report-format-analysis.md | Test synthetic secrets and untrusted input. |
| IR-07 | Support validation of candidate patches by retaining the baseline and target information needed for functional tests and comparable re-scans, including rebuilding the application or image where needed. | SAST-R04; SCA-R06; DAST-R06; Sections 2.2, 4.2 and 5.4 | Compare the selected baseline finding(s) with post-patch evidence |

Source: `report-format-analysis.md`, Sections 2.5, 3.7, 4.5 and 5. References are kept in that document to avoid duplicating the bibliography.
