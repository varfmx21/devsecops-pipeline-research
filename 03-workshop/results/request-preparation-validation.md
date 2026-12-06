# Minimal sanitization and remediation request preparation

## Objective and approach

Based on IR-05, IR-06, ADR-007 and the trust boundaries in `architecture.md`, I implemented two small local components to prepare the selected and enriched pilot units for the remediation agent. I kept the existing finding, inventory and remediation-request schemas.

## Implementation

`sanitize-context.py` reads an enriched-unit draft and creates a separate sanitized-unit draft. I apply a small set of regular expressions to textual values in the potential request payload, including finding descriptions/evidence and context files: quoted credential assignments, the synthetic SQL seed password, common HTTP credential headers and selected key/token formats. Detected values are replaced with `[REDACTED]`. I reject private key material and detected sensitive values in identity or scope fields rather than silently changing those fields. I record only counts by rule, not secret values. The output excludes internal audit metadata and remains local and not LLM-ready. The original draft remains unchanged.

`build-request.py` reconstructs the selection and reviewed context using the existing scripts and compares the sanitized draft with the independently reproduced result. This checks consistency rather than trusting a mutable `llm_ready` flag. It builds the existing request fields, including the selected findings, file contents, functional expectations, allowed paths and patch task. An offline preview keeps `baseline_commit` unchanged, context status `incomplete`, and an explicit `llm_ready: false` wrapper with blockers. A preview is intentionally invalid against the final request schema and must not be sent to a provider.

Final mode requires a common non-null scanned commit, completed scan metadata and run IDs, a reviewed context snapshot tied to that commit, and explicit human confirmation of context, redaction and trusted workflow evidence. It checks original report hashes and source pointers and validates the compact request using the committed JSON Schema. The human confirmation is not proof of provenance by itself: trusted workflow evidence must be verified independently. No network calls, patch execution, credentials or repository write access are implemented here.

## Requirements and acceptance evidence

| Requirement | Implementation | Result |
| --- | --- | --- |
| IR-01 / IR-02 | Retain selected IDs and evidence; redact detected sensitive text only | All 9 selected pilot findings unchanged; 11 context fragments retained; pass for these cases |
| IR-03 | Deterministic reconstruction and compact serialization | Repeated preview identical; pass |
| IR-04 | Match inventory and source snapshot, recheck report hashes and pointers in final mode | Actual baseline remains unknown; partial |
| IR-05 | One unit per request, context sufficiency review and schema gate | Three previews; final schema branch tested using simulated metadata only; partial |
| IR-06 | Basic redaction, restricted scope, no transmission, reject unreviewed/unknown baseline | Synthetic credential tests pass; partial, no comprehensive sanitizer or injection defense |
| IR-07 | Retain functional expectations and patch scope | Post-patch validation pending |

## First run results

| Metric | SAST SQL-related | SCA Flask | DAST CSP |
| --- | ---: | ---: | ---: |
| Selected findings | 3 | 1 | 5 |
| Context fragments | 3 | 4 | 4 |
| Redactions matched by current rules | 1 | 0 | 0 |
| Sanitized draft bytes | 7,976 | 4,931 | 13,707 |
| Compact offline preview bytes | 6,258 | 3,828 | 10,634 |
| Final request allowed on actual corpus | No | No | No |

## Limitations and next iteration

I deliberately limited sanitization to the pilot corpus and common detectable patterns in this V1 prototype. It is not a comprehensive secret scanner, PII detector, prompt-injection defense or production security boundary. Encoded, unlabeled, repeated or unknown-format secrets can be missed; the rules may also redact non-sensitive data. Human review of all data intended for external transmission is necessary. A later iteration should integrate dedicated secret scanning and redaction tools, field-aware HTTP/URL and PII sanitization, test false positives and false negatives against an expanded synthetic corpus, and enforce a fail-closed transmission gate in the trusted agent/controller.

## References

- `01-library/input-requirements.md` (IR-05, IR-06); `03-workshop/architecture.md` sections 3.2 and 5; ADR-007.
- OWASP, LLM02:2025 Sensitive Information Disclosure: https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/
- OWASP, Prompt Injection Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html
- ICT Research Methods, Prototyping: https://www.ictresearchmethods.nl/workshop/prototyping/
- ICT Research Methods, Component test: https://v2.ictresearchmethods.nl/lab/component-test/
- ICT Research Methods, Unit test: https://v2.ictresearchmethods.nl/lab/unit-test/
- DeepSeek Chat Completions API (planned integration): https://api-docs.deepseek.com/api/create-chat-completion/
