# Architecture Design — LLM-based DevSecOps Remediation

## 1. Objective and scope

For SQ3, I want to design a remediation stage that connects the SAST, SCA and DAST scanners with an LLM and the GitHub repository. The system should reduce the report information, preserve the original evidence, select the context required for a remediation and validate the proposed changes before they are accepted. I will start with L1 (assisted pull request), keeping human review as the merge decision. The architecture is designed to evaluate different autonomy levels, not to assume that automatic deployment is safe.

The input requirements come from SQ1 (`../01-library/input-requirements.md`). Guardrails in this design are provisional engineering controls; SQ2 practitioner evidence is still needed to justify the final autonomy policy. 

## 2. Target architecture (TO-BE)

[pending to do]

### 2.1 Components and responsibilities


## 3. Data contracts and mapping

I use three schema files in `schemas/`. `finding.schema.json` defines an individual detection with common fields and a strict SAST/SCA/DAST `details` variant. `inventory.schema.json` stores finding records with source references, report metadata and candidate units. `remediation-request.schema.json` contains the selected, sanitized findings and context, not the original audit metadata or all findings.

| Common information | Semgrep | Grype | ZAP | Contract |
| --- | --- | --- | --- | --- |
| Identity | `ruleId` | `vulnerability.id`, `namespace` | `alertRef`, `pluginid` | `identifiers[]` and local `finding_id` |
| Description | `message.text` | `vulnerability.description` | `alert`, `desc` | `title`, `description` |
| Native severity | result `level` or rule default | `vulnerability.severity` | `riskcode` | `severity.scale/value/native_code/source` |
| Reliability | confidence tags | `matchDetails[].type` | `confidence` | `reliability.kind/values/native_code` |
| Classification | CWE/OWASP tags | `vulnerability.cwes[]` | `cweid`, `wascid` | `classifications[]` |
| Location and evidence | file, span, snippet | artifact, locations, match details | site, route, HTTP method, parameter, evidence | `details` variant |
| Remediation | message; rule help on demand | `vulnerability.fix` | `solution` | `guidance`, SCA `details.fix` |
| Provenance | run/result/location + rule | match index | site/alert/instance index | inventory `source_ref` and `reports[]` |

Missing scalar fields are null; unavailable lists are empty. No missing classification or confidence is invented. 

### 3.1 Record granularity and grouping

| Scanner | Individual detection | Grouping rule | Expected corpus observation |
| --- | --- | --- | --- |
| SAST | One SARIF result location, with result and rule references | Related code regions and compatible rules; never proximity alone | 11 raw results / 11 locations, 9 candidate groups in existing reducer output |
| SCA | One active Grype match | Artifact identity within one report/scan, not CVE alone; retain individual fix constraints | 392 active matches, 38 candidate artifact groups reported in SQ1; 218 ignored matches separately retained |
| DAST | One ZAP alert instance, with parent alert reference | Site + alertRef within one scan; systemic flag is a hint, not proof of shared cause | 81 instances in 24 alert groups |

`raw_result_count` counts native top-level results (SARIF results, active Grype matches, or ZAP alert groups); `active_detection_count` counts locations, active matches or instances respectively. These are corpus expectations, not implemented SCA/DAST reducer results. Each active detection must belong to exactly one candidate unit in this initial design. Group membership is not proof of a shared root cause and does not change the original denominator. No automatic cross-scanner deduplication in V1. SCA fixes must satisfy all applicable constraints; an individual listed fixed version is not a guaranteed compatible update.

### 3.2 Source identity and reproducibility

Use the SHA-256 of exact raw report bytes and a JSON Pointer to the original detection (plus parent/result/rule pointers). A deterministic ID may be derived from the report digest and pointer. The ID is stable for the same report, not a cross-commit vulnerability identity. For comparison after a patch, match scanner-native attributes and relevant locations/components/operations and manually review ambiguous matches. Record rule sets, scanner and DB versions, image digest, target, run ID and commit; keep diagnostic and ignored-match evidence locally. Historical artifacts with unverified provenance must be labelled unknown. Do not equate the commit that stores an artifact with the commit that was scanned. For a live remediation, establish the exact source revision and reject mixed/unknown baselines.

## 4. Requirements traceability

| Requirement (SQ1) | Design mapping | Minimum implementation test |
| --- | --- | --- |
| IR-01 | Finding common fields and typed severity/reliability | Compare native metadata against original report, including nulls. |
| IR-02 | Scanner-specific `details`, `guidance` and fix info | Verify source spans, package versions/locations and HTTP operation evidence. |
| IR-03 | Deterministic adapters; individual IDs plus `remediation_units[]`; schema | Count and compare source pointer coverage; no duplicate IDs; each detection belongs once; identical input gives identical output. |
| IR-04 | `reports[]`, SHA-256, source pointers and execution manifest; original ignored matches | Recompute hashes, resolve all pointers, verify report/commit/status and fail closed on invalid or incomplete inputs. |
| IR-05 | Unit selector and repository/HTTP context builder; request schema | Correct group membership, no unrelated findings, incomplete context is blocked. |
| IR-06 | Secret redaction, path allowlist, untrusted text separation, isolated controller and external permission policy | Synthetic secret and injection tests, path traversal / unsafe diff rejection; no model access to write credentials. |
| IR-07 | Baseline identity, candidate revision and comparable validation pipeline | Rebuild, functional checks, target re-scan and cross-scanner delta; unknown coverage is not success. |

## 5. Trust boundaries and controls (proposed)

- Reports, code, HTTP content and model responses are untrusted data. Structured JSON and prompt delimiters help with parsing but are not security boundaries. Treat the LLM output as a suggestion. The model has no shell, repository write token, deploy credential or ability to change authorization.
- Use read-only scanning/context jobs and a separate trusted PR controller with only the required permissions. Disable unneeded issue-writing. Pin reviewed actions and scanner/container versions or digests. Do not execute arbitrary model-generated commands or workflows.
- Normalize and resolve file paths inside the checked-out revision, reject absolute repository write paths, traversal, symlink escapes, modifications outside approved files and changes to workflow/policy/validation tests. Validate candidate diff against exact base revision. Run untrusted candidate code in isolated disposable runners without sensitive credentials or production access. Restrict network and resource use as practical.
- Sanitize secrets and sensitive HTTP data before transmission, and use synthetic credentials for tests. Record redaction outcome and model/configuration without logging sensitive prompt content. A redaction failure or insufficient context blocks the request. Model output should be screened again before publication.
- Distinguish scanner completion from finding-based thresholds. Preserve warnings and scope limitations; absent findings after a failed scan or an inaccessible endpoint do not demonstrate repair. Do not give the model authority to suppress scanner rules or change thresholds.

Sources: OWASP LLM Prompt Injection Prevention Cheat Sheet (existing reference [4]) https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html; GitHub Actions Secure use reference https://docs.github.com/en/actions/reference/security/secure-use; NIST SP 800-218 (SSDF v1.1) https://csrc.nist.gov/pubs/sp/800/218/final. These support the design principles, not certification or proof of a safe autonomy level.

## 6. Autonomy policy (target, not demonstrated)

| Level | Agent behavior | Decision control |
| --- | --- | --- |
| L0 Advisory | Explain and suggest remediation | Human writes and applies the change. |
| L1 Assisted PR | Generate candidate diff; trusted controller may apply it in a branch and open a draft PR | Mandatory human review and merge; failed/unknown validation is recorded and routed for review, not auto-merged. |
| L2 Conditional merge | Same patch-generation mechanism | Future external policy allows merge only if required tests, comparable scans, security threshold and scope checks pass; uncertain cases require human review. |
| L3 No remediation gates | Experimental comparison only | Disposable isolated lab with no production/main access; outer containment remains mandatory. No production deployment. |

## 7. Planned CI/CD implementation and testing

## 8. Implemented architecture (AS-IS, snapshot 5 December 2026)

[to do]