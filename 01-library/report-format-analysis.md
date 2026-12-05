# 1. Objective and evaluation criteria


## 1.1 Purpose of report preprocessing

In this report, I am going to analyze the structure and content of each report that each tool (SAST, DAST and SCA) proveides from the ci/cd pipleine from my github repositorie for the purpose of identify what relevant information is important for the LLM remediaton, search rendundant sections and content along each report and maybe if the information need to apply some other information to be riched in content for the LLM.

## 1.2 Field evaluation criteria

To determine each criteria of the content of each report, my methodology is making questions for each campo based on my situation.

In Identifying Helpful Context for LLM-based Vulnerability Repair: A Preliminary Study (Antal et al., ACM / arXiv 2025). shows how the different methods to pass information to the LLM like (CWE, CWE + description CVE, source code) and how measured is the result and remediation and whom are only wasting tokens without imporving the results. Others laws and standards like (SOC 2, PCI-DSS, ISO 27001, CRA) needs to have who/where, what version and what risk desicion take for a vulnerability or something else.

FOr this i conlude with these questions:

| Criteria | Evaluation question |
| --- | --- |
| Remediation relevance | Does the field contribuite to understanding or remediating the vulnerability? |
| Redundancy | Is the information already represented elsewhere in the report? |
| Traceability | Is the field required for auditing? |
| Processing requirements | Does the field require transformation before consuming the LLM? |
| Security and privacy | Could the filed expose sensistive information or introduce security risks? |

With these i can make a classification in my tables defining what to do in every campo:

| classification | description |
| --- | --- |
| KEEP | relevant information retained for LLM |
| TRANSFORM | relevenat information requiring extraction, noramlization or agregation |
| AUDIT ONLY | Information retained for trace and reproducibility but not include for the LLM input |
| OMIT | rendundant or irrelevant information exclude from this case |

## 1.3 Baseline corpus and scope

I am doing this investigation from the analysis from the reports generated in my cicd pipeline.

| Tool | Scanner type | report format | app target | ci/cd pipleine code from github actions |
| --- | --- | --- | --- | --- |
| Semgrep | SAST | SARIF v2.1.0 | target-app from this repository | #9 |
| Grype | SCA | SARIF 2.1.0 | target-app from this repository | #9 |
| OWASP ZAP | DAST | traditional JSON | target-app from this repository | #9 |

## 2. SAST — Semgrep


### 2.1 Structural Anatomy


```text
❯ jq -r '
  [paths as $p | {
    path: ($p | map(if type == "number" then "[]" else "." + tostring end) | join("") | gsub("\\.\\[\\]"; "[]")),
    type: (getpath($p) | type)
  }]
  | unique_by(.path)
  | .[]
  | "\(.path)  (\(.type))"
' 03-worshop/artifacts/baseline-corpus/sast/semgrep.sarif
.$schema  (string)
.runs  (array)
.runs[]  (object)
.runs[].invocations  (array)
.runs[].invocations[]  (object)
.runs[].invocations[].executionSuccessful  (boolean)
.runs[].invocations[].toolExecutionNotifications  (array)
.runs[].invocations[].toolExecutionNotifications[]  (object)
.runs[].invocations[].toolExecutionNotifications[].descriptor  (object)
.runs[].invocations[].toolExecutionNotifications[].descriptor.id  (string)
.runs[].invocations[].toolExecutionNotifications[].level  (string)
.runs[].invocations[].toolExecutionNotifications[].message  (object)
.runs[].invocations[].toolExecutionNotifications[].message.text  (string)
.runs[].results  (array)
.runs[].results[]  (object)
.runs[].results[].fingerprints  (object)
.runs[].results[].fingerprints.matchBasedId/v1  (string)
.runs[].results[].locations  (array)
.runs[].results[].locations[]  (object)
.runs[].results[].locations[].physicalLocation  (object)
.runs[].results[].locations[].physicalLocation.artifactLocation  (object)
.runs[].results[].locations[].physicalLocation.artifactLocation.uri  (string)
.runs[].results[].locations[].physicalLocation.artifactLocation.uriBaseId  (string)
.runs[].results[].locations[].physicalLocation.region  (object)
.runs[].results[].locations[].physicalLocation.region.endColumn  (number)
.runs[].results[].locations[].physicalLocation.region.endLine  (number)
.runs[].results[].locations[].physicalLocation.region.snippet  (object)
.runs[].results[].locations[].physicalLocation.region.snippet.text  (string)
.runs[].results[].locations[].physicalLocation.region.startColumn  (number)
.runs[].results[].locations[].physicalLocation.region.startLine  (number)
.runs[].results[].message  (object)
.runs[].results[].message.text  (string)
.runs[].results[].properties  (object)
.runs[].results[].ruleId  (string)
.runs[].tool  (object)
.runs[].tool.driver  (object)
.runs[].tool.driver.name  (string)
.runs[].tool.driver.rules  (array)
.runs[].tool.driver.rules[]  (object)
.runs[].tool.driver.rules[].defaultConfiguration  (object)
.runs[].tool.driver.rules[].defaultConfiguration.level  (string)
.runs[].tool.driver.rules[].fullDescription  (object)
.runs[].tool.driver.rules[].fullDescription.text  (string)
.runs[].tool.driver.rules[].help  (object)
.runs[].tool.driver.rules[].help.markdown  (string)
.runs[].tool.driver.rules[].help.text  (string)
.runs[].tool.driver.rules[].helpUri  (string)
.runs[].tool.driver.rules[].id  (string)
.runs[].tool.driver.rules[].name  (string)
.runs[].tool.driver.rules[].properties  (object)
.runs[].tool.driver.rules[].properties.precision  (string)
.runs[].tool.driver.rules[].properties.tags  (array)
.runs[].tool.driver.rules[].properties.tags[]  (string)
.runs[].tool.driver.rules[].shortDescription  (object)
.runs[].tool.driver.rules[].shortDescription.text  (string)
.runs[].tool.driver.semanticVersion  (string)
.version  (string)

SARIF Root
├── version                                  ("2.1.0" — OASIS SARIF standard version)
└── runs[]                                   [1 run]
    └── runs[0]
        ├── invocations[]                    [1 execution telemetry record]
        │   └── invocations[0]
        │       ├── executionSuccessful      (Boolean: true — Scan success gate)
        │       └── toolExecutionNotifications[]  [2 parser warnings]
        │           ├── descriptor
        │           │   └── id               ("Syntax error" — Notification code)
        │           ├── level                ("warning" — Parser operational severity)
        │           └── message
        │               └── text             (Technical detail and file/line that failed to parse)
        │
        ├── results[]                        [11 raw detections]
        │   ├── ruleId                       (FK -> tool.driver.rules[].id)
        │   ├── message
        │   │   └── text                     (Contextualized risk explanation)
        │   ├── locations[]                  [1 physical location per finding]
        │   │   └── locations[0]
        │   │       └── physicalLocation
        │   │           ├── artifactLocation
        │   │           │   ├── uri          (Relative file path in the repo)
        │   │           │   └── uriBaseId    ("%SRCROOT%" — Repository root anchor)
        │   │           └── region
        │   │               ├── startLine    (Match start line, 1-based)
        │   │               ├── endLine      (Match end line, 1-based)
        │   │               ├── startColumn  (Start column, 1-based)
        │   │               ├── endColumn    (End column, 1-based)
        │   │               └── snippet
        │   │                   └── text     (Literal vulnerable code snippet)
        │   ├── fingerprints
        │   │   └── matchBasedId/v1          (Literal "requires login" in Semgrep OSS without cloud)
        │   └── properties                   ({} — Empty object in this output)
        │
        └── tool
            └── driver
                ├── name                     ("Semgrep OSS")
                └── rules[]                  [Full loaded rule catalog] * High noise
                    ├── id                   (PK — Hierarchical rule identifier)
                    ├── name                 (Exact duplicate of the id value)
                    ├── shortDescription
                    │   └── text             (Short title: "Semgrep Finding: <rule-id>")
                    ├── fullDescription
                    │   └── text             (Technical description of the vulnerability)
                    ├── help
                    │   ├── text             (Plain-text remediation + Pro banner)
                    │   └── markdown         (Markdown remediation + Pro banner + references)
                    ├── helpUri              (Direct URL to the rule's public registry entry)
                    ├── defaultConfiguration
                    │   └── level            ("error" — Default severity)
                    └── properties
                        ├── precision        ("very-high" — Declared rule precision)
                        └── tags[]           (Array: CWE, CONFIDENCE, OWASP 2017/2021/2025, "security")
```

### 2.2 Information availability

In this report Semgrep report contains 11 raw detections, each asociated with a security rule and a physiscal location within the source code. To identify if the report provides good content for the LLM, the content is evaluated trough five questions: what, where, why, and how to remediate and how to validate. I crete this wuestions because normally in the industry the anatomy of a good report its based on 4W: what, where, why and how.

| Question | Available information | SARIF fields | Missing information or limitations |
| --- | --- | --- | --- |
| **What?** What security issue has been detected? | Rule identifier, vulnerability description, severity, confidence, CWE and OWASP classifications. | `ruleId`, `message.text`, `defaultConfiguration.level`, `properties.tags` | Confirmation that the detection represents an actual vulnerability rather than a false positive. |
| **Where?** Where is the vulnerability located? | Relative file path, start and end lines, column positions and affected code snippet. | `artifactLocation`, `region`, `snippet.text` | Surrounding source code or logic, complete function scope and relationships with other files or functions. |
| **Why?** Why was the code identified as vulnerable? | Technical explanation of the detected security pattern, rule description and matched source code. | `message.text`, `fullDescription.text`, `snippet.text`, `ruleId` | The data flow, application-specific execution context and independent confirmation of exploitability. |
| **How?** How can the vulnerability be remediated? | Generic remediation guidance, rule documentation and recommended security practices. | `message.text`, `help.text`, `help.markdown`, `helpUri` | Application-specific (language code) implementation details like remediation from dependencies, etc... |
| **How to validate?** How can successful remediation be verified? | Original rule identifier, affected location, code evidence and scanner execution status, with this i have a baseline to validate later | `ruleId`, `locations`, `snippet.text`, `executionSuccessful` | Post-remediation scan results, functional tests, security tests and verification that no new vulnerabilities have been introduced. |

With this, this report provides sufficient information to identify an locate thr reported security issue and others remediation guidance,however this snippers and generic rules descriptions do not necesarilly provide enoguh context to generate a functionallt secure patch with the LLM-
Maybe additional source code context, application dependencies an fucntional requirements will be necesarilly for the LLM think how to remediate with enough context. This report give the baseline for a validating subsequent remediation attempts buit not demonstrate if the generated patch resolves the vulenarbility,maybe the patch make the vuln dessapear from the report but the logic is broken or introduce new ones.

### 2.3 Field Evaluation


Based on this information identified in the previous section i evaluate this section of the sarif reprot using the classification defined in 1.2.
The purpose is to identify wich information should be passed to the LLM, which needs transformation and wha tother only needsd for auditing or pipeline validation, the artifact as itself i will preserve as a basline artifact, so i am not going to delete but excluding it from processed representation for the LLM.

| SARIF Field | Classification | Rationale |
| ------------------------------------------ | -------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `version`, `$schema` | AUDIT ONLY | Required to identify and validate the report format, but not necessary for understanding the vulnerability. |
| `tool.driver.name`, `semanticVersion` | AUDIT ONLY | Identifies the scanner and its version for reproducibility. The scanner identity can also be retained once in the normalized report. |
| `invocations[].executionSuccessful` | AUDIT ONLY | Used by the pipeline to verify that the scanner completed its execution before processing the findings. |
| `invocations[].toolExecutionNotifications` | AUDIT ONLY | Provides information about scanner warnings and possible coverage limitations. It is not directly related to the remediation. |
| `rules[]` | TRANSFORM | Extract only the rules associated with detected findings instead of including all the complete rule catalog that is only noise and represent a lot of the file. |
| `rules[].id`, `results[].ruleId` | TRANSFORM | Used to associate each finding with its rule metadata. |
| `rules[].name` | OMIT | The name is identical to the rule identifier in all 334 rules of this report. |
| `rules[].shortDescription.text` | OMIT | Its a short description contains the rule identifier with a generic Semgrep Finding prefix. ONly noise and dont provide additional information of the vulnerability |
| `rules[].fullDescription.text` | OMIT | In 10 of the 11 detections, this description is identical to the result message. Only contains a more specfiic description on the affected description. |
| `rules[].help.text`, `help.markdown` | AUDIT ONLY | Both fields have the same rule description and contain additional promotional content or references. For the analyzed findings, the result message already provides the main technical description. |
| `rules[].helpUri` | AUDIT ONLY | Provides a reference to the original rule documentation. |
| `rules[].defaultConfiguration.level` | TRANSFORM | Extract the severity associated with the finding. In this report, severity is defined at rule level instead of result level. |
| `rules[].properties.tags` | TRANSFORM | Extract CWE identifiers, OWASP classifications and confidence levels. Generic tags such as security do not add relevant information. |
| `rules[].properties.precision` | AUDIT ONLY | All matched rules contain the same precision value, very-high, while their confidence tags differ. Precision should not be interpreted as the confidence of an individual finding. |
| `results[].message.text` | KEEP | Provides the technical explanation of the detected security issue and, in some cases, remediation guide or approach. |
| `artifactLocation.uri` | TRANSFORM | Identifies the affected file. The path maybe normalized and validated to ensure that it belongs to the target repository. |
| `artifactLocation.uriBaseId` | TRANSFORM | Used to idenityfi the relative file location. Once the repository-relative path has been resolved, this field is not required in the LLM. |
| `region.startLine`, `endLine` | KEEP | Identifies the affected source-code region and helps to view the code that needs remediation. |
| `region.startColumn`, `endColumn` | KEEP | Provides more precise information about the matched expression within a line of code. |
| `region.snippet.text` | TRANSFORM | Contains the code snippet required to understand the finding. Identical snippets can be deduplicated, and carefullly for the sensitive information needs to be sanitized before being processed to the LLM. |
| `fingerprints.matchBasedId/v1` | TRANSFORM | All 11 detections contain the same value, requires login. An alternative identifier is required to distinguish the findings within the baseline corpus. |
| `results[].properties` | OMIT | This object is empty in all 11 detections and does not provide additional information in this report. |

Reading the OASIS SARIF 2.1.0 standard [1], results can be associated with their corresponding rule definitions through the rule identifier. This allows me to extract the metadata of the rules associated with actual detections without passing the complete rule catalog to the LLM.

Antal et al. (2025) [2] investigated different types of context for LLM-based vulnerability repair and found that contextual information can influence repair performance. Based on this, I consider it important to preserve the vulnerability description, CWE identifiers and relevant code context instead of only providing the rule identifier.

Other thing to be carefully that is a security in LLMs is; OWASP identifies sensitive information disclosure and prompt injection as risks in LLM-based applications [3, 4]. Since source-code snippets may contain credentials (not suposed to) or untrusted content, the information extracted from the report should be sanitized and treated as data rather than instructions before being sent to the LLM to prrevent some prompt injection.

### 2.4 Corpus Observations


Analaysing the actual original Semgrep SARIF report to view if something is different or maybe a pattern of rendundacy, some limitations and information could affect the LLM

#### 2.4.1 Baseline report summary


| Metric | Value |
| --- | --- |
| Scanner | Semgrep OSS |
| Scanner version | 1.186.0 |
| Report format | SARIF 2.1.0 |
| Original report size | 638,377 bytes |
| Total rule definitions | 334 |
| Rules associated with detections | 11 |
| Rules without associated detections | 323 |
| Raw detections | 11 |
| Affected files | 4 |
| Scanner execution successful | True |
| Scanner execution warnings | 2 |

this detections are disrtibuited along this files:

| File | Detections |
| --- | --- |
| target-app/app.py | 7 |
| target-app/utils.py | 2 |
| target-app/Dockerfile | 1 |
| target-app/terraform/main.tf | 1 |

These values represent scanner detections and not confirmed or unique vulnerabilities.

#### 2.4.2 Rule catalog and description redundancy

The report contains 334 rule definitions, but only 11 of them are associated with actual detections. This means that 323 rules (96.71%) do not provide information for the remediation of this particular corpus.

| Observation | Result |
| --- | --- |
| Rule names identical to rule IDs | 334/334 |
| Short descriptions containing only a generic prefix and rule ID | 334/334 |
| Result messages identical to their corresponding full descriptions | 10/11 |
| Matched rules where help text repeats the full description | 11/11 |
| Empty result properties | 11/11 |

In the only case where the result message its differetn from the full description, the result message identifies the specific subprocess function instead of using a generic metavariable. This is why i choose the result message more appropiate as the main vulnerability description for the LLM.

Im going to reduce the rule catalog and extracting only the relevant metadata associated with each detection to decrese the noisy input for the LLM.

#### 2.4.3 Overlaping detections

I identified three detections related to SQL Injection within the same source-code region in target-app/app.py.

| Semgrep rule | Line | Reported CWE | Confidence |
| --- | --- | --- | --- |
| Django tainted SQL string | 51 | CWE-915 | LOW |
| Flask tainted SQL string | 51 | CWE-704 | MEDIUM |
| SQLAlchemy raw query execution | 52 | CWE-89 | LOW |

The first two detections refer to the same code snippet, while the third refers to the execution of the SQL query on the following line.

Searching about these i came up with these researches; Fry and Weimer (2013) proposed clustering related static analysis reports to reduce maintenance effort and support collective remediation [5]. Similarly, Schneider et al. (2022) investigated semantic clustering to identify related security findings [6].

Based on these studies, I propose a simplified, deterministic clustering approach using the affected file, overlapping or adjacent code regions, and compatible vulnerability patterns. When detections potentially share a common fix, they can be grouped into a single remediation unit while preserving their original evidence.

With this approach would reduce 11 detections to 9 potential remediation units. But this doesnt mean that the LLM canremediate this correctly, with rescan and testing we can ensure this.

#### 2.4.4 Context, security and scanner limitations.

Although all 11 detections contain a source code snippet, these snippets do not necessarily include the complete function or the dependencies required to understand the application logic.

For example, the SQL Injection-related detections contain recommendations associated with different frameworks. The LLM may require additional information about the database library actually used by the application to generate a compatible patch based on the app.

### 2.5 Derived Requirements

Based on the field evaluation and the observations obtained from the Semgrep report, I defined the following requirements for the SAST preprocessing component.

| ID | Requirement | Derived from |
|---|---|---|
| SAST-R01 | The system must preserve the vulnerability description, rule identifier, severity, confidence and available security classifications. | Sections 2.2, 2.3 and 2.4.4 |
| SAST-R02 | The system must preserve the affected file, code location and relevant source-code evidence. | Sections 2.2 and 2.3 |
| SAST-R03 | The system must reduce redundant report information and support the grouping of related detections without losing their original evidence. | Sections 2.4.2 and 2.4.3 |
| SAST-R04 | The system must maintain traceability to the original findings and preserve the original report for auditing and validation. | Sections 2.3 and 2.4.5 |
| SAST-R05 | The system should support additional source-code context when the information provided by the report is insufficient for remediation. | Sections 2.2 and 2.4.6; Antal et al. [2] |
| SAST-R06 | The system must validate scanner execution and sanitize sensitive information before sending the selected findings to the LLM. | Section 2.4.6; OASIS [1] and OWASP [3, 4] |

## 3. SCA — Grype

### 3.1 Structural Anatomy — SARIF

For the SCA part I am using Grype to analyze the SBOM generated from the container image of `target-app`. The report analyzed here is `grype.sarif`, generated in SARIF v2.1.0, using Grype 0.110.0.

Using the same `jq` command from Section 2.1 with the Grype report, I identified the following structure:

```text
SARIF Root
├── $schema
├── version                                  ("2.1.0")
└── runs[]                                   [1 run]
    └── runs[0]
        ├── tool.driver
        │   ├── name                        ("grype")
        │   ├── version                     ("0.110.0")
        │   ├── informationUri              (Grype repository)
        │   └── rules[]                     [390 rule definitions]
        │       ├── id                       (Vulnerability ID + package name)
        │       ├── name                     (Matcher name)
        │       ├── shortDescription.text    (Vulnerability, severity and package)
        │       ├── fullDescription.text     (Vulnerability description)
        │       ├── helpUri                  (Grype repository URL)
        │       ├── help
        │       │   ├── text                 (Package, version, fix, namespace, link)
        │       │   └── markdown             (Remediation metadata as a table)
        │       └── properties
        │           ├── purls[]              (Package URLs)
        │           └── security-severity    (Numeric score stored as a string)
        └── results[]                       [391 matches]
            ├── ruleId                       (FK -> tool.driver.rules[].id)
            ├── level                        (SARIF severity level)
            ├── message.text                 (Affected package, version and location)
            ├── locations[]                  [1 location object per match]
            │   ├── physicalLocation
            │   │   ├── artifactLocation.uri (Path inside the container)
            │   │   └── region               (All coordinates are 1 in this report)
            │   │       ├── startLine / endLine
            │   │       └── startColumn / endColumn
            │   └── logicalLocations[]
            │       ├── name                 (Package evidence path)
            │       └── fullyQualifiedName   (Image/layer reference and path)
            └── partialFingerprints
                └── primaryLocationLineHash
```

Different from Semgrep, in this report the rules are associated with vulnerability and package combinations, not a catalog of source-code detection rules. There are 390 rule definitions and 391 matches. All 390 rules are referenced by the results. The report does not include `invocations[]` or `executionSuccessful`.

| Metric | Value |
| --- | ---: |
| Scanner version | 0.110.0 |
| Original report size | 1,695,351 bytes |
| Rule definitions | 390 |
| Raw matches | 391 |
| Distinct advisory IDs (CVE/GHSA) | 192 |
| Distinct package name, version and type combinations | 37 |

These are scanner matches, not confirmed unique vulnerabilities or independent remediation tasks.

### 3.2 Information Availability

Using the same five questions from Section 2.2, I analyze what information Grype provides for the remediation of vulnerable components and what context will be necessary for the LLM.

| Question | Available information | SARIF fields | Missing information or limitations |
| --- | --- | --- | --- |
| **What?** | Vulnerability ID, description, package, severity and numeric security score. | `ruleId`, `shortDescription.text`, `fullDescription.text`, `help.text`, `level`, `properties.security-severity` | Confirmation that the vulnerability is exploitable in this application. |
| **Where?** | Package name, installed version, ecosystem, PURL and paths inside the image. | `properties.purls`, `help.text`, `message.text`, `physicalLocation`, `logicalLocations` | Which source manifest, dependency or Dockerfile instruction introduces the component. |
| **Why?** | Vulnerability description, advisory reference, matcher name and package evidence. | `fullDescription.text`, `help.text`, `rules[].name`, `locations` | Detailed matching constraints and application-specific reachability. |
| **How?** | Reported fixed versions and the vulnerability data namespace. | `help.text`, `help.markdown` | Compatible upgrade path, direct/transitive dependency relationships and application constraints. |
| **How to validate?** | Baseline vulnerability and package identity, version and installation evidence. | `ruleId`, `properties.purls`, `locations`, `partialFingerprints` | Scanner execution metadata, rebuilt image/SBOM, new scan results and functional tests. |

With this information, the report can identify which component is vulnerable and which version Grype reports as a fix. But different from SAST, the location is inside the built container, not necessarily a file that the LLM can modify in the repository. I need additional context from the Dockerfile and dependency manifests to identify where the remediation should be applied.

### 3.3 SARIF Limitations

#### 3.3.1 Remediation information inside text fields

Analyzing the actual SARIF report, I found that some of the important information for SCA is represented inside `help.text` and `help.markdown`. For example, this is extracted from the first rule in the report:

```text
Vulnerability CVE-2025-15467
Severity: critical
Package: libssl3t64
Version: 3.5.1-1+deb13u1
Fix Version: 3.5.4-1~deb13u2
Type: deb
Location: /var/lib/dpkg/status
Data Namespace: debian:distro:debian:13
```

The fixed version is not available as an independent JSON field in this SARIF output. I would need to extract it from the text, making the parser dependent on the way Grype writes this information. The same applies to the namespace and other package metadata. The PURL already provides structured package identification in a string, so not all package information needs to be extracted from the description.

#### 3.3.2 Severity and match evidence

| Grype severity (from `help.text`) | SARIF level | Matches |
| --- | --- | ---: |
| Critical | error | 24 |
| High | error | 166 |
| Medium | warning | 151 |
| Low | note | 50 |

If I only preserve the SARIF `level`, I lose the difference between Critical and High. The original severity should therefore be preserved separately. The matcher name is available, but the detailed matching constraints are not provided as structured fields in this report.

#### 3.3.3 Package identification and location

The 391 matches are distributed across 324 Debian package matches, 53 binary matches and 14 Python package matches. This means the remediation is not always an update in `requirements.txt`; some components may need to be updated through the container base image or system packages.

I also identified two results with the same rule ID `GHSA-8rrh-rw8j-w5fx-wheel` and the same installed version (`0.45.1`). One is installed in `site-packages/wheel-0.45.1.dist-info/METADATA` and the other is inside `site-packages/setuptools/_vendor/wheel-0.45.1.dist-info/METADATA`. This is why I cannot use the rule ID or package version alone to remove duplicated findings. The installation location needs to be considered before grouping them into a remediation unit.

All 391 physical location regions have line and column values of 1, so these coordinates do not identify the source code to modify like in the Semgrep report.

#### 3.3.4 Scan scope and reproducibility

This SARIF does not include scanner execution status, the vulnerability database version or the scan configuration. I will need to preserve this information from the pipeline or other artifacts for the validation of the results. The workflow previously used `only-fixed: true`; if this setting was used for this artifact, the reported matches exclude vulnerabilities without an available fix [10]. 

### 3.4 Alternative Format — Native JSON

Searching for an alternative output format for Grype, I found in the official documentation that Grype supports native JSON and SARIF. Anchore describes SARIF as an integration format and JSON as a detailed representation of the scan matches [7].

According to the Grype JSON documentation [8], a match contains the vulnerability, the affected component and the details of how the match was found.

```text
Grype Native JSON (documented structure)
├── matches[]
│   ├── vulnerability
│   │   ├── id / namespace / severity
│   │   ├── description / dataSource / urls[]
│   │   ├── cvss[]
│   │   └── fix
│   │       ├── versions[]
│   │       └── state
│   ├── relatedVulnerabilities[]
│   ├── matchDetails[]
│   │   ├── type / matcher
│   │   ├── searchedBy / found
│   │   └── fix (when available)
│   └── artifact
└── ignoredMatches[] (when filtering is applied)
```

The main reason to investigate this format is that I could extract the reported fixed versions from `vulnerability.fix.versions` directly, instead of parsing a human-readable description. Also, `matchDetails` could give me more information to understand why Grype identifies a component as vulnerable. When filters are applied, the documented JSON output can retain ignored matches separately [10], which may be useful for auditing without passing them to the LLM.

### 3.5 SARIF vs. JSON Comparison

After investigating the native JSON format, I generated both Grype outputs to compare the information available for the SCA remediation component. I analyzed `grype.sarif` and `grype.json` using Python to count the matches, compare their identities and identify the fields available in each format.

This comparison uses a new pair of reports, instead of the previous SARIF analyzed in Sections 3.1–3.3. Both reports identify Grype version 0.110.0 and contain 392 non-filtered matches. The JSON report also records the target image `mi-app`, Debian 13, database schema `v6.1.10`, database build timestamp `2026-12-03T06:27:31Z`, and the configuration `only-fixed: true`.

To verify that I was comparing the same findings, I matched the vulnerability ID, package name, installed version, package type, data namespace, installation paths and image layer IDs, including repeated matches. All 392 matches correspond between both reports. However, the SARIF does not contain the database or scan configuration metadata, so I cannot independently confirm from the two files alone that both outputs were generated in exactly the same execution.

| Comparison criterion | SARIF | Native JSON |
| --- | --- | --- |
| Report size (bytes) | 1,699,508 | 3,340,368 |
| Non-filtered matches | 392 results | 392 matches |
| Distinct advisory IDs | 193 | 193 |
| Ignored matches | Not represented | 218 in `ignoredMatches`, with ignore rules |
| Package identification | PURLs, package information in `help.text`, and location fields | Structured `artifact.id`, `name`, `version`, `type`, `purl`, `locations` and `upstreams` |
| Fixed version extraction | `help.text` and `help.markdown` require text extraction | `vulnerability.fix.versions[]` and `fix.state` are directly accessible |
| Severity representation | `error`, `warning`, `note`; severity in `help.text` | Original severity in `vulnerability.severity` |
| Match details | Matcher name in `rules[].name` and package evidence | `matchDetails[]` with match type, searched attributes, version constraints and match-specific fix data |
| Traceability | Scanner version, rule ID, locations, PURL and partial fingerprint | Scanner version, package ID, locations, advisory source, scan configuration, target and vulnerability database metadata |
| Parsing complexity | Requires joining results with rules, interpreting PURLs and extracting some text fields | Direct access to most required fields through a structured match object |
| Interoperability | Standard SARIF format, useful for security reporting | Grype-specific format |

#### 3.5.1 Report size and match coverage

The native JSON is approximately 1.97 times the size of the SARIF (96.55% larger). Part of this difference is that JSON retains 218 ignored matches and additional vulnerability and scanner metadata.

The JSON report contains 392 non-filtered matches and 218 ignored matches. The 218 matches were excluded by fix-state rules: 164 `wont-fix`, 53 `not-fixed` and 1 `unknown` according to `appliedIgnoreRules`. This is consistent with the filtering behavior documented by Anchore [10]. Therefore, I would keep ignored matches for auditing but exclude them from the initial automatic remediation queue.

These results show that changing the report format does not directly reduce the input size. The reduction must be performed by the preprocessing component.

#### 3.5.2 Severity and fixed versions

| Original severity in JSON | Severity in SARIF help text | SARIF level | Matches |
| --- | --- | --- | ---: |
| Critical | critical | error | 24 |
| High | high | error | 166 |
| Medium | medium | warning | 154 |
| Low | low | note | 37 |
| Negligible | low | note | 11 |
| **Total** | | | **392** |

With this comparison I found that SARIF combines Critical and High in `error`, and represents 11 Negligible matches as Low even in the help text. The JSON format allows me to preserve the original severity without reconstructing it.

All 392 active matches contain at least one reported fixed version in the JSON report and have a fix state of `fixed`. The fixed version sets also match the versions extracted from SARIF for all 392 records. However, 45 matches contain more than one fixed version. With SARIF I was planning to extract and split a text value, while JSON already have the versions as an array, more simple.

For example, the match for `CVE-2025-15467` in `libssl3t64` provides the following information in the actual JSON report (selected fields):

```json
{
  "vulnerability": {
    "id": "CVE-2025-15467",
    "severity": "Critical",
    "fix": {
      "versions": ["3.5.4-1~deb13u2"],
      "state": "fixed"
    }
  },
  "artifact": {
    "name": "libssl3t64",
    "version": "3.5.1-1+deb13u1",
    "type": "deb"
  }
}
```

The state `fixed` indicates a fix is available according to Grype.

#### 3.5.3 Package identity

I confirmed the two installations of `wheel 0.45.1` with advisory `GHSA-8rrh-rw8j-w5fx`. In SARIF they share one rule ID, and the rule-level help text points to the vendored installation for both results, although the result locations are different. In JSON, the two matches have distinct `artifact.id` values and their own installation paths. This makes the package identity more explicit.

#### 3.5.4 Conclusion of the comparison

Based on these observations and the official documentation [7, 8, 10], I consider native JSON more appropriate for the SCA remediation input in my architecture. Although the JSON report is larger, it provides the information needed for package identification, fix availability, matching evidence and traceability in structured fields. This reduces the need to interpret human-readable text in the parser.

### 3.6 Field Evaluation — Native JSON

Based on the comparison in Section 3.5, I will evaluate the native JSON format using the same five criteria and classifications defined in Section 1.2.

| JSON Field | Classification | Rationale |
| --- | --- | --- |
| `matches[]` | TRANSFORM | Contains the 392 non-filtered matches. Extract the relevant information and group related matches when they can potentially be remediated together. |
| `vulnerability.id`, `namespace` | KEEP | Identifies the vulnerability and the data source namespace. |
| `vulnerability.description` | KEEP | Provides the technical explanation of the vulnerability, treat it as untrusted text. |
| `vulnerability.severity` | KEEP | Preserves the original Grype severity, including the Negligible classification lost in the SARIF output. |
| `vulnerability.cwes[]` | TRANSFORM | Extract the available CWE identifiers without repeating the complete source metadata in the LLM input, if its missing i will not asign one. |
| `vulnerability.cvss[]`, `epss[]`, `risk` | AUDIT ONLY | Useful for prioritizing findings before selecting the remediation task [7], but not directly necessary to generate a dependency update. |
| `vulnerability.fix.versions[]`, `fix.state` | KEEP | Identifies the reported fixed versions and whether a fix is available. Preserve all available candidate versions. |
| `vulnerability.fix.available[]` | AUDIT ONLY | Includes additional fix metadata such as date and kind. The versions are already available in `fix.versions[]` for this corpus. |
| `vulnerability.dataSource`, `urls[]`, `advisories[]` | AUDIT ONLY | Provides references to the original vulnerability information. |
| `relatedVulnerabilities[]` | TRANSFORM | Extract related vulnerability identifiers and namespaces for correlation. Discarding the repetition on descriptions and scoring metadata. |
| `matchDetails[].type`, `matcher` | KEEP | Explains how Grype identified the match. The match type can indicate differences in matching reliability [8]. |
| `matchDetails[].searchedBy`, `found` | TRANSFORM | Preserve relevant package or CPE evidence and the original affected-version constraints. Avoid repeating metadata already available in the artifact or vulnerability object. |
| `matchDetails[].fix.suggestedVersion` | TRANSFORM | Compare the match-specific suggested versions with `vulnerability.fix.versions[]`. In this corpus all suggestions are already in the vulnerability-level version lists but it can change in others ci/cd runs. |
| `artifact.id`, `purl` | TRANSFORM | Identify the affected package and distinguish installations. Keep the original artifact ID for traceability and the PURL where useful in the processed representation. |
| `artifact.name`, `version`, `type` | KEEP | Identifies the installed package, version and package type. Required to understand which component needs to be updated and which mechanism can be used. |
| `artifact.locations[]` | TRANSFORM | Preserve relevant installation paths to distinguish packages and identify their origin. Retain the full paths and layer IDs for auditing; if a sensitive paths found, i need to sanatized before sending them to the LLM. |
| `artifact.upstreams[]` | KEEP | Provides the upstream/source package information when available, which is useful for understanding indirect matches.|
| `artifact.language` | OMIT | The field is empty for 378 of the 392 matches. |
| `artifact.licenses[]` | OMIT | License analysis is outside the scope of this vulnerability remediation. |
| `artifact.cpes[]` | AUDIT ONLY | Useful for verifying CPE-based matches. |
| `ignoredMatches[]`, `ignoredMatches[].appliedIgnoreRules` | AUDIT ONLY | Preserves the 218 excluded matches and the reason for their exclusion [10]. They are not optio for the initial automatic remediation queue, but they are not considered resolved or false positives, maybe a human to check those. |
| `source` | AUDIT ONLY | Identifies the scanned target and its image metadata.. |
| `distro.name`, `distro.version` | KEEP | Provides the OS context needed to interpret system packages and their fixed versions. |
| `distro.idLike` | AUDIT ONLY | Additional distribution metadata that is not necessary for the initial remediation of this known Debian image. |
| `descriptor` | AUDIT ONLY | Preserves the scanner version, configuration, timestamp and vulnerability database metadata for reproducibility.|

According to the Grype documentation [8], the vulnerability, artifact and match details have different purposes. For this reason, I need to preserve information from these three objects rather than only sending the vulnerability ID and its fixed version.

I also checked the actual JSON and found 392 active matches associated with 38 distinct artifact IDs, but only 37 combinations of package name, version and type. For example, the two installations of `wheel` described in Section 3.5.3 must remain distinguishable. I propose grouping the findings associated with the same artifact within the scan as potential remediation units, preserving each vulnerability, its namespace and its own fixed versions. This would give 38 candidate package groups in this corpus, not necessarily 38 independent patches or 38 vulnerabilities. Different groups could require the same change to the Dockerfile or a dependency manifest, and findings in one group may require different fixes.

Also, 54 matches contain at least one `cpe-match` record. The Grype documentation [8] describes CPE matching as less precise than exact matching. I will preserve the match type to support verification maybe.

Unlike SAST, where I have source code locations, the SCA report mainly provides information about installed components. To generate a compatible patch, I may need to add the relevant Dockerfile, dependency manifests and dependency constraints. A version reported as fixed does not guarantee that the update is compatible with the application or that it resolves every vulnerability affecting the package. This will be validated by rebuilding the image, testing the application and running the scanner again to check package matching between all the app or if this crash the entire building.

As with SAST, the information extracted from the report should be treated as data and sanitized before sending it to the LLM [3, 4].

### 3.7 Derived Requirements

Based on the report analysis, the comparison of the two formats and the field evaluation, I defined the following minimum requirements for the SCA preprocessing component.

| ID | Requirement | Derived from |
| --- | --- | --- |
| SCA-R01 | The system must preserve the vulnerability ID, namespace, description, original severity and available matching evidence. | Sections 3.2, 3.5.2 and 3.6; [8] |
| SCA-R02 | The system must preserve the affected package identity, installed version, type, relevant locations and reported fixed versions and fix state. | Sections 3.3.1, 3.5.2 and 3.5.3 |
| SCA-R03 | The system must reduce redundant information and support grouping by artifact identity without losing the individual vulnerability and fix evidence. | Sections 3.5.1, 3.5.3 and 3.6 |
| SCA-R04 | The system must retain the original report, scan metadata and filtered matches with their exclusion reasons for traceability. The pipeline must verify scan completion before using the report. | Sections 3.3.4 and 3.5.1; [10] |
| SCA-R05 | The system must support adding the relevant Dockerfile, dependency manifests and version constraints when required to identify a compatible remediation. | Sections 3.2, 3.3.3 and 3.6 |
| SCA-R06 | The system must sanitize sensitive input before sending it to the LLM and support validating the proposed update through a rebuild, functional tests and a new SCA scan. | Sections 3.2 and 3.6; [3, 4] |

## 4. DAST — OWASP ZAP

The ZAP Full Scan in my CI/CD pipeline provides three report formats: Traditional HTML, Traditional Markdown and Traditional JSON. Unlike SAST, where the scanner reports source-code locations, DAST provides information about the behaviour of the running application through HTTP requests and responses.

### 4.1 Structural Anatomy

#### 4.1.1 Report format selection

Before analyzing the fields, I checked the three report formats generated by ZAP. According to the official documentation [11], ZAP supports different report templates, and its Full Scan script can generate HTML, Markdown and JSON reports [12].

| Criteria | HTML | Markdown | Native JSON |
| --- | --- | --- | --- |
| Report size | 202,161 bytes | 93,408 bytes (repository artifact) | 105,074 bytes |
| Alert groups in the summary | 24 | 24 | 24 |
| Human readability | Good for reviewing in a browser | Good for documentation in GitHub | Less convenient for manual review |
| Data extraction | Requires navigating HTML elements and tables | Requires interpreting headings, tables and lists | Direct access to objects and arrays |
| Proposed use | Human review | Documentation and human review | Input for DAST preprocessing |

The JSON is not the smallest format, but it contains explicit fields for the alerts and their individual instances. Python already provides the `json` module to read these objects and arrays [13], so I can extract the information without depending on the visual structure of the HTML or Markdown report. This is also consistent with the ZAP API documentation [14], which distinguishes readable HTML output from structured output for automated processing.

#### 4.1.2 Traditional JSON structure

The following structure is based on the actual `report_json.json` generated by ZAP 2.17.0.

```text
ZAP JSON Root
├── @programName, @version, @generated, created
├── insights[]                       [11 records]
│   ├── level, reason, site, key
│   └── description, statistic
├── site[]                           [1 site]
│   ├── @name, @host, @port, @ssl
│   └── alerts[]                     [24 alert groups]
│       ├── pluginid, alertRef
│       ├── alert, name
│       ├── riskcode, confidence, riskdesc
│       ├── desc, solution, reference, otherinfo
│       ├── cweid, wascid, sourceid
│       ├── count, systemic
│       └── instances[]              [81 instances in total]
│           ├── id, uri, nodeName
│           ├── method, param
│           └── attack, evidence, otherinfo
└── sequences[]                      [empty in this report]
```

Some description fields contain HTML markup even though the report itself is JSON. The parser needs to take these differences into consideration.

### 4.2 Information Availability
I analyzed the information available in the DAST report using the five questions to identify what the LLM can obtain from the report and what additional context may be needed,like in the last analisys.

| Question | Available information | JSON fields | Missing information or limitations |
| --- | --- | --- | --- |
| What? | Alert name, description, risk, confidence and weakness classifications. | `alertRef`, `alert`, `desc`, `riskcode`, `confidence`, `cweid`, `wascid` | Confirmation of the root cause and whether the alert is a true positive. |
| Where? | Target site, URL, HTTP method and affected parameter when available. | `site[]`, `instances[].uri`, `method`, `param` | Source-code file, function, template, middleware or configuration responsible for the vuln. |
| Why? | Scan rule description, test input, response evidence and additional information. | `desc`, `instances[].attack`, `evidence`, `otherinfo` | Complete request and response, application state and independent verification of the finding. |
| How? | Generic remediation guidance and references. The systemic flag indicates that a wider scope may need investigation. | `solution`, `reference`, `systemic` | Application-specific implementation, dependencies. |
| How to validate? | Original alert reference, HTTP location, evidence and instance count for comparison after remediation. | `alertRef`, `instances[]`, `count`, `insights[]` | Post-remediation DAST results, functional tests, targeted security tests and comparable scan coverage. |

ZAP also documents a feature for generating a fix prompt for an LLM [17], which includes the affected HTTP location, alert description, risk, confidence and available detection evidence. This supports preserving these types of information in my input specification, but does not demonstrate that they are sufficient for successful remediation.

The main limitation compared to SAST is that the report does not directly tell the LLM which file needs to be modified.

### 4.3 Field Evaluation

I applied the same criteria from Section 1.2 (remediation relevance, redundancy, traceability, processing requirements, security and privacy) to the selected JSON format. 

| Field | Classification | Rationale |
| --- | --- | --- |
| `@programName`, `@version`, `@generated`, `created` | AUDIT ONLY | Identifies the scanner and report generation time for traceability. |
| `insights[]` | AUDIT ONLY | Contains scan diagnostics and coverage statistics useful when comparing scans, but not for remediation prompt. |
| `site[].@name`, `@host`, `@port`, `@ssl` | TRANSFORM | Preserve target identity and relevant protocol context. Avoid repeating the complete host information for each instance. |
| `alerts[].pluginid`, `alertRef` | TRANSFORM | Use `alertRef` to distinguish alert variants and retain `pluginid` for traceability. |
| `alerts[].alert`, `name` | TRANSFORM | The two fields are identical in all 24 alert groups. Preserving one name only. |
| `riskcode`, `confidence` | TRANSFORM | Convert the string codes into readable native risk and confidence text, retaining their distinction. |
| `riskdesc` | OMIT | Combines the risk and confidence labels, which are already found separately. |
| `desc` | TRANSFORM | Preserve the technical explanation. |
| `solution` | TRANSFORM | Contains remediation guidance in 23 of the 24 groups. Preserve the relevant text and represent missing guidance explicitly. |
| `reference` | AUDIT ONLY | References can be retrieved when additional documentation is necessary. |
| `alerts[].otherinfo` | TRANSFORM | May provide relevant detection details. |
| `cweid`, `wascid` | TRANSFORM | Preserve available weakness classifications. Non-positive CWE values should be treated as unavailable. |
| `sourceid` | AUDIT ONLY | Identifies the reported alert source and supports traceability. |
| `count` | TRANSFORM | Convert to an integer and validate against the number of instances. Keep the original count even when selecting a subset for the LLM. |
| `systemic` | KEEP | Indicates whether the scanner considers the alert systemic. |
| `instances[]` | TRANSFORM | Keep instance-level evidence associated with its alert group and select relevant instances for each remediation request. |
| `instances[].id` | AUDIT ONLY | Identifies the original instance within this report. |
| `instances[].uri` | TRANSFORM | Extract the route and relevant query parameter names while preserving target identity for correlation. |
| `instances[].nodeName` | AUDIT ONLY | Provides ZAP's normalized site-tree location.|
| `instances[].method`, `param` | KEEP | Identifies the affected HTTP operation and input when available. |
| `instances[].attack` | TRANSFORM | Preserve relevant test evidence when required for understanding the alert. |
| `instances[].evidence` | TRANSFORM | Retain relevant response evidence without assuming that an empty value means the alert is invalid.|
| `instances[].otherinfo` | TRANSFORM | May contain additional detection details when the evidence field is empty. |
| `sequences[]` | OMIT | Empty in this corpus. Sequence-based testing is outside the initial scope. |

### 4.4 Corpus Observations

#### 4.4.1 Baseline report summary

| Metric | Value |
| --- | ---: |
| Scanner version | 2.17.0 |
| Report generated | 27 November 2026, 22:24:59 UTC |
| Target | `http://localhost:5000` |
| JSON report size | 105,074 bytes |
| Alert groups | 24 |
| Distinct plugin IDs | 22 |
| Distinct alert references | 24 |
| Alert instances | 81 |
| Distinct instance IDs | 81 |
| Systemic alert groups | 7 |
| Insights records | 11 |
| Sequence records | 0 |

| Risk | Alert groups | Instances |
| --- | ---: | ---: |
| High | 7 | 14 |
| Medium | 5 | 22 |
| Low | 7 | 28 |
| Informational | 5 | 17 |
| Total | 24 | 81 |

The confidence of four alert groups is High and the other 20 have Medium confidence. As in SAST, these values represent the scanner's assessment, not independently confirmed vulnerabilities. The risk levels and confidence need to be considered separately.

#### 4.4.2 Redundancy and evidence availability

| Observation | Result |
| --- | ---: |
| `alert` identical to `name` | 24/24 |
| Reported count equal to the instance array length | 24/24 |
| Alert groups with non-empty solution | 23/24 |
| Instances with non-empty evidence | 34/81 |
| Instances with non-empty attack | 27/81 |
| Instances with non-empty other information | 35/81 |
| Instances with non-empty parameter | 48/81 |

I found that 47 instances have an empty `evidence` field. However, the information used to understand a detection may also be available in `attack` or `otherinfo`. For this reason, I will not remove alerts based only on the absence of response evidence. 

#### 4.4.3 Alert identification and grouping

The JSON already provides groups of instances for each alert reference. However, one plugin can generate different types of alerts. For example, plugin `90004` generates the following three alert groups in this corpus:

| Alert reference | Alert | Instances |
| --- | --- | ---: |
| `90004-1` | Cross-Origin-Resource-Policy Header Missing or Invalid | 3 |
| `90004-2` | Cross-Origin-Embedder-Policy Header Missing or Invalid | 3 |
| `90004-3` | Cross-Origin-Opener-Policy Header Missing or Invalid | 3 |

Grouping by plugin ID alone would merge distinct header requirements. Instead, the reducer will retain ZAP's existing grouping by target and alertRef while preserving individual HTTP instances. For non-systemic alerts, the route, method, and parameter will pinpoint the specific remediation unit. For systemic alerts, I can evaluate whether a single shared fix can resolve multiple instances at once, maybe.

For example, the missing Content Security Policy header alert contains five instances and is marked as systemic. It may be possible to fix these instances through a shared response configuration, but this depends on the application architecture and must be validated.

#### 4.4.4 Context, security and scanner limitations

The report contains XSS-related alerts on `/hash`, `/traverse` and `/xss`, which illustrates that one alert group can affect multiple routes. I need to locate the relevant source code before deciding whether a single fix can address all instances. The report also contains SQL source-code disclosure on `/sqli`, but no alert with CWE-89. This is not proof that SQL injection is absent; the scanners have different coverage and detection mechanisms.

The Traditional JSON report does not include complete HTTP request and response bodies as dedicated fields in this corpus. ZAP provides another template with requests and responses [18], which can be considered if the selected evidence is insufficient. I will keep the initial scope on Traditional JSON and retrieve additional evidence only when needed.

### 4.5 Derived Requirements

Based on the DAST report analysis and the field evaluation:

| ID | Requirement | Derived from |
| --- | --- | --- |
| DAST-R01 | The system must preserve the alert reference, description, original risk, confidence and available weakness classifications. | Sections 4.2, 4.3 and 4.4.1; [16] |
| DAST-R02 | The system must preserve the affected target, route, HTTP method, parameter and relevant detection evidence and remediation guidance when available. | Sections 4.2, 4.3 and 4.4.2; [17] |
| DAST-R03 | The system must reduce redundant information and support grouping by alert reference while preserving instance evidence and the systemic flag. | Sections 4.3 and 4.4.3 |
| DAST-R04 | The system must retain the original report, scan metadata and diagnostics for traceability and verify scanner execution before processing. | Sections 4.3 and 4.4.4; [12] |
| DAST-R05 | The system must support adding relevant source-code or configuration context and additional HTTP evidence when needed to identify the root cause. | Sections 4.2 and 4.4.4; [18] |
| DAST-R06 | The system must sanitize sensitive input before sending it to the LLM and support validating the proposed patch through functional tests and a comparable DAST re-scan. | Sections 4.2 and 4.4.4; [3, 4] |

### 5. Cross-scanner Analysis

#### 5.1 Justification of a common representation

After analyzing the reports from SAST, SCA and DAST, I identified that the three tools provide different data structures and types of evidence. And, they also share information that is relevant to the remediation process, such as vulnerability descriptions, severity, identifiers and affected locations.

Searching about these in papers or open information i fountd that; The OASIS SARIF standard [1] identifies the reduction of complexity when aggregating results from different analysis tools as one of its objectives.

Other paper Murugesan et al. (2026) [19] also implemented a hybrid SAST and DAST pipeline for LLM-based vulnerability repair, where scanner findings were mapped to a common representation and redundant information was removed before providing the context to the LLM.

A similar approach is implemented in DefectDojo [20], where scanner-specific parsers transform different report formats into a common Finding model for centralized vulnerability management.

Based on these approaches, I evaluated the following alternatives for my architecture.

| Alternative | Advantages | Limitations |
| --- | --- | --- |
| Independent scanner representations | Preserves scanner-specific structures and allows independent processing. | Requires the remediation component to understand different data structures. |
| Single aggregated LLM input | Provides all scanner findings through a common structure. | May introduce unrelated information and increase the amount of context sent to the LLM. |
| Common representation with selective remediation | Provides a consistent interface, centralized finding selection and control over the information sent to the LLM. | Requires scanner-specific adapters, schema validation and a selection component. |

For my use case, I propose a common representation that preserves both shared and scanner-specific information. The original reports and individual reduced reports will be retained for traceability and independent processing for maybe follow standards or laws.

The normalized findings will be aggregated into a common inventory, but only the selected remediation unit and its relevant context will be sent to the LLM. This follows the context selection approach investigated by Antal et al. (2025) [2].

The purpose of this approach is to reduce the dependency of the remediation agent on specific scanner formats and other unrelated things making only sound to the prompt.

### 5.2 Common Information

Based on the field evaluations in Sections 2.3, 3.6 and 4.3, I identified the following common information categories. The fields below are relative to the corresponding result, match or alert unless specified otherwise.

| Information | Semgrep (SAST) | Grype (SCA) | ZAP (DAST) | Purpose |
| --- | --- | --- | --- | --- |
| Scanner identity | `tool.driver.name` | Scanner name in `descriptor` | `@programName` | Identify the source and scanner type. |
| Native identifiers | `ruleId` | `vulnerability.id`, `namespace` | `alertRef`, `pluginid` | Identify the reported issue and preserve its original classification. |
| Description | `message.text` | `vulnerability.description` | `alert`, `desc` | Understand what the scanner detected. |
| Severity or risk | `defaultConfiguration.level` (rule fallback) | `vulnerability.severity` | `riskcode` | Support prioritization without losing the native scale. |
| Detection reliability | Confidence tags | `matchDetails[].type` | `confidence` | Preserve the scanner's available reliability information; these are not equivalent confidence scores. |
| Weakness classification | CWE and OWASP tags | `vulnerability.cwes[]`, when available | `cweid`, `wascid`, when available | Support understanding and correlation, without inventing missing classifications. |
| Affected location | `locations[].physicalLocation` | `artifact`, `artifact.locations[]` | `site`, `instances[].uri`, `method`, `param` | Identify the affected code, package or HTTP operation. |
| Detection evidence | `snippet.text`, result message | `matchDetails[]`, package and version | `attack`, `evidence`, `otherinfo` | Explain why the scanner reported the finding. |
| Remediation guidance | Result message; rule help when needed | `vulnerability.fix` | `solution` | Provide initial guidance when available. |
| Traceability | Original result and rule reference | Original match, artifact ID and namespace | Alert and instance references | Link the processed finding to the baseline artifact. |

I can see that the scanners have common information categories, but their values do not always have the same meaning. For example, SARIF `error`, Grype `Critical` and ZAP `High` are not directly equivalent. Also, Grype match types describe the matching mechanism rather than a calibrated confidence value [8]. For this reason, I will preserve the original severity and reliability information.

Some information, such as a CWE identifier, confidence or a fix suggestion, may be unavailable. I will represent this explicitly instead of creating values that are not in the original report. 

### 5.3 Scanner-specific Information and Grouping

The main difference between the scanners is the affected location and the evidence used to identify a vulnerability. I need to preserve the following information according to the scanner type instead of forcing all of them into the same location structure.

| Scanner | Specific information to preserve | Proposed grouping approach |
| --- | --- | --- |
| SAST | File path, line and column range, code snippet, rule ID and rule metadata. | Related code regions and compatible vulnerability patterns. |
| SCA | Artifact identity, package name, type, installed version, locations, upstream packages, affected-version constraints, fix state, fixed versions and distribution context. | Group by artifact identity within the scan; preserve each vulnerability and its own fix information. |
| DAST | Target site, URL or route, method, parameter, alert reference, systemic flag and relevant instance-level HTTP evidence. | Use the existing site and alert reference grouping; investigate shared configuration for systemic alerts. |

The observed corpus contains 11 SAST detections, 392 active SCA matches and 81 DAST instances. The proposed grouping produces 9 potential SAST units, 38 SCA artifact groups and 24 existing DAST alert groups. These counts are not confirmed vulnerabilities or independent fixes. A group may need more than one patch, and one patch may address more than one group.

For the initial PoC, I will not automatically merge findings across scanner types just because they share a CWE or description. DefectDojo [20] also considers additional matching attributes such as service and endpoints when deduplicating across tools. Cross-scanner correlation can be investigated when there is evidence of a shared root cause, but it is not included for the initial scope of this reearch maybe some conlcusion when i have the results but finding a good implementation will be considered based on time and effort. 

### 5.4 Missing Remediation Context

The reports provide information about the detected security issues, but they do not necessarily contain the context required to generate a compatible patch. Antal et al. (2025) [2] found that the combination of vulnerability information and relevant code context improved repair performance in their Java/GPT-4o experiment. ZAP's Generate Fix Prompt documentation [17] also identifies relevant alert and HTTP information for LLM-based repair. Neither source establishes that a specific context is sufficient for my application or model.

| Scanner | Missing information | Proposed context enrichment |
| --- | --- | --- |
| SAST | Complete function, imports, related code and intended application behavior. | Relevant repository code around the finding, related functions. |
| SCA | Dependency origin, actual dependency constraints and compatible update mechanism. | Relevant dependency manifest, lockfile if available, Dockerfile, base image and build constraints. |
| DAST | Mapping from the HTTP endpoint to the code or configuration responsible for the issue. | Route handler, templates or middleware/configuration, and additional sanitized HTTP evidence when needed. |
| All | Proof that a patch resolves the issue without breaking the application. | Functional requirements and test instructions; actual test and re-scan results will be collected after the patch. |

For the scopeof this research, I will retrieve only context related to the selected remediation unit. If the affected source or required context cannot be identified, the request should be marked as incomplete and require further review rather than assuming a root cause. The reports and repository content must be treated as untrusted data and sensitive values must be removed before the LLM request [3, 4].

### 5.5 Conclusion of SQ1

Based on the report analysis, I propose using Semgrep SARIF, Grype native JSON and ZAP Traditional JSON as the input formats for the preprocessing component. The common representation should preserve the issue identification, description, original severity, affected location, relevant evidence and available remediation guidance, together with the scanner-specific information and references needed for traceability.

The reports will be reduced deterministically and grouped into candidate remediation units without losing their original evidence. The LLM will receive a selected unit with additional source-code, dependency or HTTP context as required, rather than receiving all the original reports.

The requirements obtained from the three scanners are consolidated in `input-requirements.md`. This is the output of the Library research for SQ1 and provides the basis for designing the schema and reducers in Workshop (SQ3). The sufficiency of this context, actual token reduction and remediation effectiveness still need to be validated experimentally in Lab.

## References


[1] OASIS. (2020). Static Analysis Results Interchange Format (SARIF) Version 2.1.0. OASIS Standard.  
https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html

[2] Antal, G., Bogenfürst, B., Ferenc, R., & Hegedűs, P. (2025). Identifying Helpful Context for LLM-based Vulnerability Repair: A Preliminary Study. Proceedings of the 29th International Conference on Evaluation and Assessment in Software Engineering.  
https://doi.org/10.1145/3756681.3757078  
https://arxiv.org/abs/2506.11561

[3] OWASP GenAI Security Project. (2025). LLM02:2025 Sensitive Information Disclosure.  
https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/

[4] OWASP. (n.d.). LLM Prompt Injection Prevention Cheat Sheet.  
https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html

[5] Fry, Z. P., & Weimer, W. (2013). Clustering Static Analysis Defect Reports to Reduce Maintenance Costs. 20th Working Conference on Reverse Engineering (WCRE), IEEE.
https://web.eecs.umich.edu/~weimerw/p/weimer-wcre2013-static-preprint.pdf

[6] Schneider, P., Voggenreiter, M., Gulraiz, A., & Matthes, F. (2022). Semantic Similarity-Based Clustering of Findings From Security Testing Tools. Proceedings of the 5th International Conference on Natural Language and Speech Processing, pp. 134–143.
https://aclanthology.org/2022.icnlsp-1.16/

[7] Anchore. (n.d.). Understanding Grype results. Anchore Open Source documentation.  
https://oss.anchore.com/docs/guides/vulnerability/interpreting-results/

[8] Anchore. (n.d.). Working with JSON. Anchore Open Source documentation.  
https://oss.anchore.com/docs/guides/vulnerability/json/

[9] Anchore. (n.d.). Grype Command Line Reference. Anchore Open Source documentation.  
https://oss.anchore.com/docs/reference/grype/cli/

[10] Anchore. (n.d.). Filter scan results. Anchore Open Source documentation.  
https://oss.anchore.com/docs/guides/vulnerability/filter-results/

[11] ZAP. (n.d.). Report Templates. ZAP documentation.  
https://www.zaproxy.org/docs/desktop/addons/report-generation/templates/

[12] ZAP. (n.d.). ZAP - Full Scan. ZAP Docker documentation.  
https://www.zaproxy.org/docs/docker/full-scan/

[13] Python Software Foundation. (n.d.). json — JSON encoder and decoder. Python documentation.  
https://docs.python.org/3/library/json.html

[14] ZAP. (n.d.). API Reference. ZAP documentation.  
https://www.zaproxy.org/docs/api/

[15] ZAP. (n.d.). Traditional JSON Report. ZAP documentation.  
https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json/

[16] ZAP. (n.d.). Alerts. ZAP documentation.  
https://www.zaproxy.org/docs/desktop/start/features/alerts/

[17] ZAP. (n.d.). Generate Fix Prompt. ZAP documentation.  
https://www.zaproxy.org/docs/desktop/addons/common-library/generate-fix-prompt/

[18] ZAP. (n.d.). Traditional JSON Report with Requests and Responses. ZAP documentation.  
https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json-plus/

[19] Murugesan, R., et al. (2026). A Controlled Experimental Methodology for Evaluating LLM-Based Vulnerability Repair Using Cascaded Program Analysis Context. Journal of Cybersecurity and Privacy, 6(6), 198.
https://doi.org/10.3390/jcp6060198

[20] DefectDojo. (n.d.). How DefectDojo Deduplicates Findings Across Security Tools. Official Documentation.
https://docs.defectdojo.com/triage_findings/finding_deduplication/deduplication_across_tools/
