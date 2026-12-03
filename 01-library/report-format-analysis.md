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

Searching for an alternative output format for Grype, I found in the official documentation that Grype supports native JSON and SARIF. Anchore describes SARIF as an integration format and JSON as a detailed representation of the scan matches [7]. Since my objective is to extract the information for the LLM and not only display the findings in a security dashboard, I want to evaluate the native JSON format before implementing the SCA parser.

According to the Grype JSON documentation [8], a match contains the vulnerability, the affected component and the details of how the match was found. The following is a simplified view of the documented structure, not an output from my pipeline yet:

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

<!-- Pending: generate both outputs from the same scan and compare before selecting the SCA input format. -->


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
