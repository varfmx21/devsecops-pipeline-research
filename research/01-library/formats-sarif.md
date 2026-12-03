# Report Formats & Input Reduction Analysis (SCA, SAST, DAST)

## 1. SCA — Grype (SARIF v2.1.0)


## 2. SAST — Semgrep (SARIF v2.1.0)

* **Baseline Artifact:** `03-workshop/artifacts/baseline-corpus/sast/semgrep.sarif`
* **Target Under Test:** Source repository `mi-app` (`target-app/`: Python/Flask, Dockerfile, Terraform) (CI/CD baseline).
* **Purpose:** Define deterministic field extraction, rule-join, and spatial clustering rules (`ADR-0003`) to reduce SAST input noise before L1 code-remediation evaluation. All extracted information comes exclusively from the original SARIF report.

### 2.1 Structural Anatomy

SARIF v2.1.0 decouples the full loaded rule catalog (`rules[]`) from source-code detections (`results[]`), joined via `ruleId`. The baseline contains 334 rules and 11 detections across 4 files, with 96.71% of the loaded rules having no associated results.

```text
SARIF Root
└── runs[0]
    ├── tool.driver
    │   ├── name | semanticVersion
    │   └── rules[]  [334 loaded rules]
    │       ├── id                     (Primary key)
    │       ├── shortDescription.text  (Rule summary)
    │       ├── fullDescription.text   (Rule rationale — high noise)
    │       ├── help.text / markdown   (Generic remediation prose)
    │       ├── defaultConfiguration
    │       │   └── level              (Default severity)
    │       └── properties
    │           ├── tags[]             (CWE, OWASP, confidence)
    │           └── precision          (Rule precision)
    ├── invocations[]
    │   ├── executionSuccessful        (Boolean execution gate)
    │   └── toolExecutionNotifications[] (Parser warnings)
    └── results[]  [11 raw detections]
        ├── ruleId                     (FK -> rules[].id)
        ├── message.text               (Technical vulnerability description)
        ├── locations[].physicalLocation
        │   ├── artifactLocation
        │   │   ├── uri                (Repository file path)
        │   │   └── uriBaseId          (Path reference)
        │   └── region
        │       ├── startLine / endLine
        │       ├── startColumn / endColumn
        │       └── snippet.text       (Original code fragment)
        └── fingerprints.matchBasedId/v1
                                       (Literal "requires login")
```

```bash
jq -r '[paths(scalars) | map(if type == "number" then "[]" else "." + . end) | join("")] | unique | .[]' 03-workshop/artifacts/baseline-corpus/sast/semgrep.sarif
```

### 2.2 Field Evaluation for L1 Autonomy

| SARIF Path | Keep for LLM? | Role & Token/Noise Impact |
|---|---|---|
| `version`, `$schema`, `tool.driver.{name,semanticVersion}` | NO | Parser validation and scanner identification only. |
| `invocations[].executionSuccessful` | GATE | Abort preprocessing if scanner execution is unsuccessful or unconfirmed. |
| `invocations[].toolExecutionNotifications[]` | NO | Scanner execution warnings, unrelated to individual vulnerability remediation. |
| `rules[].id` / `results[].ruleId` | YES | Relational join key and vulnerability identification. Discard rules without associated results. |
| `rules[].properties.tags[]` | EXTRACT | Preserve CWE, OWASP, and confidence tags. Remove unrelated metadata. |
| `rules[].properties.precision` | NO | Does not represent the confidence level encoded in Semgrep tags. |
| `results[].level` / `rules[].defaultConfiguration.level` | YES | Preserve effective severity. The baseline stores severity at rule level rather than result level. |
| `results[].message.text` | YES | Original technical description and remediation guidance. |
| `artifactLocation.{uri,uriBaseId}` | YES | Repository path and path reference for locating affected files. |
| `region.{startLine,endLine,startColumn,endColumn}` | YES | Exact coordinates of the affected code. |
| `region.snippet.text` | YES | Original code evidence available within the SARIF report. Deduplicate identical snippets within each group. |
| `rules[].{fullDescription,shortDescription,help,helpUri}` | NO | Generic descriptions, external URLs, and redundant remediation prose. |
| `results[].fingerprints.matchBasedId/v1` | NO (REPLACE) | Non-unique value in Semgrep OSS. Replace with deterministic SHA-256 derived from file path, start line, and rule ID. |

### 2.3 Corpus Observations & Preprocessing Rules

| Structural Phenomenon | Preprocessing Rule |
|---|---|
| Rule Catalog Redundancy | Join results with their corresponding rules and discard the 323 unused rules. |
| Spatial Detection Redundancy | Group overlapping or adjacent detections within the same file when their rules belong to an explicitly compatible vulnerability family. |
| Taxonomy Inconsistency | Preserve original CWE and OWASP values, even when grouped rules report different classifications. |
| Severity & Confidence Resolution | Resolve severity from the result or rule configuration. Use the highest severity and lowest known confidence within each group; preserve individual values. |
| Limited Source Context | Keep only the code snippets included in the SARIF. No repository access or source hydration is performed. |

#### Spatial Clustering

The baseline contains three SQL Injection-related detections within `target-app/app.py`:

| Rule | Line |
|---|---:|
| Django tainted SQL string | 51 |
| Flask tainted SQL string | 51 |
| SQLAlchemy raw query execution | 52 |

These detections can be grouped into one potential remediation unit because they refer to adjacent code locations and compatible SQL Injection patterns.

Spatial proximity alone is not sufficient for clustering, since unrelated vulnerabilities may appear within the same file.

This corpus-specific heuristic reduces the 11 raw detections to 9 potential remediation units while preserving the original rules, messages, taxonomy, and code snippets. It does not perform additional taint-flow analysis.

### 2.4 Target Reduced Schema

The reduced JSON contains grouped findings and individual detection evidence. All vulnerability information is extracted from the SARIF, without generating new descriptions or retrieving additional source context.

Example (abbreviated):

```json
{
  "scanner_type": "SAST",
  "tool": "semgrep",
  "total_raw_results": 11,
  "total_location_detections": 11,
  "total_clustered_findings": 9,
  "findings": [
    {
      "finding_id": "sast-<sha256>",
      "file_path": "target-app/app.py",
      "start_line": 51,
      "end_line": 52,
      "severity": "error",
      "confidence": "LOW",
      "cwe": ["CWE-89", "CWE-704", "CWE-915"],
      "owasp": [
        "A01:2017 - Injection",
        "A03:2021 - Injection",
        "A05:2025 - Injection",
        "A08:2021 - Software and Data Integrity Failures",
        "A08:2025 - Software or Data Integrity Failures"
      ],
      "matched_rules": [
        "python.django.security.injection.tainted-sql-string.tainted-sql-string",
        "python.flask.security.injection.tainted-sql-string.tainted-sql-string",
        "python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query"
      ],
      "detection_count": 3,
      "uri_base_id": "%SRCROOT%",
      "snippets": [
        {
          "start_line": 51,
          "end_line": 51,
          "code": "    query = f\"SELECT * FROM users WHERE username = '{username}'\""
        },
        {
          "start_line": 52,
          "end_line": 52,
          "code": "    cursor.execute(query)"
        }
      ],
      "evidence": [
        {
          "rule_id": "<original_rule_id>",
          "fingerprint": "<sha256>",
          "severity": "error",
          "severity_source": "rule_default",
          "confidence": "<original_confidence>",
          "cwe": ["<original_cwe>"],
          "owasp": ["<original_owasp>"],
          "message": "<original_result_message>",
          "start_line": 51,
          "end_line": 51,
          "start_column": 13,
          "end_column": 65,
          "snippet_index": 0,
          "occurrences": 1
        }
      ]
    }
  ]
}
```

### 2.5 L1 Scope Boundary

The preprocessing scope is limited to deterministic field reduction, normalization, deduplication, and spatial clustering of existing SARIF information.

Source hydration, repository inspection, and cross-file dependency analysis are excluded from the initial evaluation and remain future work. This establishes a report-only input baseline for evaluating L1 remediation capabilities.

## 3. DAST — OWASP ZAP (Traditional JSON)