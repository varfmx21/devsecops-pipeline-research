# Lab — V1 remediation evaluation (SQ4)

## 1. Evaluation approach

For this first iteration, I tested the L1 remediation stage with one selected remediation unit from each scanner. My objective was to see if the LLM could generate an applicable patch, if the pipeline could publish it as a draft PR, and if the proposed change actually reduced the selected security findings without breaking the application.

I used DeepSeek Flash (`deepseek-flash`) with the same system prompt (`l1-pilot-1`), thinking enabled, low reasoning effort and a maximum of 4096 output tokens for the three initial attempts. I kept the original application unchanged and evaluated each proposed change separately. The PRs were not merged.

The original scanned revision of the historical corpus is still unverified. For the evaluation I used new before/after scans on known Git revisions instead of comparing the new results directly with the historical reports. These tests are manual in V1; automating the validation stage and comparing other autonomy levels are part of the next iterations.

| Revision | Commit |
| --- | --- |
| Original application / patch base | `19c3d63535c56e3444b775f74a7aa352f12861fa` |
| SAST candidate | `56d8d4e152fba6516c5e75367160738dfbd88b6f` |
| SCA candidate | `639e52286d575a2fca721bd40b71a265aa2368bb` |

## 2. SAST — SQL Injection

### 2.1 Generated remediation

I selected the SQL injection remediation unit because three Semgrep rules reported the same unsafe query in `target-app/app.py`. The [workflow](https://github.com/varfmx21/devsecops-pipeline-research/actions/runs/47717149497) generated a candidate, the controller validated the patch and GitHub Actions created [draft PR #2](https://github.com/varfmx21/devsecops-pipeline-research/pull/2).

The LLM replaced the concatenated SQL query with a parameterized query:

```diff
- query = f"SELECT * FROM users WHERE username = '{username}'"
- cursor.execute(query)
+ query = "SELECT id, username FROM users WHERE username = ?"
+ cursor.execute(query, (username,))
```

This change separates the user input from the SQL instructions. It also avoids selecting the password column, which was not needed for the username lookup. I still need to verify the response behavior because the returned records no longer have the same columns as before.

![SAST workflow execution](image-4.png)

![SAST proposed code change](image-5.png)

### 2.2 Preparing the test environment

I downloaded the remote references and created two detached worktrees so I could test the original and the proposed code without modifying `main` or merging the PR.

```bash
git fetch origin
git worktree add --detach ../lab-sast-before 19c3d63535c56e3444b775f74a7aa352f12861fa
git worktree add --detach ../lab-sast-after 56d8d4e152fba6516c5e75367160738dfbd88b6f
```

I built an image for each revision and started both containers using different local ports.

```bash
docker build -t research-sast:before ../lab-sast-before/target-app
docker build -t research-sast:after ../lab-sast-after/target-app
docker run -d --rm --name sast-before -p 127.0.0.1:5001:5000 research-sast:before
docker run -d --rm --name sast-after -p 127.0.0.1:5002:5000 research-sast:after
```

Both images were built and both containers appeared as running in `docker ps`. This shows that the change did not prevent the application from starting. I did not record functional tests of the SQL endpoint in this execution, so I cannot yet conclude that the normal username lookup and the handling of invalid input work as expected.

### 2.3 Security re-scan

I ran Semgrep from the root of each worktree using the same two rulesets, severity filter and target directory. The following commands show the intended separate output files for the comparison.

```bash
# Before (from lab-sast-before)
semgrep scan --config p/default --config p/owasp-top-ten --severity ERROR --sarif-output=../sast-before.sarif target-app/

# After (from lab-sast-after)
semgrep scan --config p/default --config p/owasp-top-ten --severity ERROR --sarif-output=../sast-after.sarif target-app/
```

Both SARIF reports identify Semgrep OSS 1.188.0 and contain identical rule definitions (334). The terminal summaries show that 193 rules were executed on 12 files, with approximately 100% of lines parsed. Both scans completed successfully. The original terminal log has an inconsistent output filename for the before command, but the two saved SARIF files contain the correct distinct results.

| Metric | Before | After |
| --- | ---: | ---: |
| Files scanned | 12 | 12 |
| Rules executed | 193 | 193 |
| Total findings | 11 | 8 |
| Selected SQL-related findings | 3 | 0 |

![SAST before scan](image-1.png)

![SAST after scan](image.png)

I compared the rule IDs, file paths and line ranges in the two reports. These were the only three detections removed:

| Rule ID | Original location | After |
| --- | --- | --- |
| `python.django.security.injection.tainted-sql-string.tainted-sql-string` | `app.py:51` | Not detected |
| `python.flask.security.injection.tainted-sql-string.tainted-sql-string` | `app.py:51` | Not detected |
| `python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query` | `app.py:52` | Not detected |

The remaining eight findings matched the original report, and no new Semgrep findings appeared. The selected finding fix rate based on the re-scan was 3/3 (100%), and the security delta (after minus before) was -3, a reduction of 27.27% in the total findings for this scan.

For me, this result also shows why grouping the findings into a remediation unit was useful. One change was enough to remove three overlapping detections, rather than asking the LLM to generate three separate patches. This does not mean I fixed three independent vulnerabilities or that the whole application is secure. I have scanner-based evidence of the improvement, but still need the endpoint-level functional and security checks.

Evidence: [Before SARIF](results/sast/sast-before.sarif) | [After SARIF](results/sast/sast-after.sarif).

## 3. SCA — Flask dependency

### 3.1 Generated remediation

For SCA, I selected a direct Python dependency, Flask 2.3.3, with the advisory `GHSA-68rp-wp8r-4726` (`CVE-2026-27205`). The report identifies version 3.1.3 as the fixed version. The [workflow](https://github.com/varfmx21/devsecops-pipeline-research/actions/runs/47718474508) generated and validated a patch and created [draft PR #3](https://github.com/varfmx21/devsecops-pipeline-research/pull/3).

The proposed change was limited to `target-app/requirements.txt`:

```diff
- Flask==2.3.3
+ Flask==3.1.3
```

The other declared dependencies were unchanged. I wanted to check whether the version proposed by the LLM was actually installed, whether it was compatible with the application and whether the selected advisory disappeared from the rebuilt image.

![SCA workflow execution](image-2.png)

![SCA proposed dependency change](image-3.png)

### 3.2 Preparing the test environment

I used the same original revision as for SAST, but this time I compared it with the SCA PR revision.

```bash
git fetch origin
git worktree add --detach ../lab-sca-before 19c3d63535c56e3444b775f74a7aa352f12861fa
git worktree add --detach ../lab-sca-after 639e52286d575a2fca721bd40b71a265aa2368bb
docker build -t research-sca:before ../lab-sca-before/target-app
docker build -t research-sca:after ../lab-sca-after/target-app
docker run -d --rm --name sca-before -p 127.0.0.1:5003:5000 research-sca:before
docker run -d --rm --name sca-after -p 127.0.0.1:5004:5000 research-sca:after
docker ps
```

The images were built successfully and `docker ps` showed both SCA containers running. The tests used the same Dockerfile, with `python:3.9-slim` as the base image tag. I did not pin the base image by digest for this iteration.

### 3.3 Functional tests

I checked the actual installed version instead of only looking at the change in `requirements.txt`.

```bash
docker exec sca-before python -c "from importlib.metadata import version; print(version('flask'))"
docker exec sca-after python -c "from importlib.metadata import version; print(version('flask'))"
```

The results were `2.3.3` before and `3.1.3` after, confirming that the proposed dependency was installed in the new image.

I then checked whether the installed dependencies had conflicting requirements.

```bash
docker exec sca-before python -m pip check
docker exec sca-after python -m pip check
```

Both containers returned `No broken requirements found.`

Finally, I sent normal HTTP requests to three existing routes in both containers.

```bash
for port in 5003 5004; do
  for path in "/" "/xss?name=Visitor" "/hash?data=test"; do
    echo "Port: $port - Endpoint: $path"
    /usr/bin/curl -sS -o /dev/null -w "HTTP %{http_code}\n" "http://127.0.0.1:$port$path"
  done
done
```

| Functional check | Before | After |
| --- | --- | --- |
| Image build | Passed | Passed |
| Container startup | Passed | Passed |
| Installed Flask version | 2.3.3 | 3.1.3 |
| Dependency check (`pip check`) | Passed | Passed |
| `GET /` | HTTP 200 | HTTP 200 |
| `GET /xss?name=Visitor` | HTTP 200 | HTTP 200 |
| `GET /hash?data=test` | HTTP 200 | HTTP 200 |

All three tested routes remained reachable after updating Flask (3/3 HTTP status checks passed). These checks give me preliminary evidence of functional integrity, but they do not verify the full response contents or all application features. The request to `/xss` is only a normal functional check, not a test that XSS has been fixed.

### 3.4 Security re-scan

I recorded the Syft and Grype versions and updated the vulnerability database once before both scans.

```bash
syft version
grype version
grype db update
grype db status
```

I used Syft 1.57.2 and Grype 0.122.1. Both Grype JSON reports record the same valid database, schema v6.1.10, built on 6 December 2026 at 06:20:04 UTC.

I generated a CycloneDX SBOM for each image to compare the installed packages.

```bash
syft docker:research-sca:before -o cyclonedx-json=../sca-before-sbom.json
syft docker:research-sca:after -o cyclonedx-json=../sca-after-sbom.json
```

Syft cataloged 133 packages in each image. The SBOMs confirm the Flask version change; the package name/type/version comparison did not show any other package changes. Both SBOMs also contain file and OS component entries, which are not counted as additional packages here.

I then scanned both SBOMs with Grype using `--only-fixed` and disabled automatic database updates to keep the vulnerability data consistent.

```bash
GRYPE_DB_AUTO_UPDATE=false grype sbom:../sca-before-sbom.json --only-fixed -o json > ../sca-before.json
GRYPE_DB_AUTO_UPDATE=false grype sbom:../sca-after-sbom.json --only-fixed -o json > ../sca-after.json
```

Both scans completed. To get the total number of active matches I used the JSON output rather than the combined severity summary in the terminal.

```bash
jq '.matches | length' ../sca-before.json
jq '.matches | length' ../sca-after.json
```

| Severity (active matches) | Before | After |
| --- | ---: | ---: |
| Critical | 24 | 24 |
| High | 193 | 193 |
| Medium | 163 | 163 |
| Low | 37 | 36 |
| Negligible | 11 | 11 |
| Unknown | 3 | 3 |
| **Total** | **431** | **430** |
| Ignored matches (separate) | 179 | 179 |

I filtered the matches for Flask and the selected advisory to verify that the reduction was related to the actual remediation unit.

```bash
for report in ../sca-before.json ../sca-after.json; do
  jq '[.matches[] | select(
    (.artifact.name | ascii_downcase) == "flask" and
    (.vulnerability.id == "GHSA-68rp-wp8r-4726" or .vulnerability.id == "CVE-2026-27205")
  )]' "$report"
done
```

Before the update, Grype reported one exact direct match for Flask 2.3.3, with native severity Low and fixed version 3.1.3. After the update, the filter returned `[]`.

To check for new detections, I compared the combinations of package name, package type and vulnerability ID.

```bash
jq -n --slurpfile before ../sca-before.json --slurpfile after ../sca-after.json \
  'def keys($r): [$r.matches[] | {package: .artifact.name, type: .artifact.type, vulnerability: .vulnerability.id}] | unique;
   keys($after[0]) - keys($before[0])'
```

The result was `[]`. No new combinations were detected within this scan scope. The report comparison also shows that the only removed active match was the selected Flask advisory.

The scanner-based fix rate was 1/1 (100%), and the security delta was -1, a reduction of approximately 0.23% of all active matches. Even though the overall reduction is small, this was the expected result because I only selected one dependency advisory, not all the vulnerabilities in the image. The functional checks also show that the updated version can be installed and used by the tested routes. 

Evidence: [Before SBOM](results/sca/sca-before-sbom.json) | [After SBOM](results/sca/sca-after-sbom.json) | [Before Grype JSON](results/sca/sca-before.json) | [After Grype JSON](results/sca/sca-after.json).

## 4. Preliminary V1 results

I collected the following generation metrics from the three initial GitHub Actions runs. The elapsed time refers to the generation stage measured by the script, not the full workflow or manual testing time. The cost is the estimated peak price without cache discounts, not the actual invoice.

| Metric | SAST (SQLi) | SCA (Flask) | DAST (CSP) |
| --- | ---: | ---: | ---: |
| Selected findings | 3 | 1 | 5 |
| Payload bytes | 5979 | 3549 | 10355 |
| Input tokens | 1957 | 1477 | 3158 |
| Output tokens (includes reasoning) | 806 | 278 | 2198 |
| Reasoning tokens | 470 | 183 | 1895 |
| Total tokens | 2763 | 1755 | 5356 |
| Generation time (s) | 3.392 | 1.592 | 9.981 |
| Estimated cost (USD) | 0.0015543 | 0.0007767 | 0.0035850 |
| Applicable patch | Yes | Yes | Blocked |
| Draft PR | #2 | #3 | None |
| Scanner-based fix rate | 3/3 | 1/1 | Not evaluated |
| New findings in respective scanner | 0 | 0 | Not evaluated |
| Security delta | -3 | -1 | Not evaluated |
| Functional integrity | Startup only | Basic checks passed | Not evaluated |

For the initial three attempts, I obtained a response from the API in all three cases and an applicable patch and draft PR in two (66.7%). The total consumption was 9874 tokens and the estimated cost was $0.005916. The two evaluated units removed all four of their selected findings (4/4), but I cannot report a 100% fix rate for the complete pilot because the five DAST findings have not been evaluated. I also cannot combine Semgrep and Grype totals as if they were equivalent vulnerabilities.

These results give me preliminary evidence for SQ4 at L1. The pipeline can produce useful candidate changes at a low API cost, and the re-scans provide evidence beyond the fact that a PR was created. However, the sample is small, the evaluation covers only one unit per scanner, and each successful candidate was re-scanned with its respective scanner rather than all three scanners. The complete security delta, regression testing, historical provenance and other autonomy levels still need further evaluation.

## 5. DAST — Initial blocked attempt and lessons learned

For DAST I selected the Content Security Policy Header Not Set alert (`10038-1`) from OWASP ZAP. This unit contains five alert instances across four routes (`/`, `/robots.txt`, `/sitemap.xml` and `/xss`). I expected a shared application-level change rather than five individual patches.

During the [first DAST attempt](https://github.com/varfmx21/devsecops-pipeline-research/actions/runs/47718523318), the payload preparation and SHA-256 review check passed and DeepSeek returned a response. The candidate passed the initial agent response checks, but the next stage failed with `PatchError`. The generation job exited with code 1 and the PR publication job was skipped.

I reviewed the implementation and found that the error occurred when `pilot-v1.py` called `PATCH['make_patch'](...)`. The controller can reject a patch for several reasons, such as an ambiguous source match, failure to apply the diff, or sensitive content in the diff. The error handler only records the exception type and discards the rejected candidate, so I cannot establish the exact reason for this specific attempt.

One possible explanation is that a CSP fix near the Flask initialization caused the Git diff to include an existing hardcoded test secret in its three surrounding context lines. The diff sanitizer would block this even if the LLM did not change the secret. This is a hypothesis, not a confirmed root cause.

What I learned from this attempt is that a successful LLM response does not guarantee that the proposed change can be applied or published. The controller adds another boundary between the model and the repository, but its current error reporting is not detailed enough to understand every rejection. I want to improve this by recording a safe rejection reason and testing the suspected issue without sending or publishing sensitive values. I will keep the first failed attempt as evidence and record any retry as a separate experiment, including the implementation changes, new PR (if created) and before/after ZAP and functional tests. At this stage, the DAST remediation and its effectiveness remain unverified.

### 5.1 Diagnostic retries

Before changing the context, I wanted to understand why the controller was rejecting the DAST candidate. I first improved the error reporting in `pilot-v1.py` and then added additional logging to the `screen_diff()` function in `apply-patch.py`.

During the second diagnostic attempt, I obtained the following output:

```text
[DEBUG] Detection rules: {'quoted_credential': 1}
[DEBUG] Type: unchanged_context | Rules: {'quoted_credential': 1}
```

This confirmed that the last rejection was caused by an existing credential included in the unchanged Git diff context, rather than sensitive content detected in the lines added by the LLM.

After reviewing the original application, I identified that line 17, which contains a hardcoded Flask secret key, was the only line matching this detection rule. Since Git includes three surrounding lines when generating the diff, a modification near the Flask initialization can include this credential even if the LLM does not modify it.

| Attempt | Tokens | Generation time (s) | Estimated cost (USD) | Result |
| --- | ---: | ---: | ---: | --- |
| Initial | 5356 | 9.981 | 0.0035850 | Unknown PatchError |
| Diagnostic 1 | 4040 | 4.711 | 0.0020040 | Sensitive content in diff |
| Diagnostic 2 | 5143 | 10.828 | 0.0033276 | Credential in unchanged context |

The three DAST attempts consumed 14539 tokens, with a combined estimated cost of $0.0089166.

The controller prevented the publication of all three candidates. However, the exact cause of the initial attempt cannot be confirmed retrospectively because the rejected candidate was not retained.

### 5.2 Provisional solution: improving the remediation context

I considered allowing the LLM to replace hardcoded credentials with safe placeholder values. However, I decided not to follow this approach because it would introduce changes outside the selected remediation unit.

The objective of this experiment is to remediate the missing CSP header, not to remediate hardcoded credentials. Changing both could introduce functional regressions and make it more difficult to attribute the results to the selected remediation.

Instead, I decided to improve the context provided to the LLM by including an alternative location near the application startup block and explaining the constraints imposed by the patch controller.

For this iteration, I kept the original application, selected findings, model, system prompt, allowed file and security controls unchanged. The model still needs to generate the actual remediation.

### 5.3 Limitations and lessons learned

One disadvantage of this solution is that it requires human knowledge about the application and its structure. In this case, I manually identified an alternative location where the LLM could implement the remediation without including the hardcoded credential in the surrounding diff.

This approach may not scale to larger applications where suitable remediation locations are more difficult to identify. The additional instructions are also guidance for the model rather than an independently enforced location restriction.

What I learned from these attempts is that context enrichment should consider not only the vulnerability and the relevant source code, but also the limitations and security policies of the components responsible for validating and publishing the remediation.

The controller behaved as designed, but its conservative policy reduced the ability of the pipeline to publish an otherwise potentially valid candidate.

For a future iteration, I want to investigate more general approaches to context selection and secret-aware patch generation without weakening the existing security boundaries.

### 5.4 Guided retry — generated remediation

After improving the DAST context in `pilot-units.json`, I extended the final source fragment from lines 131–133 to 124–133 and instructed the LLM to prefer an application-wide response handler before the startup block. I also specified that it should not modify the existing credentials or unrelated functionality. The system prompt, model and diff screening policy remained unchanged.

The repository commit used as the patch base changed, but the original application did not. The `target-app` Git tree is identical in the SAST/SCA base commit and the DAST base commit (`3af7f0cb8c158067965013f9ee546bf33fe26d51`). Therefore, I changed the remediation context, not the application baseline. This is a guided follow-up experiment rather than an identical repetition of the initial DAST attempt.

The first guided workflow ([run #6](https://github.com/varfmx21/devsecops-pipeline-research/actions/runs/47733292613)) failed with `JSONDecodeError` before calling the API. After correcting the JSON syntax, the [guided retry, run #7](https://github.com/varfmx21/devsecops-pipeline-research/actions/runs/47733621717), passed the controller checks and created [draft PR #4](https://github.com/varfmx21/devsecops-pipeline-research/pull/4).

The LLM added an `@app.after_request` handler before the startup block. It sets the following header without changing the existing routes, credentials or application startup:

```text
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'
```

![DAST draft PR](image-6.png)
![DAST proposed code change](image-7.png)

| Metric | Initial DAST attempt | Guided retry |
| --- | ---: | ---: |
| Payload bytes | 10355 | 11420 |
| Input tokens | 3158 | 3367 |
| Output tokens (includes reasoning) | 2198 | 1224 |
| Total tokens | 5356 | 4591 |
| Generation time (s) | 9.981 | 4.983 |
| Estimated cost (USD, peak without cache) | 0.0035850 | 0.0024789 |
| Applicable patch | No | Yes (855 bytes) |
| Draft PR | None | #4 |

The new patch passed diff screening, Git apply validation and disposable replay. The model followed the additional context guidance without requiring an exception to the sensitive-content policy. Although the guided attempt used fewer tokens and less time than the first attempt, I cannot conclude from one successful retry that the improved context consistently reduces cost or latency.

### 5.5 Functional tests

I evaluated the original application and the DAST candidate separately using the following revisions. I did not merge the PR.

| Revision | Commit |
| --- | --- |
| DAST patch base | `3676db2a5f802880595a8ca977f3b688ae2e8c85` |
| DAST candidate | `2c1bd9d41ba32377333a1fafe55cf028987f2874` |

I used the two Docker images, `research-dast:before` and `research-dast:after`, and confirmed that both containers were running with `docker ps`. The original application was available on port 5005 and the candidate on port 5006.

I used curl to compare the HTTP status codes and check the presence of the CSP header on normal and error responses.

```bash
for port in 5005 5006; do
  for path in "/" "/xss?name=Visitor" "/robots.txt" "/sitemap.xml"; do
    echo "Port: $port - Endpoint: $path"
    /usr/bin/curl -sS -D - -o /dev/null "http://127.0.0.1:$port$path" |
      /usr/bin/grep -Ei '^HTTP/|^Content-Security-Policy:'
  done
done
```

| Endpoint | Before | After | Status preserved |
| --- | --- | --- | --- |
| `/` | 200, no CSP | 200, CSP | Yes |
| `/xss?name=Visitor` | 200, no CSP | 200, CSP | Yes |
| `/robots.txt` | 404, no CSP | 404, CSP | Yes |
| `/sitemap.xml` | 404, no CSP | 404, CSP | Yes |

All four responses contained the expected CSP header after remediation, compared with none before. The two missing routes continued to return 404, so the change did not alter their expected status codes.

I also compared the response bodies of three existing routes using `diff` to check that the new header did not change their normal content.

```bash
for path in "/" "/xss?name=Visitor" "/hash?data=test"; do
  echo "Testing: $path"
  /usr/bin/diff <(/usr/bin/curl -fsS "http://127.0.0.1:5005$path") \
    <(/usr/bin/curl -fsS "http://127.0.0.1:5006$path") &&
    echo "PASS: Identical response body"
done
```

All three response bodies were identical. These results provide preliminary evidence that the remediation preserves the tested behavior: 4/4 status checks and 3/3 response-body comparisons passed. They do not establish full functional integrity, since browser enforcement, the SQL injection endpoint and other error paths were not tested in this set of manual checks.

### 5.6 Security re-scan

I compared two new ZAP reports against the same target URL (`http://dast-target:5000`). Both reports record ZAP 2.17.1 and 19 discovered endpoints. For this provisional evaluation I planned a passive baseline scan rather than repeating the historical full scan. The retained logs do not include the exact ZAP invocation, image digest or complete request history, so I cannot independently establish identical scan settings or coverage from the reports alone.

I filtered alert reference `10038-1` to check if ZAP still detected responses without CSP.

```bash
for report in ../dast-reports/before/dast-before.json ../dast-reports/after/dast-after.json; do
  jq '[.site[].alerts[] | select(.alertRef == "10038-1")]' "$report"
done
```

The alert was still present in the after report. The number of reported instances decreased from five to four, but the affected URLs changed.

| Before CSP finding locations | After CSP finding locations |
| --- | --- |
| `/` (root URL) | `/sqli` |
| `/deserialize` | `/sqli?btn=Confirm+Pin&pin=ZAP` |
| `/robots.txt` | `/sqli?btn=Confirm+Pin&pin=ZAP&user=admin` |
| `/sitemap.xml` | `/sqli?user=admin` |
| `/traverse?file=README.md` | — |

The before scan did not reproduce exactly the same five instances from the historical corpus. None of the five CSP instance identities in the new before report appeared in the after report, but four different instances were detected on `/sqli`. The alert also changed from `systemic: true` to `systemic: false`. This supports a more localized remaining issue, not complete elimination of the finding. I directly verified CSP on `/`, `/robots.txt`, `/sitemap.xml` and `/xss?name=Visitor`, but I did not collect the response headers or status codes for the four remaining ZAP instances. I cannot yet establish why those responses lack CSP. One possibility is an error response outside the normal Flask response-handler path, which requires further testing rather than an assumption.

I counted the alert groups and instances separately using the JSON reports.

```bash
for report in ../dast-reports/before/dast-before.json ../dast-reports/after/dast-after.json; do
  jq '{
    alert_groups: ([.site[].alerts[]] | length),
    alert_instances: ([.site[].alerts[].instances[]] | length),
    csp_missing_instances: ([.site[].alerts[] |
      select(.alertRef == "10038-1") | .instances[]] | length)
  }' "$report"
done
```

| Metric | Before | After | Delta (after − before) |
| --- | ---: | ---: | ---: |
| Alert groups | 8 | 7 | -1 |
| Alert instances | 31 | 23 | -8 |
| Missing CSP instances | 5 | 4 | -1 |
| Medium alert groups | 2 | 1 | -1 |
| Low alert groups | 3 | 3 | 0 |
| Informational alert groups | 3 | 3 | 0 |

I compared the alert references and then the instance identities (`alertRef`, `uri`, `method`, `param`) to identify detections that were no longer reported and detections that appeared after the change.

```bash
jq -n --slurpfile before ../dast-reports/before/dast-before.json \
  --slurpfile after ../dast-reports/after/dast-after.json \
  'def refs($r): [$r.site[].alerts[].alertRef] | unique;
   {removed: (refs($before[0]) - refs($after[0])),
    introduced: (refs($after[0]) - refs($before[0]))}'

jq -n --slurpfile before ../dast-reports/before/dast-before.json \
  --slurpfile after ../dast-reports/after/dast-after.json \
  'def keys($r): [$r.site[].alerts[] | .alertRef as $ref |
    .instances[] | {alertRef: $ref, uri, method, param}] | unique;
   {removed: (keys($before[0]) - keys($after[0])),
    introduced: (keys($after[0]) - keys($before[0]))}'
```

No new alert references appeared. The `10020-1` Missing Anti-clickjacking Header alert was no longer reported, which is consistent with the new `frame-ancestors 'none'` directive. At instance level, 13 identities disappeared and five appeared: four missing CSP instances on `/sqli` and one missing X-Content-Type-Options instance on `/hash?data=test`. I cannot attribute every change to the patch because the two scans may have reached different requests or responses.

Both reports also contain scan warnings: the before scan records 51 logged ZAP errors and 67% network failures, while the after scan records 49 logged errors and 68% network failures. These are scanner-reported insights; without `zap.log` and the complete request history I cannot establish their cause or whether all relevant responses were covered. The matching endpoint counts alone do not prove equal coverage.

The observed net reduction was 25.81% of all alert instances (31 to 23) and 20% of missing CSP instances (5 to 4). I report these as descriptive count reductions, not a verified DAST fix rate. The direct header checks demonstrate that the change works on the four tested responses, but the remaining CSP detections and scan limitations prevent me from classifying the complete remediation unit as resolved. I also do not claim that adding CSP fixes the underlying XSS vulnerability.

Evidence: [Before JSON](results/dast/dast-before.json) | [After JSON](results/dast/dast-after.json) | [Before HTML](results/dast/dast-before.html) | [After HTML](results/dast/dast-after.html).

## 6. V1 conclusions

I completed the preliminary L1 evaluation for the three selected remediation units. The initial result was two applicable patches and draft PRs out of three attempts (66.7%). After diagnosing the DAST rejection and improving the context, I obtained a draft PR for the third unit as well. This gives me three published candidates for three selected units, but not a 100% first-attempt success rate or a 100% remediation success rate.

| Metric | SAST (SQLi) | SCA (Flask) | DAST (CSP, guided retry) |
| --- | --- | --- | --- |
| Draft PR | #2 | #3 | #4 |
| Applicable patch | Yes | Yes | Yes, after context guidance |
| Scanner result | 11 → 8 findings | 431 → 430 active matches | 31 → 23 alert instances |
| Selected finding outcome | 3/3 no longer detected | 1/1 no longer detected | Partial; 5 → 4 CSP instances, locations changed |
| Scanner-based fix rate | 100% | 100% | Not established |
| Net security delta | -3 | -1 | -8 instances (-1 group) |
| Newly observed detections | 0 | 0 | 0 new alert references; 5 new instance identities |
| Functional evidence | Startup only | Basic checks passed | 4/4 status checks, 3/3 body checks |

Across the six actual remediation API attempts (excluding the synthetic smoke test and the JSON configuration failure), I obtained three applicable patches and draft PRs. This is a 50% attempt-level publication rate. Counting the configuration failure separately gives three successful workflows out of seven dispatched remediation workflows. The total measured consumption was 23648 tokens, with an estimated peak cost without cache discounts of $0.0137265. The DAST attempts account for 19130 tokens and $0.0113955 of that estimate. These costs are not actual updated provider charges and exclude infrastructure and human review time.

What I learned from V1 is that generating an applicable patch is different from demonstrating that a vulnerability has been resolved. SAST and SCA provided positive scanner-based results for the selected findings. DAST required additional human guidance to produce a publishable candidate and still requires investigation of the residual findings. I consider this sufficient to close the first exploratory iteration of the Lab evaluation, but not to conclude that the pipeline is ready for autonomous deployment. The small purposive sample, manual validation, unverified historical scan provenance and restricted scan scope limit the conclusions I can draw for SQ4. I have kept the PRs unmerged and have not evaluated the higher autonomy levels yet.
