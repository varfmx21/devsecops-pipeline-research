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
