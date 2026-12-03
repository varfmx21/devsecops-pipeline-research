import json

INPUT = "03-workshop/artifacts/reduced-corpus/sast/semgrep.json"
OUTPUT = "03-workshop/artifacts/reduced-corpus/sast/sqli.json"

with open(INPUT, "r") as file:
    report = json.load(file)

findings = [
    finding
    for finding in report["findings"]
    if "CWE-89" in finding["cwe"]
    and finding["file_path"] == "target-app/app.py"
    and finding["start_line"] == 51
]

if len(findings) != 1:
    raise ValueError("Expected exactly one SQL Injection finding")

selected_report = {
    "scanner_type": "SAST",
    "tool": "semgrep",
    "findings": findings
}

with open(OUTPUT, "w") as file:
    json.dump(selected_report, file, indent=2)

print(f"Selected findings: {len(findings)}")
print(f"Report saved to: {OUTPUT}")