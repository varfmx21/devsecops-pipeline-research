# 26 / Nov/ 2027
find some autonomy level already created from other enterprises and or create a new one based on my resarch and find a new vuln app for sast but i can use it for dast and sca with minor changes from other user in github.
# 27 / Nov / 2027
I learn that sast if exit failure, and if we dont have "if: always()" next to the step, it broke the pipeline
I learn to put "security-events: write" in permissions to cicd create security events
I learn to separate the jobs in each tool, beacuse one tool can be failed and can be the otrher tool doesnt run 
The pipeline run correctly with a lot of fixes, we obtain artifacts from dast (html, json and md), sast (sarif) and sca (sarif) and obtain data with jq. Selecting the tools for SCA, SAST AND DAST
# 29 / Nov / 2027
I did only one vuln sqli to test my first cicd pipeline with LLM, beacuse a lot of consumption of LLM can be uased if a lot of vuln is in the prompts