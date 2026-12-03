# LLM Gemini
I CHOOSE GEMINI AND DEPPESEK because gemini have a free tier and deppesek is a very low cost for investigations like this
Deepsek | Gemini 

Metric / Feature	deepseek-flash (DeepSeek-V4.1-Flash-1017)	deepseek-v4-pro (DeepSeek-V4-Pro-0813)	gemini-4-hydrogen	gemini-3.8-flash	gemini-3.6-flash	gemini-3.5-flash-lite	gemini-3.1-flash-lite
Context Window (Input / Max Output)
	1,000,000 tokens
(Max output: 384K)	1,000,000 tokens
(Max output: 384K)	1,048,576 tokens (1M)
(Max output: 65,536)	1,048,576 tokens (1M)
(Max output: 65,536)	1,048,576 tokens (1M)
(Max output: 65,536)	1,048,576 tokens (1M)
(Max output: 65,536)	1,048,576 tokens (1M)
(Max output: 65,536)
Cybersecurity Safety & Refusal Control
	Low refusal (default safety_check: low; optional high risk filter). Core terms prohibit malicious abuse, but defensive patching is rarely blocked.	Low refusal (default safety_check: low; optional high risk filter). Ideal for raw DAST/SAST payloads without false-positive blocks.	Configurable (OFF by default) for dangerous_content via safety_settings. Unmodifiable core protection only blocks active cyberattack generation.	Configurable (OFF by default) for dangerous_content via safety_settings. Unmodifiable core protection only blocks active cyberattack generation.	Configurable (OFF by default) for dangerous_content via safety_settings. Unmodifiable core protection only blocks active cyberattack generation.	Configurable (OFF by default) for dangerous_content via safety_settings. Unmodifiable core protection only blocks active cyberattack generation.	Configurable (OFF by default) for dangerous_content via safety_settings. Unmodifiable core protection only blocks active cyberattack generation.
Reasoning Capabilities
	Hybrid / Toggleable
thinking: {"type": "enabled"} (default) or "disabled", with reasoning_effort control.	Hybrid / Toggleable
thinking: {"type": "enabled"} (default) or "disabled", exposing reasoning_content trace.	Dynamic Thinking
Controlled via thinking_level: low, medium, high (default), xhigh.	Dynamic Thinking
Controlled via thinking_level: low, medium (default), high.	Dynamic Thinking
Controlled via thinking_level: minimal, low, medium (default), high.	Dynamic Thinking
Controlled via thinking_level: minimal (default), low, medium, high.	Dynamic Thinking
Controlled via thinking_level: minimal (default), low, medium, high.
Minimum Context Needed (Recommended for CI/CD)
	8k–32k (SAST)
64k–128k+ (DAST/SCA)
Optimized for high-volume agentic loops & auto-caching.	16k–32k (SAST)
128k+ (DAST/SCA)
Best for deep multi-file architectural tracing.	8k–32k (SAST)
128k+ (DAST/SCA)
Primary agentic coding & multi-step root-cause analysis.	8k–32k (SAST)
128k+ (DAST/SCA)
Balanced agentic workflows & multi-file correlation.	8k–32k (SAST)
64k–128k (DAST/SCA)
Token-efficient general coding & log parsing.	4k–16k (SAST triage)
Best for fast false-positive filtering & simple fixes.	4k–16k (SAST triage)
High-throughput classification & routing subagents.

FUENTES: https://api-docs.deepseek.com/quick_start/pricing/
https://aistudio.google.com/docs/models