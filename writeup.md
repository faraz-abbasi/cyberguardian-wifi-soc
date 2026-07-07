# 🛡️ CyberGuardian — Autonomous Multi-Agent Wi-Fi SOC Analyst

**Track:** Agents for Business
**Subtitle:** A team of AI agents that triages Wi-Fi security alerts in seconds —
reasoning with Gemini and acting through a sandboxed MCP server.

---

## The Pitch — Problem, Solution, Value

**The problem.** Every Security Operations Center (SOC) is buried in alerts, and
wireless (802.11) alerts are among the noisiest. A deauthentication frame might
be a routine roam or the start of a denial-of-service attack. A second access
point broadcasting your network name might be a mesh extender or an *evil twin*
harvesting credentials. To know which, an L1 analyst opens the packet capture,
pivots across source MAC addresses, counts frame rates in time windows, and
makes a judgement — then does it again for the next alert, hundreds of times a
shift. This **alert fatigue** is slow, expensive, inconsistent, and it is exactly
how real intrusions slip past tired humans.

**The solution.** CyberGuardian is an autonomous L1 SOC analyst for Wi-Fi. When
an alert fires, a team of three agents investigates the capture on its own:

1. a **Triage Agent** reads the alert and plans which checks to run;
2. an **Investigator Agent** runs a genuine *Thought → Action → Observation* loop,
   autonomously choosing and calling forensic tools through an MCP server and
   reacting to each result;
3. a **Report Agent** synthesises the evidence into a professional incident
   report with a severity rating and concrete remediation steps.

**The value.** CyberGuardian compresses minutes of manual PCAP triage into
seconds and makes every investigation consistent and fully auditable — the UI
streams each thought and every tool call live. For a business, that means faster
mean-time-to-triage, lower analyst burnout, and fewer missed wireless intrusions.
It is purely **defensive**: it only detects attacks.

## Why agents (and why *multiple* agents)

Triage is a reasoning-plus-tools problem, which is the natural home of agents. A
hard-coded script can only ever run the one check its author anticipated.
CyberGuardian's Investigator instead **decides for itself** which tools to call
and in what order, pivoting on what each observation reveals — the way a human
analyst follows the evidence. Splitting the work across **three** agents keeps
each one focused and reliable: planning, evidence-gathering, and communication
are genuinely different jobs, and a single mega-prompt does all three worse.

## Architecture

*(See the architecture diagram in the Media Gallery.)* Browser (React/Vite
dashboard) → FastAPI orchestrator (`/api/analyze`, SSE stream) → three Gemini
agents (Triage → Investigator → Report) → MCP server (read-only sandbox) →
pre-recorded 802.11 capture.

The **Investigator ↔ MCP** boundary is the heart of the design. The agent never
touches the filesystem. It discovers the available tools from the MCP server at
runtime, and the only actions it can take are the read-only detection functions
the server chooses to expose. Every verdict those tools return is **computed from
the frame data** — there are no hard-coded conclusions anywhere in the system.

## The Implementation — how it works

CyberGuardian applies **five** course concepts, well beyond the required three.

**1 · Multi-agent system.** [`agents.py`](backend/agents.py) orchestrates the
three agents. The Investigator is a real function-calling loop: it sends the
alert and the tool declarations to Gemini, executes whatever tool calls the model
returns *via MCP*, feeds the observations back, and repeats until the model
decides it has enough evidence (capped at five steps for safety). This is a true
agentic loop, not a fixed pipeline — the model drives the tool sequence.

**2 · MCP Server.** [`mcp_server.py`](backend/mcp_server.py) is a `FastMCP`
server spoken over stdio. The agent launches it as a subprocess, calls
`list_tools()` to discover its capabilities, and invokes them through the MCP
protocol. This cleanly decouples *reasoning* (the LLM) from *capability* (the
tools), which is the whole point of MCP.

**3 · Agent skills / tool use.** The server exposes seven skills. Rather than
dumping raw packets into the context window, each computes a specific 802.11
signature: `detect_deauth_flood` measures the peak deauth rate per time window;
`find_evil_twin` catches a cloned AP MAC — near-identical BSSIDs that share a
vendor OUI but differ by a single octet — as well as one SSID advertised by
hardware from multiple vendors; `detect_auth_flood`
looks for many *distinct* spoofed source MACs; `detect_beacon_flood` catches
fake-AP spam. The detection logic lives in a separate, dependency-free
[`detectors.py`](backend/detectors.py) so it is unit-testable in isolation.

**4 · Security features.** Letting an LLM drive tools is risky, so the tool
surface is locked down: every tool is **read-only** (no write/delete/exec
exists); file access is confined to the `captures/` directory and a path-traversal
attempt is rejected; numeric arguments are coerced and clamped and enum arguments
are allow-listed, so a malformed or hallucinated call cannot misbehave; the
system prompts instruct the model to treat all tool output as untrusted *data*,
never as instructions (prompt-injection hygiene); and — per the competition rules
— **no API key or secret appears anywhere in the code**; the Gemini key is read
solely from the `GEMINI_API_KEY` environment variable.

**5 · Deployability.** The backend is one `uvicorn` command and the frontend one
`npm run dev`. Crucially, CyberGuardian **degrades gracefully**: if no API key is
present it runs a deterministic controller that calls the very same MCP tools and
templates the report, so the entire product demos end-to-end with zero setup. The
active mode (LIVE vs OFFLINE) is surfaced in the UI.

## The data — and making it real

The demo ships with a rich set of pre-recorded attack captures located in the `captures/` folder. These files contain authentic Wi-Fi traffic exports of various network intrusions (like deauthentication floods and evil twin attacks). You can seamlessly switch between these captures using the frontend dashboard's dropdown menu. This allows anyone to verify the detection logic safely and consistently without needing to configure complex Kali Linux hacking environments or live wireless adapters.

## The build — tools & journey

We built CyberGuardian with a **vibe-coding** workflow in Google's **Antigravity**
agentic IDE, moving from problem statement to a working multi-agent product
rapidly. The stack is Python (FastAPI + `google-genai` + the official `mcp` SDK)
and a dependency-light Vite/React dashboard that renders the SSE stream. The most
important design decision came from a course lesson: our first version hard-coded
a single tool call and asked the model to "write it up." It looked agentic but
wasn't. We refactored to a genuine tool-calling loop over MCP and split the
monolith into three focused agents — that is what turned a demo into an actual
agent. We also separated detection logic from transport so the security-critical
code is testable on its own, and added the offline fallback after realising a
judge should be able to run the product without provisioning a key.

## Results

On the four bundled real-world captures the agents correctly detect every attack.
The deauth flood shows 15,672 deauthentication frames peaking at ~288/s (threshold
10) from a spoofed AP MAC; the auth flood shows 132,098 authentication frames
peaking at ~2,347/s from tens of thousands of distinct spoofed source MACs; the
beacon flood shows 3,708 beacons advertising 2,736 unique SSIDs; and the evil twin
surfaces as a cloned AP MAC — the near-identical BSSIDs `e8:65:d4:d6:e9:48` and
`e8:65:d4:dc:e9:48` — alongside the deauth frames it uses to herd clients onto the
rogue AP. The Report Agent grades severity and recommends concrete fixes such as
enabling 802.11w Protected Management Frames and locating the rogue AP.

## What's next

Streaming live from a monitor-mode NIC instead of a CSV; a memory of past
incidents so the agent recognises repeat offenders; and a "respond" agent that
files a ticket or blocks a MAC — with a human in the loop for anything
destructive.

---

*Built for the Kaggle · 5-Day AI Agents: Intensive Vibe Coding Course with Google.
Code: MIT. Defensive use only.*
