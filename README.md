# CyberGuardian: Autonomous Agentic SIEM

![CyberGuardian Banner](docs/thumbnail.png)

## Project Overview
CyberGuardian is an autonomous Security Information and Event Management (SIEM) assistant. Built for the Kaggle *AI Agents: Intensive Vibe Coding Capstone Project*, it leverages a Multi-Agent architecture to combat SOC analyst alert fatigue. When a threat is detected, the agent autonomously queries local network logs via a Model Context Protocol (MCP) server, analyzes packet headers using custom skills, and generates a professional forensic incident report.

## Architecture

![Architecture Diagram](docs/architecture.svg)

## Track: Agents for Business

## Quick Start Guide

### 1. Backend Setup
The backend runs the FastAPI orchestrator and the Gemini-powered Multi-Agent system.

1. Open a terminal and navigate to the backend folder:
   ```powershell
   cd D:\Projects\kaggle-project\backend
   ```
2. Activate the virtual environment:
   ```powershell
   .\venv\Scripts\activate
   ```
3. Ensure your Gemini API Key is loaded. You can paste it into the `backend/.env` file, or set it directly in PowerShell:
   ```powershell
   $env:GEMINI_API_KEY="your_gemini_api_key_here"
   ```
4. Start the backend server:
   ```powershell
   uvicorn main:app --reload
   ```

### 2. Frontend Setup
The frontend hosts the single-screen SOC dashboard (Splunk-style) that streams the agents' reasoning live.

1. Open a **new** terminal window and navigate to the frontend folder:
   ```powershell
   cd D:\Projects\kaggle-project\frontend
   ```
2. Start the Vite development server:
   ```powershell
   npm run dev
   ```

### 3. Running an Investigation
1. Open your web browser and navigate to `http://localhost:5173`.
2. In the top control bar, select the **Threat Type** you want to investigate (e.g., "Evil Twin").
3. Select one of your captured datasets from the **Capture File** dropdown menu (e.g., `evil_twin.csv`).
4. Click **LAUNCH INVESTIGATION**. 
5. Watch the dashboard as the Multi-Agent system streams its live thought process, executes the MCP network diagnostic tools over your captured data, and generates the final forensic report!

### 4. Analyze your own captures
CyberGuardian analyzes **pre-recorded** 802.11 captures — it does not need a live radio. To test it on your own data, capture Wi-Fi frames on a monitor-mode adapter (Linux is easiest) and export them to a tab- or comma-separated CSV, then drop the file into the `captures/` folder and pick it from the dashboard dropdown.

```bash
# On Linux, put your adapter into monitor mode, then export frames with tshark.
sudo airmon-ng start wlan0
tshark -i wlan0mon -T fields -E separator=/t \
  -e frame.time_epoch -e frame.len -e wlan.fc.type -e wlan.fc.subtype \
  -e wlan.sa -e wlan.da -e wlan.bssid -e wlan.ssid \
  > captures/my_capture.csv
```

The loader is schema-tolerant: it auto-detects tab vs comma, maps numeric `wlan.fc.subtype` codes to frame types (8 = Beacon, 11 = Auth, 12 = Deauth …), and only requires a timestamp plus the frame-control fields. All file access is **read-only** and confined to `captures/` (path traversal is rejected). Only capture on networks and hardware you own or are authorized to test.
