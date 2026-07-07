"""
main.py
-------
FastAPI backend for CyberGuardian.

Exposes the multi-agent orchestrator (agents.run_investigation) as a
Server-Sent Events (SSE) stream so the React dashboard can render each agent's
thought, every MCP tool call, and the final forensic report as they happen.

No secrets live here. The Gemini key is read from the GEMINI_API_KEY
environment variable inside agents.py; nothing is hard-coded.
"""

import json
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

import agents
import detectors

app = FastAPI(title="CyberGuardian SIEM API")

# Dev CORS: the Vite dev server runs on a different port. By default only
# localhost is allowed. To view the dashboard from ANOTHER machine (e.g. app on
# Windows, backend+capture on Linux), set CYBERGUARDIAN_CORS to that origin, or
# "*" for a quick demo on a trusted LAN:
#   export CYBERGUARDIAN_CORS="http://192.168.1.60:5173"   # or "*"
_default_cors = "http://localhost:5173,http://127.0.0.1:5173"
_origins = [o.strip() for o in os.environ.get("CYBERGUARDIAN_CORS", _default_cors).split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_methods=["POST", "GET"],
    allow_headers=["*"],
)


class AnalysisRequest(BaseModel):
    threat_type: str = "Unknown Anomaly"
    target: str = ""
    capture_file: str = "deauth_flood.csv"

@app.get("/api/captures")
def list_captures():
    """List available CSV capture files."""
    captures_dir = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", "captures"))
    files = []
    if os.path.exists(captures_dir):
        for f in os.listdir(captures_dir):
            if f.endswith(".csv"):
                files.append(f)
    return {"files": sorted(files)}


@app.get("/api/health")
def health():
    """Liveness probe + which run mode is active (live LLM vs deterministic)."""
    import os
    return {"status": "ok", "mode": "live" if os.environ.get("GEMINI_API_KEY") else "offline"}


@app.get("/api/capture-summary")
def capture_summary(file: str = "deauth_flood.csv"):
    """Lightweight capture overview for the dashboard header (read-only)."""
    os.environ["CYBERGUARDIAN_CAPTURE_FILE"] = file
    return detectors.get_capture_summary()


@app.get("/api/analytics")
def analytics(file: str = "deauth_flood.csv"):
    """Traffic composition + a per-second timeline by frame subtype, for the
    dashboard's donut and timeline charts. Read-only, no LLM calls."""
    os.environ["CYBERGUARDIAN_CAPTURE_FILE"] = file
    return detectors.analytics()


@app.post("/api/analyze")
async def analyze(request: AnalysisRequest):
    """Stream the multi-agent investigation as SSE (one JSON event per line)."""
    async def event_stream():
        try:
            async for event in agents.run_investigation(request.threat_type, request.target, request.capture_file):
                yield f"data: {json.dumps(event)}\n\n"
        except Exception as exc:  # never leak a stack trace to the client
            yield f"data: {json.dumps({'type': 'error', 'message': str(exc)})}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
