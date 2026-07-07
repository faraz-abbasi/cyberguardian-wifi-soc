"""
mcp_server.py
-------------
CyberGuardian's Model Context Protocol (MCP) server.

This is the ONLY bridge between the LLM agent and the local Wi-Fi capture.
The agent connects to this process over stdio, discovers the tools below via
the MCP protocol, and calls them to investigate the traffic.

Design:
  * All detection logic lives in `detectors.py` (pure, testable, read-only).
  * Each function here is a thin MCP wrapper that serialises the computed result
    to JSON so the LLM receives structured evidence.
  * There is NO write/delete/exec surface. The worst a compromised or
    prompt-injected agent can do is read bounded statistics about the capture.
"""

import json

from mcp.server.fastmcp import FastMCP

import detectors

mcp = FastMCP("CyberGuardian MCP Server")


@mcp.resource("wifi://capture/head")
def capture_head() -> str:
    """First 50 frames of the current capture (read-only) for context."""
    return json.dumps(detectors.load_frames()[:50], indent=2)


@mcp.tool()
def get_capture_summary() -> str:
    """Overview of the capture: frame count, duration, subtype mix, and the
    BSSIDs/SSIDs seen. Call this first to orient an investigation."""
    return json.dumps(detectors.get_capture_summary(), indent=2)


@mcp.tool()
def detect_deauth_flood(window_seconds: float = 1.0, threshold: int = 10) -> str:
    """Detect a deauthentication flood: too many Deauthentication frames in any
    time window. Returns the peak rate, threshold, and the top source MACs."""
    return json.dumps(detectors.detect_deauth_flood(window_seconds, threshold), indent=2)


@mcp.tool()
def find_evil_twin() -> str:
    """Detect an evil-twin / rogue AP: one SSID advertised by more than one
    BSSID (an attacker cloned the network name but not the AP's hardware MAC)."""
    return json.dumps(detectors.find_evil_twin(), indent=2)


@mcp.tool()
def detect_auth_flood(window_seconds: float = 1.0, threshold: int = 20) -> str:
    """Detect an authentication flood: many Authentication frames from many
    distinct (spoofed) source MACs, aimed at exhausting the AP."""
    return json.dumps(detectors.detect_auth_flood(window_seconds, threshold), indent=2)


@mcp.tool()
def detect_beacon_flood(window_seconds: float = 1.0, threshold: int = 30) -> str:
    """Detect a beacon flood: an abnormally high Beacon rate carrying many
    distinct fake SSIDs."""
    return json.dumps(detectors.detect_beacon_flood(window_seconds, threshold), indent=2)


@mcp.tool()
def top_talkers(n: int = 5) -> str:
    """Return the n most active source MAC addresses by frame count."""
    return json.dumps(detectors.top_talkers(n), indent=2)


@mcp.tool()
def list_frames(subtype: str, limit: int = 5) -> str:
    """Return up to `limit` raw frames of a given management subtype as evidence.
    `subtype` must be a known 802.11 subtype; anything else is rejected."""
    return json.dumps(detectors.list_frames(subtype, limit), indent=2)


if __name__ == "__main__":
    # Runs as a stdio MCP server; the agent launches it as a subprocess.
    mcp.run()
