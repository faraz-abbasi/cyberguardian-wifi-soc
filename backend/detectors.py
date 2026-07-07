"""
detectors.py
------------
Pure, dependency-free 802.11 attack-detection logic.

Kept separate from the MCP transport (mcp_server.py) so the detection functions
are unit-testable on their own and cannot be affected by anything in the agent
or network layer. Every function is READ-ONLY and returns a computed verdict -
never a hard-coded conclusion.

Security notes:
  * File access is confined to LOGS_DIR (path-traversal is rejected).
  * Numeric arguments are coerced and clamped so bad/hallucinated tool calls
    cannot push the detectors into pathological states.
  * Enum arguments (frame subtype) are allow-listed.
"""

import csv
import os
from collections import Counter, defaultdict

# All file access is confined to this resolved directory.
LOGS_DIR = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", "captures"))

KNOWN_SUBTYPES = {
    "Beacon", "Deauthentication", "Authentication",
    "ProbeRequest", "AssociationRequest", "Data",
}


def _safe_capture_path() -> str:
    """Resolve the capture path; refuse anything that escapes captures/."""
    capture_file = os.environ.get("CYBERGUARDIAN_CAPTURE_FILE", "deauth_flood.csv")
    path = os.path.realpath(os.path.join(LOGS_DIR, capture_file))
    if os.path.commonpath([LOGS_DIR, path]) != LOGS_DIR:
        raise ValueError("Path traversal blocked: access outside captures/ is denied.")
    return path


def load_frames() -> list[dict]:
    """Load the capture into memory. Read-only; never mutates the file."""
    path = _safe_capture_path()
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        first_line = f.readline()
        f.seek(0)
        delimiter = '\t' if '\t' in first_line else ','
        reader = csv.DictReader(f, delimiter=delimiter)
        
        normalized = []
        for row in reader:
            ft = row.get("frame_time") or row.get("frame.time_epoch") or row.get("timestamp") or "0"
            
            st = row.get("subtype")
            if not st:
                sub_val = row.get("wlan.fc.subtype")
                if sub_val is not None:
                    t_val = row.get("wlan.fc.type")
                    t = int(t_val) if str(t_val).isdigit() else 0
                    s = int(sub_val) if str(sub_val).isdigit() else 0
                    if t == 0:
                        if s == 8: st = "Beacon"
                        elif s == 11: st = "Authentication"
                        elif s == 12: st = "Deauthentication"
                        elif s == 4: st = "ProbeRequest"
                        elif s == 0: st = "AssociationRequest"
                        else: st = "Mgmt"
                    else:
                        st = "Data"
                else:
                    st = "Unknown"

            src = row.get("src_mac") or row.get("wlan.sa") or row.get("wlan.ta") or ""
            bssid = row.get("bssid") or row.get("wlan.bssid") or row.get("wlan.sa") or ""
            ssid = row.get("ssid") or row.get("wlan.ssid") or ""

            normalized.append({
                "frame_time": ft,
                "subtype": st,
                "src_mac": src,
                "bssid": bssid,
                "ssid": ssid
            })
        return normalized


def _clamp(value, low, high, default):
    try:
        v = float(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, v))


def _rate_per_window(times: list[float], window: float) -> tuple[float, float]:
    """Return (peak frames in any window-second bucket, peak per-second rate)."""
    if not times:
        return 0.0, 0.0
    buckets = Counter(int(t // window) for t in times)
    peak = max(buckets.values())
    return float(peak), peak / window


# --- detection functions ----------------------------------------------------
def analytics(bucket: float = 1.0) -> dict:
    """Traffic composition + a per-`bucket`-second timeline of frame counts by
    subtype, for the dashboard charts. Read-only."""
    frames = load_frames()
    if not frames:
        return {"total_frames": 0, "duration": 0, "subtype_counts": {}, "timeline": []}
    times = [float(r["frame_time"]) for r in frames]
    t0, t1 = min(times), max(times)
    subtypes = ["Beacon", "Data", "Deauthentication", "Authentication", "ProbeRequest"]

    # Bucket frame counts by subtype for the timeline chart. Time is RELATIVE to
    # the capture start (seconds from 0), not the absolute epoch, so the axis and
    # tooltip read as "0s .. Ns".
    n_buckets = max(1, int((t1 - t0) / bucket) + 1)
    timeline = [{"t": round(i * bucket, 1), **{s: 0 for s in subtypes}}
                for i in range(n_buckets)]
    for r in frames:
        idx = min(n_buckets - 1, int((float(r["frame_time"]) - t0) / bucket))
        st = r["subtype"] if r["subtype"] in subtypes else "Data"
        timeline[idx][st] += 1

    return {
        "total_frames": len(frames),
        "duration": round(t1 - t0, 1),
        "subtype_counts": dict(Counter(r["subtype"] for r in frames)),
        "timeline": timeline,
    }


def get_capture_summary() -> dict:
    frames = load_frames()
    if not frames:
        return {"error": "No capture loaded."}
    times = [float(r["frame_time"]) for r in frames]
    return {
        "total_frames": len(frames),
        "duration_seconds": round(max(times) - min(times), 2),
        "subtype_counts": dict(Counter(r["subtype"] for r in frames)),
        "unique_bssids": sorted({r["bssid"] for r in frames if r["bssid"]}),
        "unique_ssids": sorted({r["ssid"] for r in frames if r["ssid"]}),
    }


def detect_deauth_flood(window_seconds: float = 1.0, threshold: int = 10) -> dict:
    window = _clamp(window_seconds, 0.1, 10.0, 1.0)
    thr = _clamp(threshold, 1, 10000, 10)
    frames = load_frames()
    deauths = [r for r in frames if r["subtype"] == "Deauthentication"]
    peak, rate = _rate_per_window([float(r["frame_time"]) for r in deauths], window)
    sources = Counter(r["src_mac"] for r in deauths)
    return {
        "attack_detected": peak > thr,
        "signature": "deauth_flood",
        "total_deauth_frames": len(deauths),
        "peak_frames_per_window": peak,
        "peak_per_second": round(rate, 1),
        "window_seconds": window,
        "threshold": thr,
        "top_sources": sources.most_common(3),
    }


def _near_twin_bssids(bssids: set) -> list:
    """Pairs of BSSIDs that share a vendor OUI (first three octets) but differ in
    exactly ONE of the last three octets. That is the fingerprint of a *cloned*
    access-point MAC — an attacker copying a real AP's hardware address with a
    one-byte tweak — which a legitimate second AP would never do."""
    macs = sorted(b for b in bssids if b.count(":") == 5)
    pairs = []
    for i in range(len(macs)):
        a = macs[i].split(":")
        for j in range(i + 1, len(macs)):
            b = macs[j].split(":")
            if a[:3] == b[:3] and sum(a[k] != b[k] for k in (3, 4, 5)) == 1:
                pairs.append([macs[i], macs[j]])
    return pairs


def find_evil_twin() -> dict:
    """Two independent evil-twin signals, both computed from the frames:
      1. a cloned AP MAC (near-twin BSSIDs sharing a vendor OUI); and
      2. the classic case — one *named* SSID advertised by BSSIDs from more than
         one distinct vendor OUI (a rogue AP impersonating a network by name).
    Blank BSSIDs are skipped so they never surface as a phantom rogue."""
    frames = load_frames()
    beacon_bssids = set()
    named = defaultdict(set)
    for r in frames:
        if r["subtype"] != "Beacon" or not r["bssid"]:
            continue
        beacon_bssids.add(r["bssid"])
        ssid = r["ssid"]
        # Ignore short/noise fragments and tshark placeholders like "<MISSING>".
        if ssid and len(ssid) >= 4 and not ssid.startswith("<"):
            named[ssid].add(r["bssid"])

    twins = _near_twin_bssids(beacon_bssids)
    # Classic clone: same name, BSSIDs spanning 2+ vendor OUIs.
    cloned_ssids = {
        ssid: sorted(b) for ssid, b in named.items()
        if len(b) > 1 and len({m[:8] for m in b}) > 1
    }
    detected = bool(twins) or bool(cloned_ssids)
    return {
        "attack_detected": detected,
        "signature": "evil_twin",
        "cloned_mac_pairs": twins,
        "cloned_ssids": cloned_ssids,
        "explanation": "A cloned AP MAC (near-identical BSSIDs sharing a vendor "
                       "OUI) or one SSID advertised by hardware from multiple "
                       "vendors indicates a rogue access point.",
    }


def detect_auth_flood(window_seconds: float = 1.0, threshold: int = 20) -> dict:
    window = _clamp(window_seconds, 0.1, 10.0, 1.0)
    thr = _clamp(threshold, 1, 10000, 20)
    frames = load_frames()
    auths = [r for r in frames if r["subtype"] == "Authentication"]
    peak, rate = _rate_per_window([float(r["frame_time"]) for r in auths], window)
    unique_sources = len({r["src_mac"] for r in auths})
    return {
        "attack_detected": peak > thr and unique_sources > 10,
        "signature": "auth_flood",
        "total_auth_frames": len(auths),
        "peak_frames_per_window": peak,
        "peak_per_second": round(rate, 1),
        "unique_source_macs": unique_sources,
        "threshold": thr,
    }


def detect_beacon_flood(window_seconds: float = 1.0, threshold: int = 30) -> dict:
    window = _clamp(window_seconds, 0.1, 10.0, 1.0)
    thr = _clamp(threshold, 1, 10000, 30)
    frames = load_frames()
    beacons = [r for r in frames if r["subtype"] == "Beacon"]
    peak, rate = _rate_per_window([float(r["frame_time"]) for r in beacons], window)
    unique_ssids = len({r["ssid"] for r in beacons if r["ssid"]})
    return {
        "attack_detected": peak > thr and unique_ssids > 15,
        "signature": "beacon_flood",
        "total_beacon_frames": len(beacons),
        "peak_frames_per_window": peak,
        "peak_per_second": round(rate, 1),
        "unique_ssids": unique_ssids,
        "threshold": thr,
    }


def top_talkers(n: int = 5) -> dict:
    count = int(_clamp(n, 1, 50, 5))
    frames = load_frames()
    total = len(frames) or 1
    talkers = Counter(r["src_mac"] for r in frames).most_common(count)
    return {
        "top_talkers": [
            {"src_mac": mac, "frames": c, "pct_of_traffic": round(100 * c / total, 1)}
            for mac, c in talkers
        ]
    }


def list_frames(subtype: str, limit: int = 5) -> dict:
    if subtype not in KNOWN_SUBTYPES:
        return {"error": f"Unknown subtype '{subtype}'.", "allowed": sorted(KNOWN_SUBTYPES)}
    lim = int(_clamp(limit, 1, 50, 5))
    frames = [r for r in load_frames() if r["subtype"] == subtype][:lim]
    return {"subtype": subtype, "frames": frames}
