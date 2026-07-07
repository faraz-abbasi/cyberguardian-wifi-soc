import React, { useState, useEffect, useRef } from 'react';
import {
  Shield, Activity, Terminal, AlertTriangle, FileText, Zap,
  ShieldAlert, ShieldCheck, LineChart, Crosshair,
} from 'lucide-react';

const API = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000';
const THREATS = ['Full Scan', 'Deauthentication Flood', 'Evil Twin', 'Beacon Flood', 'Authentication Flood'];

// Validated CVD-safe categorical palette (dark mode), assigned in fixed order.
const SERIES = { Beacon: '#1592b4', Data: '#0f9673', Deauthentication: '#d61c44', Authentication: '#b07d14', ProbeRequest: '#7c5cf0' };
const TIMELINE_SERIES = ['Beacon', 'Data', 'Deauthentication', 'Authentication'];

// Attack metadata: severity + MITRE ATT&CK mapping (defensive reference).
const ATTACKS = [
  { sig: 'deauth_flood', name: 'Deauth Flood', sev: 'HIGH', tid: 'T1499.004', tactic: 'Impact' },
  { sig: 'evil_twin', name: 'Evil Twin AP', sev: 'CRITICAL', tid: 'T1557', tactic: 'Credential Access' },
  { sig: 'auth_flood', name: 'Auth Flood', sev: 'HIGH', tid: 'T1499', tactic: 'Impact' },
  { sig: 'beacon_flood', name: 'Beacon Flood', sev: 'MEDIUM', tid: 'T1036.005', tactic: 'Defense Evasion' },
];
const SEVC = { CRITICAL: 'var(--sev-crit)', HIGH: 'var(--sev-high)', MEDIUM: 'var(--sev-med)', LOW: 'var(--sev-low)' };

function Markdown({ text }) {
  const inline = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/`([^`]+)`/g, '<code>$1</code>').replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  const blocks = []; let list = [];
  const flush = () => { if (list.length) { blocks.push(`<ul>${list.map((li) => `<li>${inline(li)}</li>`).join('')}</ul>`); list = []; } };
  (text || '').split('\n').forEach((l) => {
    if (l.startsWith('## ')) { flush(); blocks.push(`<h2>${inline(l.slice(3))}</h2>`); }
    else if (l.startsWith('# ')) { flush(); blocks.push(`<h1>${inline(l.slice(2))}</h1>`); }
    else if (l.startsWith('- ') || l.startsWith('* ')) list.push(l.slice(2));
    else if (l.trim() === '') flush();
    else { flush(); blocks.push(`<p>${inline(l)}</p>`); }
  });
  flush();
  return <div className="report" dangerouslySetInnerHTML={{ __html: blocks.join('') }} />;
}

// Multi-line timeline of frames/sec by subtype, with a hover crosshair + tooltip.
// Compact donut of frame-subtype composition, used to fill the Disposition panel.
function Donut({ counts }) {
  const entries = Object.entries(counts || {}).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]);
  const totalFrames = entries.reduce((s, [, v]) => s + v, 0);
  const total = totalFrames || 1;
  const R = 58, r = 40, cx = 64, cy = 64; let acc = 0;
  const pt = (ang, rad) => [cx + rad * Math.sin(ang), cy - rad * Math.cos(ang)];
  const arcs = entries.map(([k, v]) => {
    const a0 = (acc / total) * 2 * Math.PI; acc += v; const a1 = (acc / total) * 2 * Math.PI;
    const large = a1 - a0 > Math.PI ? 1 : 0;
    const [x0, y0] = pt(a0, R), [x1, y1] = pt(a1, R), [x2, y2] = pt(a1, r), [x3, y3] = pt(a0, r);
    return { k, v, color: SERIES[k] || '#6f6c93', d: `M${x0},${y0} A${R},${R} 0 ${large} 1 ${x1},${y1} L${x2},${y2} A${r},${r} 0 ${large} 0 ${x3},${y3} Z` };
  });
  return (
    <div className="donut-wrap">
      <svg viewBox="0 0 128 128" width="120" height="120">
        {arcs.map((a, i) => <path key={i} d={a.d} fill={a.color} stroke="var(--panel)" strokeWidth="1.5" />)}
        <text x="64" y="62" textAnchor="middle" fontSize="20" fontWeight="800" fill="var(--ink)" fontFamily="var(--mono)">
          {totalFrames === 0 ? '—' : totalFrames >= 1000 ? (totalFrames / 1000).toFixed(1) + 'k' : totalFrames}
        </text>
        <text x="64" y="78" textAnchor="middle" fontSize="8.5" fill="var(--dim-2)" letterSpacing="1.5">FRAMES</text>
      </svg>
      <div className="donut-legend">
        {arcs.map((a, i) => (
          <div className="lg" key={i}><span className="sw" style={{ background: a.color }} />{a.k}<span className="lv">{a.v}</span></div>
        ))}
      </div>
    </div>
  );
}

function Timeline({ data }) {
  const wrapRef = useRef(null);
  const [dims, setDims] = useState({ w: 800, h: 150 });
  const [hover, setHover] = useState(null);

  // Render at the container's REAL pixel size so nothing is stretched (crisp
  // text + evenly-weighted lines). A ResizeObserver keeps it responsive.
  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => {
      const { width, height } = e.contentRect;
      setDims({ w: Math.max(240, Math.round(width)), h: Math.max(90, Math.round(height)) });
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const { w: W, h: H } = dims;
  const pl = 40, pr = 16, pt = 14, pb = 24;
  const has = data && data.length > 0;
  const n = has ? data.length : 0;
  const maxY = has ? Math.max(1, ...data.flatMap((b) => TIMELINE_SERIES.map((s) => b[s] || 0))) : 1;
  const x = (i) => pl + (n <= 1 ? 0 : (i / (n - 1)) * (W - pl - pr));
  const y = (v) => H - pb - (v / maxY) * (H - pt - pb);
  const gy = [0, Math.round(maxY / 2), maxY];
  const area = (s) => `${data.map((b, i) => `${x(i)},${y(b[s] || 0)}`).join(' ')} ${x(n - 1)},${y(0)} ${x(0)},${y(0)}`;

  const onMove = (e) => {
    if (!has) return;
    const rect = wrapRef.current.getBoundingClientRect();
    const px = e.clientX - rect.left;
    let idx = Math.round(((px - pl) / (W - pl - pr)) * (n - 1));
    idx = Math.max(0, Math.min(n - 1, idx));
    setHover({ idx, px });
  };

  return (
    <>
      <div className="ts-wrap" ref={wrapRef} onMouseMove={onMove} onMouseLeave={() => setHover(null)}>
        {!has ? <div className="empty">No capture loaded.</div> : (
          <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
            {gy.map((g, i) => (
              <g key={i}>
                <line x1={pl} x2={W - pr} y1={y(g)} y2={y(g)} stroke="var(--border-2)" strokeWidth="1" />
                <text x={pl - 7} y={y(g) + 3.5} textAnchor="end" fontSize="10" fill="var(--dim-2)" fontFamily="var(--mono)">{g}</text>
              </g>
            ))}
            <text x={pl} y={H - 7} fontSize="10" fill="var(--dim-2)" fontFamily="var(--mono)">0s</text>
            <text x={W - pr} y={H - 7} textAnchor="end" fontSize="10" fill="var(--dim-2)" fontFamily="var(--mono)">{Math.round(data[n - 1].t)}s</text>
            {/* faint area under each series to give the chart body */}
            {TIMELINE_SERIES.map((s) => (
              <polygon key={`a-${s}`} points={area(s)} fill={SERIES[s]} opacity="0.07" />
            ))}
            {TIMELINE_SERIES.map((s) => (
              <polyline key={s} fill="none" stroke={SERIES[s]} strokeWidth="1.8"
                strokeLinejoin="round" strokeLinecap="round"
                points={data.map((b, i) => `${x(i)},${y(b[s] || 0)}`).join(' ')} />
            ))}
            {hover && <line x1={x(hover.idx)} x2={x(hover.idx)} y1={pt} y2={H - pb} stroke="var(--c-cyan)" strokeWidth="1" strokeDasharray="3 3" />}
            {hover && TIMELINE_SERIES.map((s) => (
              <circle key={`h-${s}`} cx={x(hover.idx)} cy={y(data[hover.idx][s] || 0)} r="3" fill={SERIES[s]} stroke="var(--panel)" strokeWidth="1.5" />
            ))}
          </svg>
        )}
        {hover && has && (
          <div className="ts-tooltip" style={{ left: Math.min(W - 150, Math.max(6, hover.px + 12)) }}>
            <div className="tt-t">t = {Math.round(data[hover.idx].t)}s</div>
            {TIMELINE_SERIES.map((s) => (
              <div className="tt-row" key={s}><span className="sw" style={{ background: SERIES[s] }} />{s}<b>{data[hover.idx][s] || 0}</b></div>
            ))}
          </div>
        )}
      </div>
      <div className="legend-row">
        {TIMELINE_SERIES.map((s) => (
          <span className="lg" key={s}><span className="sw" style={{ background: SERIES[s] }} />{s}</span>
        ))}
      </div>
    </>
  );
}

export default function App() {
  const [threat, setThreat] = useState(THREATS[0]);
  const [target, setTarget] = useState('HomeNet_5G');
  const [captures, setCaptures] = useState([]);
  const [captureFile, setCaptureFile] = useState('');
  const [running, setRunning] = useState(false);
  const [events, setEvents] = useState([]);
  const [report, setReport] = useState('');
  const [mode, setMode] = useState('');
  const [clock, setClock] = useState('');
  const [toolCount, setToolCount] = useState(7);
  const [analytics, setAnalytics] = useState(null);
  const [detections, setDetections] = useState({});
  const [toolsRun, setToolsRun] = useState(0);
  const endRef = useRef(null);

  useEffect(() => { const t = setInterval(() => setClock(new Date().toLocaleTimeString('en-GB')), 1000); return () => clearInterval(t); }, []);
  useEffect(() => { 
    fetch(`${API}/api/health`).then((r) => r.json()).then((d) => setMode(d.mode)).catch(() => setMode('offline')); 
    fetch(`${API}/api/captures`).then((r) => r.json()).then((d) => {
      if (d.files && d.files.length > 0) {
        setCaptures(d.files);
      }
    }).catch(() => {});
  }, []);

  useEffect(() => {
    if (captureFile) {
      setAnalytics(null); // Clear previous data so UI shows a loading state
      loadAnalytics(captureFile);
    }
  }, [captureFile]);

  useEffect(() => { endRef.current?.scrollIntoView({ behavior: 'smooth' }); }, [events]);

  const loadAnalytics = (file) => fetch(`${API}/api/analytics?file=${encodeURIComponent(file)}`).then((r) => r.json()).then(setAnalytics).catch(() => {});

  const isLive = mode.startsWith('LIVE') || mode === 'live';
  const threatCount = Object.values(detections).filter((d) => d.detected).length;
  const scanned = Object.keys(detections).length;
  const level = threatCount >= 2 ? 'CRITICAL' : threatCount === 1 ? 'ELEVATED' : scanned ? 'SECURE' : 'STANDBY';
  const peakRate = Math.max(0, ...Object.values(detections).map((d) => d.peak || 0));

  const launch = async () => {
    setRunning(true); setEvents([]); setReport(''); setDetections({}); setToolsRun(0);
    try {
      const res = await fetch(`${API}/api/analyze`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ threat_type: threat, target, capture_file: captureFile }) });
      const reader = res.body.getReader(); const dec = new TextDecoder('utf-8'); let buf = '';
      while (true) {
        const { value, done } = await reader.read(); if (done) break;
        buf += dec.decode(value, { stream: true }); const parts = buf.split('\n\n'); buf = parts.pop();
        for (const part of parts) { const line = part.split('\n').find((l) => l.startsWith('data: ')); if (line) handleEvent(JSON.parse(line.slice(6))); }
      }
    } catch { setEvents((p) => [...p, { type: 'error', message: 'Backend unreachable on :8000' }]); }
    setRunning(false); loadAnalytics(captureFile);
  };

  const handleEvent = (ev) => {
    if (ev.type === 'report') return setReport(ev.markdown);
    if (ev.type === 'meta') setMode(ev.mode);
    if (ev.type === 'connected') setToolCount(ev.tool_count);
    if (ev.type === 'tool_call') setToolsRun((n) => n + 1);
    if (ev.type === 'tool_result' && ev.data && ev.data.signature)
      setDetections((p) => ({ ...p, [ev.data.signature]: { detected: !!ev.data.attack_detected, peak: ev.data.peak_per_second } }));
    if (ev.type !== 'done') setEvents((p) => [...p, ev]);
  };

  const LevelIcon = level === 'CRITICAL' ? ShieldAlert : level === 'ELEVATED' ? AlertTriangle : level === 'SECURE' ? ShieldCheck : Shield;
  const levelColor = level === 'CRITICAL' ? 'var(--sev-crit)' : level === 'ELEVATED' ? 'var(--sev-high)' : level === 'SECURE' ? 'var(--ok)' : 'var(--dim)';

  return (
    <div className="app">
      {/* Top bar */}
      <div className="topbar">
        <div className="brand">
          <div className="brand-badge"><Shield size={22} /></div>
          <div><h1>Cyber<span>Guardian</span></h1><p>WI-FI SOC · THREAT DETECTION</p></div>
        </div>
        <div className="status-cluster">
          <span className="pill" style={{ color: levelColor }}><LevelIcon size={12} />{level}</span>
          <span className="pill ok"><span className="dot" />System Online</span>
          <span className={`pill ${isLive ? 'live' : 'warn'}`}><span className="dot" />{isLive ? 'Gemini Live' : 'Offline'}</span>
          <span className="pill"><span className="dot" style={{ background: 'var(--c-violet)' }} />MCP · {toolCount} Tools</span>
          <span className="clock">{clock || '--:--:--'}</span>
        </div>
      </div>

      {/* Controls */}
      <div className="controls">
        <select value={threat} onChange={(e) => setThreat(e.target.value)} disabled={running}>
          {THREATS.map((t) => <option key={t} value={t}>{t}</option>)}
        </select>
        <input value={target} onChange={(e) => setTarget(e.target.value)} placeholder="target SSID / MAC" disabled={running} />
        <button className="btn btn-primary" onClick={launch} disabled={running || !captureFile}>
          {running ? <Activity size={15} className="spin" /> : <Zap size={15} />}{running ? 'INVESTIGATING…' : 'LAUNCH INVESTIGATION'}
        </button>
        <span style={{ width: 1, height: 22, background: 'var(--border)' }} />
        <select value={captureFile} onChange={(e) => setCaptureFile(e.target.value)} disabled={running}>
          <option value="" disabled>Select Capture File...</option>
          {captures.map((c) => <option key={c} value={c}>{c}</option>)}
        </select>
      </div>

      {/* Dashboard */}
      <div className="dash">
        {/* Timeline */}
        <div className="panel a-timeline">
          <div className="panel-head"><span className="h-icon"><LineChart size={14} /></span>Traffic Timeline<span className="h-right">frames / sec</span></div>
          <div className="panel-body" style={{ display: 'flex', flexDirection: 'column' }}><Timeline data={analytics?.timeline} /></div>
        </div>

        {/* Disposition + attack matrix */}
        <div className="panel a-disposition">
          <div className="panel-head"><span className="h-icon"><Crosshair size={14} /></span>Disposition</div>
          <div className="panel-body disp-body">
            <div className="disp-grid">
              <div className="disp"><div className="d-val">{analytics ? (analytics.total_frames >= 1000 ? (analytics.total_frames / 1000).toFixed(1) + 'k' : analytics.total_frames) : '—'}</div><div className="d-lab">Frames</div></div>
              <div className={`disp ${threatCount ? 'danger' : ''}`}><div className="d-val">{scanned ? threatCount : '—'}</div><div className="d-lab">Threats</div></div>
              <div className="disp good"><div className="d-val">{scanned ? scanned - threatCount : '—'}</div><div className="d-lab">Cleared</div></div>
              <div className="disp"><div className="d-val">{peakRate || '—'}</div><div className="d-lab">Peak /s</div></div>
            </div>
            <div className="matrix">
              {ATTACKS.map((a) => {
                const d = detections[a.sig]; const st = !d ? 'idle' : d.detected ? 'threat' : 'clear';
                return (
                  <div key={a.sig} className={`attack ${st === 'threat' ? 'is-threat' : ''}`}>
                    <div className="a-top"><span className="a-name">{a.name}</span></div>
                    <span className={`a-badge ${st === 'threat' ? 'a-threat' : st === 'clear' ? 'a-clear' : 'a-idle'}`}>{st === 'threat' ? '● THREAT' : st === 'clear' ? '● CLEAR' : '○ IDLE'}</span>
                    <span className="a-metric">{d && d.detected ? (d.peak !== undefined ? `peak ${Math.round(d.peak)}/s` : 'active') : d ? 'nominal' : 'not scanned'}</span>
                  </div>
                );
              })}
            </div>
            <Donut counts={analytics?.subtype_counts} />
          </div>
        </div>

        {/* Agent console */}
        <div className="panel a-console">
          <div className="panel-head"><span className="h-icon"><Terminal size={14} /></span>Agent Activity — Live Reasoning<span className="h-right">{running ? '● streaming' : `${toolsRun} tool calls`}</span></div>
          <div className="panel-body scroll console">
            {events.length === 0 && <div className="empty">Launch an investigation to begin.</div>}
            {events.map((ev, i) => <EventRow key={i} ev={ev} />)}
            {running && <span className="cursor" />}
            <div ref={endRef} />
          </div>
        </div>

        {/* Report */}
        <div className="panel a-report">
          <div className="panel-head"><span className="h-icon"><FileText size={14} /></span>Forensic Report<span className="h-right">{report ? 'signed' : 'pending'}</span></div>
          <div className="panel-body scroll">{report ? <Markdown text={report} /> : <div className="empty">Report renders here once the agents finish.</div>}</div>
        </div>

        {/* MITRE ATT&CK */}
        <div className="panel a-mitre">
          <div className="panel-head"><span className="h-icon"><Crosshair size={14} /></span>MITRE ATT&CK Mapping<span className="h-right">detected techniques</span></div>
          <div className="mitre-body">
            {ATTACKS.map((a) => {
              const d = detections[a.sig]; const active = d && d.detected;
              const w = active ? Math.min(100, 30 + (d.peak || 0)) : (d ? 10 : 5);
              return (
                <div className="mitre-row" key={a.sig}>
                  <span className="mitre-tid">{a.tid}</span>
                  <span className="mitre-name">{a.name}</span>
                  <div className="mitre-track">
                    <div className="mitre-fill" style={{ width: `${w}%`, background: active ? SEVC[a.sev] : 'rgba(124,140,200,0.22)' }} />
                  </div>
                  <span className="mitre-val" style={{ color: active ? SEVC[a.sev] : 'var(--dim-2)' }}>
                    {active ? (d.peak !== undefined ? `${Math.round(d.peak)}/s` : 'active') : d ? 'clear' : 'idle'}
                  </span>
                  <span className="mitre-tactic">{a.tactic}</span>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}

function EventRow({ ev }) {
  if (ev.type === 'connected') return <div className="conn-line"><Zap size={11} color="var(--ok)" /> MCP connected — {ev.tool_count} tools online</div>;
  if (ev.type === 'agent_start') return <div><div className="agent-head"><span className={`agent-tag tag-${ev.agent}`}>{ev.agent} Agent</span></div><div className="agent-detail">{ev.detail}</div></div>;
  if (ev.type === 'thought') return <div className="thought">{ev.text}</div>;
  if (ev.type === 'tool_call') { const a = Object.keys(ev.args || {}).length ? JSON.stringify(ev.args) : '()'; return <div className="tool-row"><span className="tool-prompt">▸</span><span className="tool-name">{ev.tool}</span><span className="tool-args">{a}</span></div>; }
  if (ev.type === 'tool_result') { const at = /ATTACK DETECTED/i.test(ev.result || ''); const cl = /clean/i.test(ev.result || ''); return <div className="tool-out"><span style={{ color: 'var(--c-cyan)' }}>›</span><span>{ev.result}</span>{(at || cl) && <span className={`mini-badge ${at ? 'mini-threat' : 'mini-clear'}`}>{at ? 'THREAT' : 'CLEAR'}</span>}</div>; }
  if (ev.type === 'error') return <div className="err-line">⚠ {ev.message}</div>;
  return null;
}
