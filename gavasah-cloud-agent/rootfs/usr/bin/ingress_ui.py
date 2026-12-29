#!/usr/bin/env python3
"""
GAVASAH Cloud Agent - Home Assistant Sidebar Ingress UI & Local API (Port 8099)
Provides:
1. Tab 1 ("Auto Healing & Alerts"): Per-addon / Z2M / subsystem / media mute toggles.
2. Tab 2 ("Auto IP Address"): Live IP vs HA-registered IP vs MAC table, online/offline status,
   and per-device toggles linked to `auto_find_ip_using_mac_add`.
3. Hardware-bound Dealer Activation Lock screen when device is not activated.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Gavasah Cloud Local Monitor</title>
<style>
  :root {
    --bg: #070b14;
    --sidebar: #0b1120;
    --card: #0f1626;
    --card-2: #141d31;
    --border: rgba(148, 163, 184, 0.16);
    --text: #f1f5f9;
    --muted: #94a3b8;
    --cyan: #22d3ee;
    --green: #10b981;
    --amber: #f59e0b;
    --red: #ef4444;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    min-height: 100vh;
  }
  .layout {
    display: flex;
    min-height: 100vh;
  }
  .sidebar {
    width: 245px;
    flex-shrink: 0;
    background: var(--sidebar);
    border-right: 1px solid var(--border);
    padding: 20px 14px;
    display: flex;
    flex-direction: column;
    gap: 18px;
  }
  .side-brand {
    padding: 4px 8px 12px;
    border-bottom: 1px solid var(--border);
  }
  .side-brand h2 {
    font-size: 16px;
    font-weight: 700;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .side-brand .sub {
    font-size: 11px;
    color: var(--muted);
    margin-top: 4px;
    word-break: break-word;
  }
  .nav-tabs {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .nav-tab {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    width: 100%;
    text-align: left;
    background: transparent;
    color: var(--muted);
    border: 1px solid transparent;
    border-radius: 10px;
    padding: 11px 12px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    transition: all .15s ease;
  }
  .nav-tab:hover {
    background: rgba(148, 163, 184, 0.08);
    color: var(--text);
  }
  .nav-tab.active {
    background: rgba(34, 211, 238, 0.12);
    color: var(--cyan);
    border-color: rgba(34, 211, 238, 0.35);
  }
  .nav-badge {
    font-size: 11px;
    padding: 2px 7px;
    border-radius: 999px;
    background: rgba(148, 163, 184, 0.14);
    color: var(--muted);
    font-family: monospace;
  }
  .nav-tab.active .nav-badge {
    background: rgba(34, 211, 238, 0.2);
    color: var(--cyan);
  }
  .side-footer {
    margin-top: auto;
    padding: 10px 8px 0;
    border-top: 1px solid var(--border);
    font-size: 11px;
    color: var(--muted);
    line-height: 1.5;
  }
  .main {
    flex: 1;
    min-width: 0;
    padding: 20px 24px;
  }
  .container { max-width: 1140px; margin: 0 auto; }

  .header {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 12px; padding: 18px 22px; background: var(--card);
    border: 1px solid var(--border); border-radius: 14px; margin-bottom: 18px;
  }
  .brand h1 { font-size: 19px; font-weight: 700; display: flex; align-items: center; gap: 10px; }
  .brand p { font-size: 12px; color: var(--muted); margin-top: 4px; }
  .pill {
    display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px;
    border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.4px;
    white-space: nowrap;
  }
  .pill-ok { background: rgba(16, 185, 129, 0.14); color: var(--green); border: 1px solid rgba(16, 185, 129, 0.35); }
  .pill-err { background: rgba(239, 68, 68, 0.14); color: var(--red); border: 1px solid rgba(239, 68, 68, 0.35); }
  .pill-warn { background: rgba(245, 158, 11, 0.14); color: var(--amber); border: 1px solid rgba(245, 158, 11, 0.35); }
  .pill-muted { background: rgba(148, 163, 184, 0.12); color: var(--muted); border: 1px solid rgba(148, 163, 184, 0.25); }

  .lock-screen {
    margin: 50px auto; max-width: 540px; padding: 36px 28px; text-align: center;
    background: linear-gradient(180deg, #131b2e 0%, #0b101d 100%);
    border: 1px solid rgba(239, 68, 68, 0.45); border-radius: 18px;
    box-shadow: 0 20px 50px rgba(0,0,0,0.6);
  }
  .lock-screen h2 { font-size: 24px; color: #f87171; margin: 14px 0 8px; }
  .lock-screen p { color: var(--muted); font-size: 14px; line-height: 1.5; margin-bottom: 18px; }
  .meta-box {
    background: rgba(15, 23, 42, 0.7); border: 1px solid var(--border);
    border-radius: 10px; padding: 12px 14px; font-family: monospace; font-size: 12px;
    text-align: left; color: #cbd5e1; margin-bottom: 18px; line-height: 1.6;
  }
  .btn {
    background: var(--cyan); color: #04121d; border: none; padding: 8px 15px;
    border-radius: 8px; font-weight: 700; font-size: 12px; cursor: pointer;
    display: inline-flex; align-items: center; gap: 6px;
  }
  .btn:hover { opacity: 0.9; }
  .btn:disabled { opacity: 0.5; cursor: not-allowed; }
  .btn-ghost {
    background: rgba(148, 163, 184, 0.12);
    color: var(--text);
    border: 1px solid var(--border);
  }

  .section {
    background: var(--card); border: 1px solid var(--border);
    border-radius: 14px; padding: 16px 20px; margin-bottom: 16px;
  }
  .section-title {
    font-size: 13px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.8px;
    color: var(--cyan); margin-bottom: 12px; display: flex; justify-content: space-between; align-items: center;
  }
  .row {
    display: flex; justify-content: space-between; align-items: center; gap: 14px;
    padding: 12px 10px; border-top: 1px solid var(--border);
  }
  .row:first-of-type { border-top: none; }
  .row-info { flex: 1; min-width: 0; }
  .row-name { font-size: 14px; font-weight: 600; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .row-sub { font-size: 12px; color: var(--muted); margin-top: 3px; word-break: break-word; }
  .tag {
    font-size: 10px; font-family: monospace; padding: 2px 7px; border-radius: 5px;
    background: rgba(34, 211, 238, 0.1); color: var(--cyan); border: 1px solid rgba(34, 211, 238, 0.25);
  }
  .switch { position: relative; display: inline-block; width: 46px; height: 26px; flex-shrink: 0; }
  .switch input { opacity: 0; width: 0; height: 0; }
  .slider {
    position: absolute; cursor: pointer; inset: 0; background: #334155;
    transition: .2s; border-radius: 26px;
  }
  .slider:before {
    position: absolute; content: ""; height: 20px; width: 20px; left: 3px; bottom: 3px;
    background: white; transition: .2s; border-radius: 50%;
  }
  input:checked + .slider { background: var(--green); }
  input:checked + .slider:before { transform: translateX(20px); }
  input:disabled + .slider { opacity: 0.4; cursor: not-allowed; }

  .stats-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(155px, 1fr));
    gap: 12px;
    margin-bottom: 16px;
  }
  .stat-card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 12px 15px;
  }
  .stat-label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.6px; }
  .stat-val { font-size: 22px; font-weight: 700; margin-top: 4px; }

  .toolbar {
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center;
    margin-bottom: 14px;
  }
  .search-input {
    flex: 1; min-width: 220px; background: var(--card-2); color: var(--text);
    border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px;
    font-size: 13px; outline: none;
  }
  .search-input:focus { border-color: var(--cyan); }
  .filter-btn {
    background: var(--card-2); color: var(--muted); border: 1px solid var(--border);
    padding: 7px 11px; border-radius: 8px; font-size: 12px; font-weight: 600; cursor: pointer;
  }
  .filter-btn.active {
    background: rgba(34, 211, 238, 0.14); color: var(--cyan); border-color: rgba(34, 211, 238, 0.35);
  }

  .ip-table-wrap { overflow-x: auto; }
  table.ip-table { width: 100%; border-collapse: collapse; font-size: 13px; }
  table.ip-table th {
    text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: 0.6px;
    color: var(--muted); padding: 10px 10px; border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }
  table.ip-table td {
    padding: 11px 10px; border-bottom: 1px solid var(--border); vertical-align: middle;
  }
  table.ip-table tr:last-child td { border-bottom: none; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
  .banner {
    padding: 10px 14px; border-radius: 10px; font-size: 12px; margin-bottom: 14px;
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
  }
  .banner-info { background: rgba(34, 211, 238, 0.1); border: 1px solid rgba(34, 211, 238, 0.3); color: #cffafe; }
  .banner-warn { background: rgba(245, 158, 11, 0.12); border: 1px solid rgba(245, 158, 11, 0.35); color: #fde68a; }

  .toast {
    position: fixed; bottom: 18px; right: 18px; background: #1e293b; color: #f8fafc;
    border: 1px solid var(--cyan); padding: 10px 16px; border-radius: 10px;
    font-size: 13px; display: none; z-index: 99; box-shadow: 0 10px 25px rgba(0,0,0,0.4);
  }
  .btn-danger {
    background: linear-gradient(135deg, #ef4444, #dc2626);
    color: #fff; border: none; padding: 8px 14px; border-radius: 8px;
    font-weight: 700; font-size: 12px; cursor: pointer;
  }
  .btn-danger:hover { opacity: 0.92; }
  .banner-danger { background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.45); color: #fecaca; }
  .panic-input, .panic-textarea {
    width: 100%; background: var(--card-2); color: var(--text);
    border: 1px solid var(--border); border-radius: 8px; padding: 7px 10px;
    font-size: 13px; font-family: inherit; outline: none;
  }
  .panic-textarea { resize: vertical; min-height: 46px; line-height: 1.35; }
  .panic-input:focus, .panic-textarea:focus { border-color: var(--cyan); }
  .switch.danger-switch input:checked + .slider { background: var(--red); box-shadow: 0 0 10px rgba(239,68,68,0.55); }
  .nav-badge.alert-on { background: rgba(239,68,68,0.22); color: #fecaca; border: 1px solid rgba(239,68,68,0.45); }
  .audio-wrap { margin-top: 8px; padding-top: 8px; border-top: 1px dashed rgba(148,163,184,0.2); }
  .audio-selected-list { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 6px; }
  .audio-chip {
    display: inline-flex; align-items: center; gap: 6px; padding: 3px 8px; border-radius: 7px;
    background: rgba(34, 211, 238, 0.12); border: 1px solid rgba(34, 211, 238, 0.32);
    color: #cffafe; font-size: 11.5px; line-height: 1.3;
  }
  .audio-chip-kind { color: #94a3b8; font-size: 10.5px; }
  .audio-chip-rm {
    background: none; border: none; color: #fca5a5; cursor: pointer; font-weight: 700;
    padding: 0 2px; font-size: 12px; line-height: 1;
  }
  .audio-chip-rm:hover { color: #ef4444; }
  .audio-picker-panel {
    margin-top: 8px; background: var(--bg); border: 1px solid var(--border);
    border-radius: 8px; padding: 8px; max-height: 210px; overflow-y: auto;
  }
  .audio-opt {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    padding: 5px 6px; border-radius: 6px; cursor: pointer; font-size: 12px;
  }
  .audio-opt:hover { background: rgba(148,163,184,0.08); }
  .audio-opt-left { display: flex; align-items: center; gap: 8px; min-width: 0; }
  .audio-opt-left input { width: 15px; height: 15px; accent-color: var(--cyan); cursor: pointer; flex-shrink: 0; }

  @media (max-width: 780px) {
    .layout { flex-direction: column; }
    .sidebar { width: 100%; border-right: none; border-bottom: 1px solid var(--border); padding: 14px; }
    .nav-tabs { flex-direction: row; flex-wrap: wrap; }
    .nav-tab { width: auto; flex: 1; min-width: 160px; }
    .side-footer { display: none; }
    .main { padding: 14px; }
  }
</style>
</head>
<body>
<div id="app">
  <div style="text-align:center; padding:60px; color:#94a3b8;">Loading Gavasah Cloud Monitor...</div>
</div>
<div class="toast" id="toast"></div>

<script>
let activeTab = sessionStorage.getItem('gavasah_tab') || 'healing';
let ipSearch = '';
let ipFilter = 'all';
let scanInFlight = false;
let latestStatusData = null;
let latestAutoIpData = null;
let latestPanicData = null;
let panicDraft = null;
let panicDirty = false;
let panicSaving = false;
let panicRevision = 0;
let panicSavedRevision = 0;
let panicAutoSaveTimer = null;
let panicSaveState = 'saved'; // 'saved' | 'saving' | 'error'
let panicLastSaveErr = '';
let openAudioPickerSlot = null;
let audioPickerFilter = '';

function setTab(tab) {
  activeTab = tab;
  sessionStorage.setItem('gavasah_tab', tab);
  renderApp();
  window.scrollTo(0, 0);
  if (tab === 'autoip') loadAutoIp(false);
  if (tab === 'panic') loadPanic(true);
}

function setIpFilter(f) {
  ipFilter = f;
  renderMainPane(true);
}

function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.style.display = 'block';
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => { t.style.display = 'none'; }, 3200);
}

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
}

function fmtAge(ts) {
  if (!ts) return 'Never';
  const sec = Math.max(0, Math.floor(Date.now() / 1000) - ts);
  if (sec < 5) return 'Just now';
  if (sec < 60) return `${sec}s ago`;
  return `${Math.floor(sec / 60)}m ago`;
}

function statusPill(item) {
  if (!item.monitored) return '<span class="pill pill-muted">MUTED (No Error Checks)</span>';
  const st = (item.status || 'unknown').toLowerCase();
  if (st === 'online' || st === 'started' || st === 'loaded' || st === 'healthy') {
    return `<span class="pill pill-ok">${st.toUpperCase()}</span>`;
  }
  if (st === 'degraded' || st === 'healing') {
    return `<span class="pill pill-warn">${st.toUpperCase()}</span>`;
  }
  return `<span class="pill pill-err">${st.toUpperCase()}</span>`;
}

async function toggleMonitor(key, enabled) {
  try {
    const r = await fetch('api/toggle', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ key, monitored: enabled })
    });
    const d = await r.json();
    if (d.ok) {
      showToast(`${key}: ${enabled ? 'Monitoring Enabled' : 'Muted (Disabled)'}`);
      await refreshAll(false);
    } else {
      showToast(d.error || 'Toggle failed');
    }
  } catch (e) {
    showToast('Error: ' + e.message);
  }
}

async function toggleAutoIp(entryId, enabled) {
  try {
    const r = await fetch('api/auto_ip/toggle', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ entry_id: entryId, enabled: enabled })
    });
    const d = await r.json();
    if (d.ok) {
      showToast(`Auto Find IP via MAC: ${enabled ? 'Enabled' : 'Disabled'}`);
      await loadAutoIp(false);
    } else {
      showToast(d.error || 'Toggle failed');
    }
  } catch (e) {
    showToast('Error: ' + e.message);
  }
}

async function triggerAutoIpScan() {
  if (scanInFlight) return;
  scanInFlight = true;
  renderMainPane();
  showToast('Scanning LAN & matching MAC addresses...');
  try {
    const r = await fetch('api/auto_ip/scan', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}' });
    const d = await r.json();
    if (d.updated && d.updated.length) {
      showToast(d.message || `Updated ${d.updated.length} device(s) & restarting HA Core`);
    } else if (d.error) {
      showToast('Scan error: ' + d.error);
    } else {
      showToast('Network scan complete');
    }
  } catch (e) {
    showToast('Scan error: ' + e.message);
  } finally {
    scanInFlight = false;
    await loadAutoIp(false);
  }
}

async function reverifyLicense() {
  showToast('Checking device activation with Dealer Hub...');
  try {
    await fetch('api/verify_license', { method: 'POST' });
    await refreshAll(false);
  } catch (e) {
    showToast('Verification failed: ' + e.message);
  }
}

function renderSection(title, items) {
  if (!items || !items.length) return '';
  const rows = items.map(it => `
    <div class="row">
      <div class="row-info">
        <div class="row-name">
          <span>${esc(it.name)}</span>
          <span class="tag">${esc(it.category)}</span>
          ${statusPill(it)}
        </div>
        <div class="row-sub">${esc(it.detail || (it.monitored ? 'Actively monitored locally for errors & auto-recovery' : 'Muted: local error check, alerts & actions paused'))}</div>
      </div>
      <label class="switch" title="${it.monitored ? 'Disable error monitoring (Mute)' : 'Enable error monitoring'}">
        <input type="checkbox" ${it.monitored ? 'checked' : ''} onchange="toggleMonitor('${esc(it.key)}', this.checked)">
        <span class="slider"></span>
      </label>
    </div>
  `).join('');
  return `<div class="section"><div class="section-title"><span>${esc(title)}</span><span style="color:#64748b;font-size:11px;">${items.length} item(s)</span></div>${rows}</div>`;
}

function renderGroupedCoreSections(coreItems) {
  if (!coreItems || !coreItems.length) return '';
  const grouped = {};
  for (const it of coreItems) {
    const dom = (it.category || 'other').toLowerCase();
    if (!grouped[dom]) grouped[dom] = [];
    grouped[dom].push(it);
  }
  const keys = Object.keys(grouped).sort((a, b) => groupLabel(a).localeCompare(groupLabel(b)));
  const cards = keys.map(dom => {
    const list = [...grouped[dom]].sort((a, b) => (a.name || '').localeCompare(b.name || ''));
    return renderSection(`${groupLabel(dom)}`, list);
  }).join('');
  return `
    <div style="display:flex;justify-content:space-between;align-items:center;margin:20px 4px 10px;">
      <span style="font-size:13px;font-weight:700;text-transform:uppercase;letter-spacing:0.8px;color:var(--muted);">Other Integrations &amp; Devices</span>
      <span style="font-size:11px;color:#64748b;">${keys.length} integration(s) &bull; ${coreItems.length} item(s)</span>
    </div>
    ${cards}
  `;
}

function renderHealingTab(data) {
  const items = data.items || [];
  const z2mItems = items.filter(i => i.group === 'zigbee');
  const subsysItems = items.filter(i => i.group === 'subsystem');
  const mediaItems = items.filter(i => i.group === 'media');
  const addonItems = items.filter(i => i.group === 'addon');
  const coreItems = items.filter(i => i.group === 'core');

  return `
    <div class="header">
      <div class="brand">
        <h1>🛡️ Gavasah Cloud Local Monitor <span class="tag">v${esc(data.version)}</span></h1>
        <p>Client: <b>${esc(data.client_id)}</b> &bull; Toggle off any TV, audio zone, add-on, Z2M instance, or subsystem to mute local error checks, alerts &amp; auto-healing.</p>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        <span class="pill pill-ok">DEVICE ACTIVATED</span>
        <button class="btn" onclick="refreshAll(true)">↻ Refresh</button>
      </div>
    </div>
    ${renderSection('Zigbee2MQTT Instances & Zigbee', z2mItems)}
    ${renderSection('Automation Subsystems (KNX, Matter, Lutron, HVAC)', subsysItems)}
    ${renderSection('TVs, Audio & Media Systems (Per-Device Mute)', mediaItems)}
    ${renderSection('Installed Add-ons', addonItems)}
    ${renderGroupedCoreSections(coreItems)}
  `;
}

function groupLabel(dom) {
  const map = {
    esphome: 'ESPHome',
    broadlink: 'Broadlink',
    wiz: 'WiZ',
    onvif: 'ONVIF',
    hikvision_next: 'Hikvision',
    knx: 'KNX',
    apple_tv: 'Apple TV',
    dlna_dmr: 'DLNA Media Renderer',
    dlna_dms: 'DLNA Media Server',
    smlight: 'SMLIGHT',
    powertag_gateway: 'Schneider PowerTag Gateway',
    tplink_omada: 'TP-Link Omada',
    llmvision: 'LLM Vision / Ollama',
    frigate: 'Frigate NVR',
    lutron: 'Lutron',
    lutron_caseta: 'Lutron Caseta',
    coolmaster: 'CoolMaster',
    shelly: 'Shelly',
    hue: 'Philips Hue',
    sonos: 'Sonos',
    samsungtv: 'Samsung TV',
    webostv: 'LG webOS TV',
    braviatv: 'Sony Bravia TV',
    denonavr: 'Denon AVR',
    androidtv: 'Android TV',
    androidtv_remote: 'Android TV Remote',
    tasmota: 'Tasmota',
  };
  return map[dom] || dom.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
}

function renderIpTableRows(items) {
  return items.map(x => {
    const isOnline = x.status === 'online';
    const hasMac = !!x.mac;
    const statusHtml = isOnline
      ? `<span class="pill pill-ok">ONLINE</span>`
      : `<span class="pill pill-err">OFFLINE</span>`;
    const changedHtml = x.ip_changed
      ? `<div style="margin-top:4px;"><span class="pill pill-warn">IP CHANGED</span></div>`
      : '';
    const liveIpHtml = isOnline && x.live_ip
      ? `<span class="mono" style="color:${x.ip_changed ? 'var(--amber)' : 'var(--green)'};font-weight:700;">${esc(x.live_ip)}</span>`
      : `<span class="mono" style="color:var(--red);font-weight:700;">OFFLINE</span>`;
    const macHtml = hasMac
      ? `<span class="mono">${esc(x.mac)}</span><div style="font-size:10px;color:var(--muted);margin-top:2px;">via ${esc(x.mac_source || 'ha')}</div>`
      : `<span class="mono" style="color:var(--muted);">Unavailable</span>`;

    return `
      <tr>
        <td>
          <div style="font-weight:600;display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <span>${esc(x.name)}</span>
            <span class="tag">${esc(x.domain)}</span>
          </div>
          <div style="font-size:11px;color:var(--muted);margin-top:3px;">Field: <span class="mono">${esc(x.ip_field)}</span>${x.reason ? ' &bull; ' + esc(x.reason) : ''}</div>
        </td>
        <td>${statusHtml}${changedHtml}</td>
        <td>${liveIpHtml}</td>
        <td><span class="mono">${esc(x.registered_ip)}</span></td>
        <td>${macHtml}</td>
        <td style="text-align:right;">
          <label class="switch" title="${hasMac ? 'auto find ip using mac add' : 'MAC address required for Auto IP matching'}">
            <input type="checkbox" ${x.auto_ip_enabled ? 'checked' : ''} ${hasMac ? '' : 'disabled'} onchange="toggleAutoIp('${esc(x.entry_id)}', this.checked)">
            <span class="slider"></span>
          </label>
        </td>
      </tr>
    `;
  }).join('');
}

function renderAutoIpTab(data, ipData) {
  const d = ipData || { devices: [], last_scan_ts: 0, last_action: '', last_error: '', scanning: false, updating: false };
  const devices = d.devices || [];
  const onlineCount = devices.filter(x => x.status === 'online').length;
  const offlineCount = devices.filter(x => x.status !== 'online').length;
  const changedCount = devices.filter(x => x.ip_changed).length;
  const enabledCount = devices.filter(x => x.auto_ip_enabled).length;

  const q = ipSearch.trim().toLowerCase();
  const filtered = devices.filter(x => {
    if (ipFilter === 'online' && x.status !== 'online') return false;
    if (ipFilter === 'offline' && x.status === 'online') return false;
    if (ipFilter === 'changed' && !x.ip_changed) return false;
    if (ipFilter === 'enabled' && !x.auto_ip_enabled) return false;
    if (!q) return true;
    return (
      (x.name || '').toLowerCase().includes(q) ||
      (x.domain || '').toLowerCase().includes(q) ||
      (x.registered_ip || '').toLowerCase().includes(q) ||
      (x.live_ip || '').toLowerCase().includes(q) ||
      (x.mac || '').toLowerCase().includes(q)
    );
  });

  // Group filtered devices by integration (domain)
  const grouped = {};
  for (const x of filtered) {
    const dom = x.domain || 'other';
    if (!grouped[dom]) grouped[dom] = [];
    grouped[dom].push(x);
  }
  const groupKeys = Object.keys(grouped).sort((a, b) => {
    const aChg = grouped[a].some(x => x.ip_changed) ? 0 : 1;
    const bChg = grouped[b].some(x => x.ip_changed) ? 0 : 1;
    if (aChg !== bChg) return aChg - bChg;
    return groupLabel(a).localeCompare(groupLabel(b));
  });

  const groupsHtml = groupKeys.length ? groupKeys.map(dom => {
    const list = [...grouped[dom]].sort((a, b) => (a.name || '').localeCompare(b.name || ''));
    const gOnline = list.filter(x => x.status === 'online').length;
    const gOffline = list.length - gOnline;
    const gChanged = list.filter(x => x.ip_changed).length;
    return `
      <div class="section">
        <div class="section-title">
          <span style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <span>${esc(groupLabel(dom))}</span>
            <span class="tag">${esc(dom)}</span>
          </span>
          <span style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
            <span class="pill pill-ok">${gOnline} ONLINE</span>
            ${gOffline ? `<span class="pill pill-err">${gOffline} OFFLINE</span>` : ''}
            ${gChanged ? `<span class="pill pill-warn">${gChanged} CHANGED</span>` : ''}
          </span>
        </div>
        <div class="ip-table-wrap">
          <table class="ip-table">
            <thead>
              <tr>
                <th>Device</th>
                <th>Status</th>
                <th>Live IP Address</th>
                <th>Registered IP in HA</th>
                <th>MAC Address</th>
                <th style="text-align:right;">Auto Find IP via MAC</th>
              </tr>
            </thead>
            <tbody>${renderIpTableRows(list)}</tbody>
          </table>
        </div>
      </div>
    `;
  }).join('') : `<div class="section" style="text-align:center;color:var(--muted);padding:28px;">No matching IP devices found.</div>`;

  return `
    <div class="header">
      <div class="brand">
        <h1>🌐 Auto IP Address <span class="tag">v${esc(data.version)}</span></h1>
        <p>Grouped by integration &bull; Matches moved devices via <code>auto find ip using mac add</code> &bull; Last scan: <b id="lastScanAge" data-ts="${d.last_scan_ts || 0}"></b></p>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        <button class="btn" ${scanInFlight || d.scanning || d.updating ? 'disabled' : ''} onclick="triggerAutoIpScan()">${scanInFlight || d.scanning ? 'Scanning...' : '↻ Scan & Auto-Sync'}</button>
      </div>
    </div>

    ${d.updating ? '<div class="banner banner-warn"><span>⏳ Updating Home Assistant config entry with new IP and restarting HA Core...</span></div>' : ''}
    ${d.last_action ? `<div class="banner banner-info"><span>✅ ${esc(d.last_action)}</span><span id="lastUpdateAge" data-ts="${d.last_update_ts || 0}" style="color:var(--muted);"></span></div>` : ''}
    ${d.last_error ? `<div class="banner banner-warn"><span>⚠️ ${esc(d.last_error)}</span></div>` : ''}

    <div class="stats-grid">
      <div class="stat-card"><div class="stat-label">Total IP Devices</div><div class="stat-val">${devices.length}</div></div>
      <div class="stat-card"><div class="stat-label">Online</div><div class="stat-val" style="color:var(--green);">${onlineCount}</div></div>
      <div class="stat-card"><div class="stat-label">Offline</div><div class="stat-val" style="color:var(--red);">${offlineCount}</div></div>
      <div class="stat-card"><div class="stat-label">IP Changed</div><div class="stat-val" style="color:var(--amber);">${changedCount}</div></div>
      <div class="stat-card"><div class="stat-label">Auto-IP Enabled</div><div class="stat-val" style="color:var(--cyan);">${enabledCount}</div></div>
    </div>

    <div class="section" style="padding:12px 16px;">
      <div class="toolbar" style="margin-bottom:0;">
        <input id="ipSearchBox" class="search-input" type="text" placeholder="Search device, integration, live IP, registered IP, or MAC..." value="${esc(ipSearch)}" oninput="ipSearch=this.value; renderMainPanePreserveFocus();">
        <button class="filter-btn ${ipFilter==='all'?'active':''}" onclick="setIpFilter('all')">All (${devices.length})</button>
        <button class="filter-btn ${ipFilter==='online'?'active':''}" onclick="setIpFilter('online')">Online (${onlineCount})</button>
        <button class="filter-btn ${ipFilter==='offline'?'active':''}" onclick="setIpFilter('offline')">Offline (${offlineCount})</button>
        <button class="filter-btn ${ipFilter==='changed'?'active':''}" onclick="setIpFilter('changed')">IP Changed (${changedCount})</button>
        <button class="filter-btn ${ipFilter==='enabled'?'active':''}" onclick="setIpFilter('enabled')">Enabled (${enabledCount})</button>
      </div>
    </div>

    ${groupsHtml}
  `;
}

function updateDynamicTimestamps() {
  const sEl = document.getElementById('lastScanAge');
  if (sEl) sEl.textContent = fmtAge(parseInt(sEl.getAttribute('data-ts') || '0', 10));
  const uEl = document.getElementById('lastUpdateAge');
  if (uEl) uEl.textContent = fmtAge(parseInt(uEl.getAttribute('data-ts') || '0', 10));
}

function getScrollPos() {
  const mainEl = document.querySelector('.main');
  return {
    wx: window.scrollX || window.pageXOffset || 0,
    wy: window.scrollY || document.documentElement.scrollTop || document.body.scrollTop || 0,
    mx: mainEl ? mainEl.scrollLeft : 0,
    my: mainEl ? mainEl.scrollTop : 0,
  };
}

function restoreScrollPos(pos) {
  window.scrollTo(pos.wx, pos.wy);
  if (document.documentElement) document.documentElement.scrollTop = pos.wy;
  if (document.body) document.body.scrollTop = pos.wy;
  const mainEl = document.querySelector('.main');
  if (mainEl) mainEl.scrollTop = pos.my;
}

function renderMainPanePreserveFocus() {
  const el = document.getElementById('ipSearchBox');
  const pos = el ? el.selectionStart : null;
  renderMainPane(true);
  const el2 = document.getElementById('ipSearchBox');
  if (el2 && pos !== null) {
    el2.focus();
    el2.setSelectionRange(pos, pos);
  }
}

function syncPanicDraftFromServer(pdata, forceReset) {
  if (!pdata) return;
  if (forceReset || !panicDraft || (!panicDirty && panicRevision === panicSavedRevision && !panicSaving)) {
    panicDraft = {
      house_name: pdata.house_name || pdata.dealer_house_name || '',
      dealer_house_name: pdata.dealer_house_name || '',
      slots: (pdata.slots || []).map(s => ({
        slot: s.slot,
        room_name: s.room_name || ('Slot ' + s.slot),
        message: s.message || '',
        entity_id: s.entity_id || ('input_boolean.gavasah_panic_slot_' + s.slot),
        enabled: s.enabled !== false,
        audio_devices: Array.isArray(s.audio_devices) ? [...s.audio_devices] : [],
      })),
      contacts: (pdata.contacts || []).map(c => ({
        slot: c.slot,
        label: c.label || ('Emergency Contact ' + c.slot),
        phone: c.phone || '',
        enabled: c.enabled !== false,
      })),
    };
    if (forceReset) {
      panicDirty = false;
      panicSavedRevision = panicRevision;
    }
  }
}

function audioKindIcon(kind) {
  const k = String(kind || '').toLowerCase();
  if (k.includes('siren') || k.includes('alarm')) return '🚨';
  if (k.includes('bell') || k.includes('chime')) return '🔔';
  if (k.includes('script')) return '⚡';
  return '🔊';
}

function getAvailableAudioMap() {
  const m = {};
  ((latestPanicData && latestPanicData.available_audio_devices) || []).forEach(d => {
    m[d.entity_id] = d;
  });
  return m;
}

function renderSlotAudioChipsHtml(slotItem) {
  const sel = (slotItem && slotItem.audio_devices) || [];
  const devMap = getAvailableAudioMap();
  if (!sel.length) {
    return `<span style="font-size:11px;color:var(--muted);">No audible speaker/siren selected</span>`;
  }
  return sel.map(eid => {
    const dev = devMap[eid];
    const name = dev ? dev.name : eid;
    const kind = dev ? dev.kind : (eid.split('.')[0] || 'device');
    return `
      <span class="audio-chip" title="${esc(eid)}">
        <span>${audioKindIcon(kind)}</span>
        <b>${esc(name)}</b>
        <span class="audio-chip-kind">${esc(kind)}</span>
        <button type="button" class="audio-chip-rm" title="Remove device"
                onclick="togglePanicAudioDevice(${slotItem.slot}, '${esc(eid)}', false)">✕</button>
      </span>`;
  }).join('');
}

function toggleAudioPicker(slotNum) {
  openAudioPickerSlot = (Number(openAudioPickerSlot) === Number(slotNum)) ? null : Number(slotNum);
  audioPickerFilter = '';
  renderMainPane(true);
}

function setAudioPickerFilter(val) {
  audioPickerFilter = val || '';
  renderAudioPickerRows(openAudioPickerSlot);
}

function renderAudioPickerRows(slotNum) {
  const box = document.getElementById('panic-audio-opts-' + slotNum);
  if (!box || !panicDraft) return;
  const item = panicDraft.slots.find(s => Number(s.slot) === Number(slotNum));
  const selSet = new Set((item && item.audio_devices) || []);
  const allDevs = (latestPanicData && latestPanicData.available_audio_devices) || [];
  const q = audioPickerFilter.trim().toLowerCase();
  const filtered = q
    ? allDevs.filter(d => (d.name || '').toLowerCase().includes(q) || (d.entity_id || '').toLowerCase().includes(q) || (d.kind || '').toLowerCase().includes(q))
    : allDevs;
  if (!filtered.length) {
    box.innerHTML = `<div style="font-size:12px;color:var(--muted);padding:6px;">${allDevs.length ? 'No matching audible devices.' : 'No speakers, Alexa, sirens, or bell devices found in Home Assistant.'}</div>`;
    return;
  }
  box.innerHTML = filtered.map(d => {
    const chk = selSet.has(d.entity_id);
    const stCol = d.available ? 'var(--green)' : 'var(--amber)';
    return `
      <label class="audio-opt" title="${esc(d.entity_id)}">
        <span class="audio-opt-left">
          <input type="checkbox" ${chk ? 'checked' : ''}
                 onchange="togglePanicAudioDevice(${slotNum}, '${esc(d.entity_id)}', this.checked)" />
          <span>${audioKindIcon(d.kind)} <b>${esc(d.name)}</b></span>
          <span class="tag">${esc(d.kind)}</span>
        </span>
        <span class="mono" style="font-size:10.5px;color:${stCol};white-space:nowrap;">${esc(d.state)}</span>
      </label>`;
  }).join('');
}

function togglePanicAudioDevice(slotNum, entityId, isSelected) {
  if (!panicDraft) return;
  const item = panicDraft.slots.find(s => Number(s.slot) === Number(slotNum));
  if (!item) return;
  const list = Array.isArray(item.audio_devices) ? [...item.audio_devices] : [];
  const idx = list.indexOf(entityId);
  if (isSelected && idx === -1) list.push(entityId);
  if (!isSelected && idx !== -1) list.splice(idx, 1);
  item.audio_devices = list;
  const chipsEl = document.getElementById('panic-audio-chips-' + slotNum);
  if (chipsEl) chipsEl.innerHTML = renderSlotAudioChipsHtml(item);
  const btnEl = document.getElementById('panic-audio-btn-' + slotNum);
  const totalAvail = ((latestPanicData && latestPanicData.available_audio_devices) || []).length;
  const isOpen = Number(openAudioPickerSlot) === Number(slotNum);
  if (btnEl) btnEl.textContent = (isOpen ? '▲ Hide Audible Devices' : '+ Select Audible Devices') + ' (' + list.length + '/' + totalAvail + ')';
  if (isOpen) renderAudioPickerRows(slotNum);
  markPanicModified(0);
}

async function refreshPanicAudioDevices() {
  try {
    const r = await fetch('api/panic/status?t=' + Date.now());
    const fresh = await r.json();
    if (!latestPanicData) latestPanicData = fresh;
    else latestPanicData.available_audio_devices = fresh.available_audio_devices || [];
    renderMainPane(true);
    showToast('Found ' + (latestPanicData.available_audio_devices || []).length + ' audible device(s)');
  } catch (e) {
    showToast('Refresh error: ' + e.message);
  }
}

function updatePanicDirtyBadge() {
  const pill = document.getElementById('panicSavePill');
  if (pill) {
    if (panicSaveState === 'saving' || panicSaving) {
      pill.textContent = '⏳ Auto-saving...';
      pill.className = 'badge warn';
    } else if (panicSaveState === 'error') {
      pill.textContent = '⚠️ Save error — retry';
      pill.className = 'badge err';
    } else if (panicRevision > panicSavedRevision) {
      pill.textContent = '⏳ Saving pending...';
      pill.className = 'badge warn';
    } else {
      pill.textContent = '✓ Auto-saved';
      pill.className = 'badge ok';
    }
  }
  const errEl = document.getElementById('panicUnsavedBanner');
  if (errEl) errEl.style.display = (panicSaveState === 'error') ? 'flex' : 'none';
}

function updatePanicInPlaceAfterSave(res) {
  if (!res) return;
  const cStat = document.getElementById('panicStatContacts');
  if (cStat) cStat.textContent = (res.configured_contacts || 0) + ' / 10';
  const hBadge = document.getElementById('panicHouseBadge');
  if (hBadge) {
    hBadge.textContent = res.house_name_overridden ? 'Custom Name Set' : 'Synced from Dealer Dashboard';
    hBadge.className = 'badge ' + (res.house_name_overridden ? 'warn' : 'ok');
  }
  if (panicDraft && Array.isArray(panicDraft.contacts)) {
    panicDraft.contacts.forEach(c => {
      const cp = document.getElementById('panic-contact-pill-' + c.slot);
      if (!cp) return;
      const cleanLen = String(c.phone || '').replace(/[^0-9]/g, '').length;
      if (!c.enabled) {
        cp.className = 'badge warn';
        cp.textContent = 'Disabled';
      } else if (cleanLen >= 10) {
        cp.className = 'badge ok';
        cp.textContent = 'Ready';
      } else {
        cp.className = 'badge';
        cp.style.cssText = 'background:rgba(148,163,184,0.12);color:var(--muted);';
        cp.textContent = 'Empty';
      }
    });
  }
}

function markPanicModified(debounceMs) {
  panicRevision += 1;
  panicDirty = true;
  panicSaveState = 'saving';
  updatePanicDirtyBadge();
  if (panicAutoSaveTimer) {
    clearTimeout(panicAutoSaveTimer);
    panicAutoSaveTimer = null;
  }
  if (debounceMs === 0) {
    savePanicSettings(true);
  } else {
    panicAutoSaveTimer = setTimeout(() => {
      panicAutoSaveTimer = null;
      savePanicSettings(true);
    }, debounceMs || 450);
  }
}

async function flushPanicAutoSave() {
  if (panicAutoSaveTimer) {
    clearTimeout(panicAutoSaveTimer);
    panicAutoSaveTimer = null;
  }
  if (panicRevision > panicSavedRevision || panicDirty) {
    await savePanicSettings(true);
  }
}

window.addEventListener('beforeunload', () => {
  if (panicDraft && (panicRevision > panicSavedRevision || panicDirty) && navigator.sendBeacon) {
    try {
      navigator.sendBeacon(
        'api/panic/save_config',
        new Blob([JSON.stringify({house_name: panicDraft.house_name || '', slots: panicDraft.slots, contacts: panicDraft.contacts})], {type: 'application/json'})
      );
    } catch (e) {}
  }
});

function updatePanicPreviewBox() {
  const prev = document.getElementById('panicMsgPreview');
  if (!prev || !panicDraft) return;
  const hn = (panicDraft.house_name || '').trim() || panicDraft.dealer_house_name || 'Your Home';
  const s1 = (panicDraft.slots && panicDraft.slots[0]) || {room_name: 'Master Bedroom', message: 'Emergency help is needed in the Master Bedroom right now!'};
  prev.textContent = `🚨 EMERGENCY ALERT — ${hn}\n\n${s1.message}\n\n📍 Area: ${s1.room_name}\n🕒 Time: 01:45 AM, 30 Dec\n\nPlease call or check on the home right away.`;
}

function editPanicHouseName(val) {
  if (!panicDraft) return;
  panicDraft.house_name = val;
  updatePanicPreviewBox();
  markPanicModified(450);
}

function restoreDealerHouseName() {
  if (!panicDraft) return;
  const defName = (latestPanicData && latestPanicData.dealer_house_name) || panicDraft.dealer_house_name || '';
  panicDraft.house_name = defName;
  const inp = document.getElementById('panicHouseNameInput');
  if (inp) inp.value = defName;
  updatePanicPreviewBox();
  markPanicModified(0);
}

function defaultPanicMessage(roomName) {
  const r = (roomName || '').trim() || 'Room';
  return `Emergency help is needed in the ${r} right now! Please check in or call immediately.`;
}

function isDefaultPanicMsg(msg) {
  const m = String(msg || '').trim();
  return !m
    || /^Emergency help is needed in the .+ right now! Please check in or call immediately\.$/.test(m)
    || /^URGENT PANIC ALERT \(.+\): Emergency triggered\. Immediate assistance required!$/.test(m);
}

function editPanicSlotField(slotNum, field, val) {
  if (!panicDraft) return;
  const item = panicDraft.slots.find(s => Number(s.slot) === Number(slotNum));
  if (item) {
    if (field === 'room_name') {
      const oldRoom = (item.room_name || '').trim();
      const newRoomLabel = (val || '').trim() || ('Slot ' + slotNum);
      const curMsg = String(item.message || '').trim();
      let nextMsg = null;

      if (isDefaultPanicMsg(curMsg)) {
        delete item._msgRoomTemplate;
        nextMsg = defaultPanicMessage(newRoomLabel);
      } else {
        if (!item._msgRoomTemplate && oldRoom.length >= 2) {
          const escRe = oldRoom.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          const re = new RegExp(escRe, 'gi');
          if (re.test(curMsg)) {
            item._msgRoomTemplate = curMsg.replace(re, '__GAVASAH_ROOM_TOKEN__');
          }
        }
        if (item._msgRoomTemplate) {
          nextMsg = item._msgRoomTemplate.split('__GAVASAH_ROOM_TOKEN__').join(newRoomLabel);
        }
      }

      item.room_name = val;
      if (nextMsg !== null) {
        item.message = nextMsg;
        const ta = document.getElementById('panic-msg-' + slotNum);
        if (ta && document.activeElement !== ta) {
          ta.value = nextMsg;
        }
      }
    } else if (field === 'message') {
      delete item._msgRoomTemplate;
      item.message = val;
    } else {
      item[field] = val;
    }
    panicDirty = true;
    if (Number(slotNum) === 1) updatePanicPreviewBox();
    markPanicModified(450);
  }
}

function editPanicContactField(slotNum, field, val) {
  if (!panicDraft) return;
  const item = panicDraft.contacts.find(c => Number(c.slot) === Number(slotNum));
  if (item) {
    item[field] = val;
    markPanicModified(field === 'enabled' ? 0 : 450);
    if (field === 'enabled' || field === 'phone') {
      updatePanicInPlaceAfterSave(latestPanicData || {});
    }
  }
}

function updatePanicLiveBadgesOnly() {
  if (!latestPanicData || activeTab !== 'panic') return;
  (latestPanicData.slots || []).forEach(s => {
    const chk = document.getElementById('panic-toggle-' + s.slot);
    if (chk) chk.checked = (s.state === 'on');
    const lbl = document.getElementById('panic-state-lbl-' + s.slot);
    if (lbl) {
      lbl.textContent = s.state === 'on' ? '🚨 TRIGGERED' : 'OFF (Armed)';
      lbl.style.color = s.state === 'on' ? 'var(--red)' : 'var(--muted)';
    }
  });
  const activeStat = document.getElementById('panicStatActive');
  if (activeStat) {
    const ac = latestPanicData.active_count || 0;
    activeStat.textContent = ac;
    activeStat.style.color = ac > 0 ? 'var(--red)' : 'var(--green)';
  }
}

async function savePanicSettings(isAuto) {
  if (!panicDraft) return;
  if (panicSaving) return;
  const targetRev = panicRevision;
  panicSaving = true;
  panicSaveState = 'saving';
  updatePanicDirtyBadge();
  try {
    const r = await fetch('api/panic/save_config', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({house_name: panicDraft.house_name || '', slots: panicDraft.slots, contacts: panicDraft.contacts}),
    });
    const res = await r.json();
    if (res.ok) {
      latestPanicData = res;
      panicSavedRevision = Math.max(panicSavedRevision, targetRev);
      panicDirty = (panicRevision > panicSavedRevision);
      panicSaveState = 'saved';
      panicLastSaveErr = '';
      if (!panicDirty) {
        latestPanicData.available_audio_devices = res.available_audio_devices || latestPanicData.available_audio_devices || [];
      }
      updateSidePanicBadge();
      updatePanicInPlaceAfterSave(res);
      if (!isAuto) showToast('All panic settings saved');
    } else {
      panicSaveState = 'error';
      panicLastSaveErr = res.error || 'failed';
      showToast('Auto-save error: ' + panicLastSaveErr);
    }
  } catch (e) {
    panicSaveState = 'error';
    panicLastSaveErr = e.message;
    showToast('Auto-save error: ' + e.message);
  } finally {
    panicSaving = false;
    updatePanicDirtyBadge();
    if (panicRevision > panicSavedRevision) {
      savePanicSettings(true);
    }
  }
}

async function togglePanicSlot(slotNum, turnOn) {
  try {
    await flushPanicAutoSave();
    const r = await fetch('api/panic/toggle', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({slot: slotNum, state: !!turnOn}),
    });
    const res = await r.json();
    if (res.ok) {
      latestPanicData = res;
      if (!panicDirty) syncPanicDraftFromServer(res, true);
      updateSidePanicBadge();
      renderMainPane(true);
      if (turnOn && res.triggered) {
        showToast('Slot ' + slotNum + ': ' + (res.triggered.detail || 'Alert processed'));
      } else {
        showToast('Slot ' + slotNum + ' turned ' + (turnOn ? 'ON' : 'OFF'));
      }
    } else {
      showToast('Toggle error: ' + (res.error || 'failed'));
    }
  } catch (e) {
    showToast('Error: ' + e.message);
  }
}

async function resetAllPanicSlots() {
  try {
    const r = await fetch('api/panic/reset_all', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'});
    const res = await r.json();
    if (res.ok) {
      latestPanicData = res;
      updateSidePanicBadge();
      renderMainPane(true);
      showToast('All 10 panic entities reset to OFF');
    }
  } catch (e) {
    showToast('Error: ' + e.message);
  }
}

function updateSidePanicBadge() {
  const b = document.getElementById('sidePanicCount');
  if (!b || !latestPanicData) return;
  const ac = latestPanicData.active_count || 0;
  if (ac > 0) {
    b.textContent = ac + ' ON';
    b.className = 'nav-badge alert-on';
  } else {
    b.textContent = (latestPanicData.configured_contacts || 0) + '/10';
    b.className = 'nav-badge';
  }
}

function renderPanicTab(data, pdata) {
  const p = pdata || {slots: [], contacts: [], history: [], active_count: 0, configured_contacts: 0};
  syncPanicDraftFromServer(p, false);
  const draftSlots = (panicDraft && panicDraft.slots) || p.slots || [];
  const draftContacts = (panicDraft && panicDraft.contacts) || p.contacts || [];
  const activeCount = p.active_count || 0;
  const configuredContacts = p.configured_contacts || 0;
  const liveBySlot = {};
  (p.slots || []).forEach(s => { liveBySlot[s.slot] = s; });

  const slotsRows = draftSlots.map(s => {
    const live = liveBySlot[s.slot] || {};
    const isOn = live.state === 'on';
    const lastTs = live.last_triggered_ts ? fmtAge(live.last_triggered_ts) : 'Never';
    const allAudio = (p.available_audio_devices || []);
    const selAudio = s.audio_devices || [];
    const isPickerOpen = Number(openAudioPickerSlot) === Number(s.slot);
    const devMap = getAvailableAudioMap();
    const q = audioPickerFilter.trim().toLowerCase();
    const filteredAudio = q
      ? allAudio.filter(d => (d.name || '').toLowerCase().includes(q) || (d.entity_id || '').toLowerCase().includes(q) || (d.kind || '').toLowerCase().includes(q))
      : allAudio;
    const pickerOptsHtml = filteredAudio.length ? filteredAudio.map(d => {
      const chk = selAudio.includes(d.entity_id);
      const stCol = d.available ? 'var(--green)' : 'var(--amber)';
      return `
        <label class="audio-opt" title="${esc(d.entity_id)}">
          <span class="audio-opt-left">
            <input type="checkbox" ${chk ? 'checked' : ''}
                   onchange="togglePanicAudioDevice(${s.slot}, '${esc(d.entity_id)}', this.checked)" />
            <span>${audioKindIcon(d.kind)} <b>${esc(d.name)}</b></span>
            <span class="tag">${esc(d.kind)}</span>
          </span>
          <span class="mono" style="font-size:10.5px;color:${stCol};white-space:nowrap;">${esc(d.state)}</span>
        </label>`;
    }).join('') : `<div style="font-size:12px;color:var(--muted);padding:6px;">${allAudio.length ? 'No matching audible devices.' : 'No speakers, Alexa, sirens, or bell devices discovered yet.'}</div>`;

    return `
      <tr>
        <td style="white-space:nowrap;">
          <span class="tag">#${String(s.slot).padStart(2, '0')}</span>
          <div class="mono" style="margin-top:4px;color:var(--muted);font-size:11px;">${esc(s.entity_id)}</div>
        </td>
        <td style="min-width:170px;">
          <input class="panic-input" type="text" maxlength="60" value="${esc(s.room_name || '')}"
                 placeholder="Room / Entity Label"
                 oninput="editPanicSlotField(${s.slot}, 'room_name', this.value)"
                 onblur="flushPanicAutoSave()" />
          <div style="font-size:11px;color:var(--muted);margin-top:4px;">Last fired: ${esc(lastTs)}</div>
        </td>
        <td style="min-width:320px;">
          <textarea id="panic-msg-${s.slot}" class="panic-textarea" maxlength="400"
                    placeholder="Emergency WhatsApp message sent to all 10 mobile numbers when triggered..."
                    oninput="editPanicSlotField(${s.slot}, 'message', this.value)"
                    onblur="flushPanicAutoSave()">${esc(s.message || '')}</textarea>
          <div class="audio-wrap">
            <div style="font-size:11px;font-weight:700;color:var(--cyan);margin-bottom:4px;">🔊 Audible Notification Devices (Calling Bell + Loops Every 30 Sec Until OFF):</div>
            <div id="panic-audio-chips-${s.slot}" class="audio-selected-list">${renderSlotAudioChipsHtml(s)}</div>
            <button id="panic-audio-btn-${s.slot}" type="button" class="filter-btn"
                    onclick="toggleAudioPicker(${s.slot})">${isPickerOpen ? '▲ Hide Audible Devices' : '+ Select Audible Devices'} (${selAudio.length}/${allAudio.length})</button>
            ${isPickerOpen ? `
              <div class="audio-picker-panel">
                ${allAudio.length > 5 ? `<input class="search-input" style="width:100%;margin-bottom:6px;padding:5px 8px;font-size:12px;" type="text" placeholder="Filter speakers, sirens, bells..." value="${esc(audioPickerFilter)}" oninput="setAudioPickerFilter(this.value)" />` : ''}
                <div id="panic-audio-opts-${s.slot}">${pickerOptsHtml}</div>
              </div>
            ` : ''}
          </div>
        </td>
        <td style="text-align:right;white-space:nowrap;">
          <div style="display:inline-flex;align-items:center;gap:10px;">
            <span id="panic-state-lbl-${s.slot}" style="font-size:12px;font-weight:700;color:${isOn ? 'var(--red)' : 'var(--muted)'};">
              ${isOn ? '🚨 TRIGGERED' : 'OFF (Armed)'}
            </span>
            <label class="switch danger-switch" title="Trigger or Reset HA Entity ${esc(s.entity_id)}">
              <input id="panic-toggle-${s.slot}" type="checkbox" ${isOn ? 'checked' : ''} onchange="togglePanicSlot(${s.slot}, this.checked)">
              <span class="slider"></span>
            </label>
          </div>
        </td>
      </tr>`;
  }).join('');

  const contactsRows = draftContacts.map(c => {
    const cleanLen = String(c.phone || '').replace(/[^0-9]/g, '').length;
    const isValid = cleanLen >= 10;
    const pill = !c.enabled
      ? `<span id="panic-contact-pill-${c.slot}" class="badge warn">Disabled</span>`
      : (isValid ? `<span id="panic-contact-pill-${c.slot}" class="badge ok">Ready</span>` : `<span id="panic-contact-pill-${c.slot}" class="badge" style="background:rgba(148,163,184,0.12);color:var(--muted);">Empty</span>`);
    return `
      <tr>
        <td><span class="tag">#${String(c.slot).padStart(2, '0')}</span></td>
        <td style="min-width:170px;">
          <input class="panic-input" type="text" maxlength="48" value="${esc(c.label || '')}"
                 placeholder="Contact Label (e.g. Owner / Security)"
                 oninput="editPanicContactField(${c.slot}, 'label', this.value)"
                 onblur="flushPanicAutoSave()" />
        </td>
        <td style="min-width:210px;">
          <input class="panic-input mono" type="text" maxlength="24" value="${esc(c.phone || '')}"
                 placeholder="+919876543210 or 9876543210"
                 oninput="editPanicContactField(${c.slot}, 'phone', this.value)"
                 onblur="flushPanicAutoSave()" />
        </td>
        <td>${pill}</td>
        <td style="text-align:right;">
          <label class="switch" title="Include this number in panic broadcasts">
            <input type="checkbox" ${c.enabled ? 'checked' : ''} onchange="editPanicContactField(${c.slot}, 'enabled', this.checked)">
            <span class="slider"></span>
          </label>
        </td>
      </tr>`;
  }).join('');

  const histList = p.history || [];
  const histRows = histList.length ? histList.slice(0, 10).map(h => `
    <tr>
      <td style="white-space:nowrap;color:var(--muted);font-size:12px;">${esc(fmtAge(h.ts))}</td>
      <td><b>${esc(h.room_name || ('Slot ' + h.slot))}</b><div class="mono" style="font-size:11px;color:var(--muted);">${esc(h.entity_id || '')}</div></td>
      <td style="font-size:12px;max-width:300px;word-break:break-word;">${esc(h.message || '')}</td>
      <td style="white-space:nowrap;"><span class="badge ${h.status==='sent'?'ok':(h.status==='no_contacts'?'warn':'err')}">${esc(h.sent_count || 0)}/${esc(h.recipients_count || 0)} sent</span></td>
      <td style="font-size:12px;color:var(--muted);">${esc(h.detail || '')}</td>
    </tr>`).join('') : `<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:16px;">No panic alerts triggered yet.</td></tr>`;

  return `
    <div class="header">
      <div class="brand">
        <h1>🚨 Panic Alert System <span class="tag">10 Entities &bull; 10 Numbers</span></h1>
        <p>When ANY of the 10 separate Home Assistant entities turns ON, its custom emergency message is sent via WhatsApp to ALL configured emergency numbers below.</p>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
        <span id="panicSavePill" class="badge ${panicSaveState==='error'?'err':(panicSaving||panicRevision>panicSavedRevision?'warn':'ok')}" style="padding:7px 11px;cursor:pointer;" onclick="savePanicSettings(false)">${panicSaving?'⏳ Auto-saving...':(panicSaveState==='error'?'⚠️ Save error — retry':'✓ Auto-saved')}</span>
        <button class="btn btn-ghost" onclick="resetAllPanicSlots()">Reset All OFF</button>
      </div>
    </div>

    <div id="panicUnsavedBanner" class="banner banner-warn" style="display:${panicSaveState === 'error' ? 'flex' : 'none'};">
      <span>⚠️ Auto-save could not reach the add-on (${esc(panicLastSaveErr || 'network')}).</span>
      <button class="btn" onclick="savePanicSettings(false)">Retry Save</button>
    </div>

    <div class="stats-grid">
      <div class="stat-card"><div class="stat-label">Separate Panic Entities</div><div class="stat-val" style="color:var(--cyan);">10</div></div>
      <div class="stat-card"><div class="stat-label">Active Triggered</div><div class="stat-val" id="panicStatActive" style="color:${activeCount > 0 ? 'var(--red)' : 'var(--green)'};">${activeCount}</div></div>
      <div class="stat-card"><div class="stat-label">Configured Numbers</div><div class="stat-val" id="panicStatContacts" style="color:var(--green);">${configuredContacts} / 10</div></div>
      <div class="stat-card"><div class="stat-label">Recipient Policy</div><div class="stat-val" style="font-size:15px;padding-top:6px;color:var(--cyan);">Private Emergency Only</div></div>
    </div>

    <div class="section">
      <div class="section-title">
        <span>House Name (Included in WhatsApp Alerts)</span>
        <span id="panicHouseBadge" class="badge ${p.house_name_overridden ? 'warn' : 'ok'}" style="text-transform:none;">
          ${p.house_name_overridden ? 'Custom Name Set' : 'Synced from Dealer Dashboard'}
        </span>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;">
        <input id="panicHouseNameInput" class="panic-input" style="flex:1;min-width:240px;" type="text" maxlength="80"
               value="${esc(panicDraft.house_name || '')}"
               placeholder="${esc(p.dealer_house_name ? ('Default: ' + p.dealer_house_name) : 'Enter House / Residence Name')}"
               oninput="editPanicHouseName(this.value)"
               onblur="flushPanicAutoSave()" />
        ${p.dealer_house_name ? `<button type="button" class="btn btn-ghost" onclick="restoreDealerHouseName()">↺ Use Dealer Default (${esc(p.dealer_house_name)})</button>` : ''}
      </div>
      <div style="font-size:12px;color:var(--muted);margin-top:8px;">
        Defaults to the site name registered in the Dealer Dashboard${p.dealer_house_name ? (' (<b>' + esc(p.dealer_house_name) + '</b>)') : ''} unless customized here.
      </div>
      <div style="margin-top:12px;background:var(--bg);border:1px solid var(--border);border-radius:10px;padding:10px 14px;">
        <div style="font-size:11px;color:var(--cyan);font-weight:700;text-transform:uppercase;margin-bottom:6px;">Sample WhatsApp Message Preview</div>
        <pre id="panicMsgPreview" style="margin:0;font-family:inherit;font-size:12.5px;white-space:pre-wrap;line-height:1.45;color:var(--text);">🚨 EMERGENCY ALERT — ${esc((panicDraft.house_name || '').trim() || p.dealer_house_name || 'Your Home')}

${esc(((draftSlots[0] || {}).message) || 'Emergency help is needed in the Master Bedroom right now! Please check in or call immediately.')}

📍 Area: ${esc(((draftSlots[0] || {}).room_name) || 'Master Bedroom')}
🕒 Time: 01:45 AM, 30 Dec

Please call or check on the home right away.</pre>
      </div>
    </div>

    <div class="section">
      <div class="section-title">
        <span>1. 10 Separate Panic Entities, Messages &amp; Audible Notification Devices</span>
        <button type="button" class="filter-btn" onclick="refreshPanicAudioDevices()">↻ Refresh Audio Devices (${(p.available_audio_devices || []).length})</button>
      </div>
      <div class="ip-table-wrap">
        <table class="ip-table">
          <thead>
            <tr>
              <th>Slot / HA Entity</th>
              <th>Editable Room / Entity Name</th>
              <th>Emergency WhatsApp Message &amp; Audible Devices</th>
              <th style="text-align:right;">Live Panic Toggle</th>
            </tr>
          </thead>
          <tbody>${slotsRows}</tbody>
        </table>
      </div>
    </div>

    <div class="section">
      <div class="section-title">
        <span>2. 10 Emergency Notification Mobile Numbers (All Receive Message on Any Trigger)</span>
        <span style="font-size:11px;color:var(--muted);text-transform:none;">Private Gateway Contacts Only</span>
      </div>
      <div class="ip-table-wrap">
        <table class="ip-table">
          <thead>
            <tr>
              <th>Slot</th>
              <th>Contact Label</th>
              <th>WhatsApp Mobile Number</th>
              <th>Status</th>
              <th style="text-align:right;">Enabled</th>
            </tr>
          </thead>
          <tbody>${contactsRows}</tbody>
        </table>
      </div>
      <div style="margin-top:10px;font-size:11.5px;color:var(--muted);text-align:right;">
        Changes to house name, room names, messages, audible devices &amp; emergency numbers auto-save automatically.
      </div>
    </div>

    <div class="section">
      <div class="section-title"><span>3. Recent Panic Broadcast History</span></div>
      <div class="ip-table-wrap">
        <table class="ip-table">
          <thead>
            <tr>
              <th>When</th>
              <th>Triggered Entity</th>
              <th>Emergency Message</th>
              <th>WhatsApp Broadcast</th>
              <th>Delivery Detail</th>
            </tr>
          </thead>
          <tbody>${histRows}</tbody>
        </table>
      </div>
    </div>
  `;
}

function renderMainPane(forceRender) {
  const pane = document.getElementById('mainPane');
  if (!pane || !latestStatusData) return;
  const newHtml = activeTab === 'autoip'
    ? renderAutoIpTab(latestStatusData, latestAutoIpData)
    : (activeTab === 'panic'
      ? renderPanicTab(latestStatusData, latestPanicData)
      : renderHealingTab(latestStatusData));

  // Skip DOM replacement completely if nothing changed (prevents scroll jump on 10s poll)
  if (!forceRender && pane._lastHtml === newHtml) {
    updateDynamicTimestamps();
    return;
  }

  const sc = getScrollPos();
  const prevH = pane.offsetHeight;
  if (prevH > 0) pane.style.minHeight = prevH + 'px';
  pane.innerHTML = newHtml;
  pane._lastHtml = newHtml;
  updateDynamicTimestamps();
  restoreScrollPos(sc);
  requestAnimationFrame(() => {
    restoreScrollPos(sc);
    pane.style.minHeight = '';
  });
}

function renderApp() {
  const app = document.getElementById('app');
  const data = latestStatusData;
  if (!data) return;

  if (!data.activated) {
    app.innerHTML = `
      <div class="lock-screen">
        <div style="font-size:42px;">🔒</div>
        <h2>Activate the device first</h2>
        <p>This Gavasah Gateway is not activated in the Dealer Dashboard or failed hardware license validation. All Gavasah add-ons and remote services are paused until activated by your dealer.</p>
        <div class="meta-box">
          <div><b>Client ID:</b> ${esc(data.client_id || 'Unknown')}</div>
          <div><b>License Status:</b> ${esc(data.activation_status || 'unactivated')}</div>
          <div><b>Hardware MAC:</b> ${esc(data.mac_address || 'Unknown')}</div>
          <div><b>Storage Disk ID:</b> ${esc(data.data_disk || 'Unknown')}</div>
          <div><b>Hardware Fingerprint:</b> ${esc((data.hardware_fingerprint || '').slice(0, 24) || 'Unknown')}</div>
        </div>
        <button class="btn" onclick="reverifyLicense()">Re-check Activation</button>
      </div>`;
    return;
  }

  const healCount = (data.items || []).length;
  const ipCount = ((latestAutoIpData && latestAutoIpData.devices) || []).length;
  const pActive = (latestPanicData && latestPanicData.active_count) || 0;
  const pCfgCount = latestPanicData ? ((latestPanicData.configured_contacts || 0) + '/10') : '10';

  app.innerHTML = `
    <div class="layout">
      <aside class="sidebar">
        <div class="side-brand">
          <h2>🛡️ Gavasah Monitor</h2>
          <div class="sub">${esc(data.client_id)} &bull; v${esc(data.version)}</div>
        </div>
        <nav class="nav-tabs">
          <button class="nav-tab ${activeTab==='healing'?'active':''}" onclick="setTab('healing')">
            <span>Auto Healing &amp; Alerts</span>
            <span class="nav-badge">${healCount}</span>
          </button>
          <button class="nav-tab ${activeTab==='autoip'?'active':''}" onclick="setTab('autoip')">
            <span>Auto IP Address</span>
            <span class="nav-badge" id="sideIpCount">${ipCount || '...'}</span>
          </button>
          <button class="nav-tab ${activeTab==='panic'?'active':''}" onclick="setTab('panic')">
            <span>🚨 Panic Alert System</span>
            <span class="nav-badge ${pActive>0?'alert-on':''}" id="sidePanicCount">${pActive>0?(pActive+' ON'):pCfgCount}</span>
          </button>
        </nav>
        <div class="side-footer">
          <div>Status: <b style="color:var(--green);">ACTIVATED</b></div>
          <div>Engine: <span class="mono">v${esc(data.version)}</span></div>
        </div>
      </aside>
      <main class="main">
        <div class="container" id="mainPane"></div>
      </main>
    </div>
  `;
  renderMainPane();
}

async function loadAutoIp(rerenderWhole) {
  try {
    const r = await fetch('api/auto_ip/status?t=' + Date.now());
    latestAutoIpData = await r.json();
    const badge = document.getElementById('sideIpCount');
    if (badge) badge.textContent = (latestAutoIpData.devices || []).length;
    if (rerenderWhole) renderApp();
    else if (activeTab === 'autoip') renderMainPanePreserveFocus();
  } catch (e) {
    // ignore transient poll errors during Core restart
  }
}

async function loadPanic(forceUiRender) {
  try {
    const r = await fetch('api/panic/status?t=' + Date.now());
    latestPanicData = await r.json();
    updateSidePanicBadge();
    if (activeTab === 'panic') {
      const ae = document.activeElement;
      const editingPanic = panicSaving || panicDirty || (panicRevision > panicSavedRevision) || openAudioPickerSlot !== null || (ae && (ae.classList.contains('panic-input') || ae.classList.contains('panic-textarea') || ae.classList.contains('search-input')));
      if (forceUiRender && !editingPanic) {
        renderMainPane(true);
      } else if (editingPanic) {
        updatePanicLiveBadgesOnly();
      } else {
        renderMainPane(false);
      }
    }
  } catch (e) {
    // ignore transient poll errors
  }
}

async function refreshAll(notify) {
  try {
    const r = await fetch('api/status?t=' + Date.now());
    latestStatusData = await r.json();
    if (!document.getElementById('mainPane')) {
      renderApp();
    } else {
      if (activeTab === 'healing') renderMainPane();
      else {
        const badge = document.querySelector('.nav-tab .nav-badge');
        if (badge) badge.textContent = (latestStatusData.items || []).length;
      }
    }
    await loadAutoIp(!document.getElementById('mainPane'));
    await loadPanic(false);
    if (notify) showToast('Refreshed');
  } catch (e) {
    if (!latestStatusData) {
      document.getElementById('app').innerHTML = `<div class="lock-screen"><h2>Connection Error</h2><p>${esc(e.message)}</p></div>`;
    }
  }
}

refreshAll(false);
setInterval(() => refreshAll(false), 10000);
</script>
</body>
</html>
"""


def start_ingress_server(
    get_state_fn,
    toggle_fn,
    verify_fn,
    log_fn,
    port=8099,
    auto_ip_api=None,
    panic_api=None,
):
    """Starts the Home Assistant Sidebar Ingress HTTP server (port 8099)."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _send_json(self, code, obj):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path.endswith("/api/status") or path == "/api/status":
                try:
                    self._send_json(200, get_state_fn())
                except Exception as e:
                    self._send_json(500, {"error": str(e)})
                return

            if path.endswith("/api/auto_ip/status") or path == "/api/auto_ip/status":
                try:
                    if auto_ip_api and "get_status" in auto_ip_api:
                        self._send_json(200, auto_ip_api["get_status"]())
                    else:
                        self._send_json(200, {"devices": [], "last_scan_ts": 0})
                except Exception as e:
                    self._send_json(500, {"error": str(e)})
                return

            if path.endswith("/api/panic/bell.wav") or path == "/api/panic/bell.wav":
                try:
                    wav_bytes = b""
                    if panic_api and "get_bell_wav" in panic_api:
                        wav_bytes = panic_api["get_bell_wav"]()
                    else:
                        from panic_alert_manager import generate_calling_bell_wav
                        wav_bytes = generate_calling_bell_wav()
                    self.send_response(200)
                    self.send_header("Content-Type", "audio/wav")
                    self.send_header("Content-Length", str(len(wav_bytes)))
                    self.send_header("Cache-Control", "public, max-age=3600")
                    self.end_headers()
                    self.wfile.write(wav_bytes)
                except Exception as e:
                    self._send_json(500, {"error": str(e)})
                return

            if path.endswith("/api/panic/status") or path == "/api/panic/status":
                try:
                    if panic_api and "get_status" in panic_api:
                        self._send_json(200, panic_api["get_status"]())
                    else:
                        self._send_json(200, {"slots": [], "contacts": [], "history": [], "active_count": 0, "configured_contacts": 0})
                except Exception as e:
                    self._send_json(500, {"error": str(e)})
                return

            body = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            length = int(self.headers.get("Content-Length", 0) or 0)
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            try:
                body = json.loads(raw or "{}")
            except Exception:
                body = {}

            if path.endswith("/api/toggle") or path == "/api/toggle":
                key = str(body.get("key", "")).strip()
                monitored = bool(body.get("monitored", True))
                if not key:
                    self._send_json(400, {"error": "Missing key"})
                    return
                ok, res = toggle_fn(key, monitored)
                self._send_json(200 if ok else 500, res)
                return

            if path.endswith("/api/auto_ip/toggle") or path == "/api/auto_ip/toggle":
                entry_id = str(body.get("entry_id", "")).strip()
                enabled = bool(body.get("enabled", False))
                if not entry_id:
                    self._send_json(400, {"error": "Missing entry_id"})
                    return
                if auto_ip_api and "toggle" in auto_ip_api:
                    ok, res = auto_ip_api["toggle"](entry_id, enabled)
                    self._send_json(200 if ok else 500, res)
                else:
                    self._send_json(501, {"error": "Auto IP engine unavailable"})
                return

            if path.endswith("/api/auto_ip/scan") or path == "/api/auto_ip/scan":
                try:
                    if auto_ip_api and "scan" in auto_ip_api:
                        self._send_json(200, auto_ip_api["scan"]())
                    else:
                        self._send_json(501, {"error": "Auto IP engine unavailable"})
                except Exception as e:
                    self._send_json(500, {"error": str(e)})
                return

            if path.endswith("/api/verify_license") or path == "/api/verify_license":
                res = verify_fn()
                self._send_json(200, res)
                return

            if path.endswith("/api/panic/save_config") or path == "/api/panic/save_config":
                try:
                    if panic_api and "save_config" in panic_api:
                        ok, res = panic_api["save_config"](body)
                        self._send_json(200 if ok else 400, res)
                    else:
                        self._send_json(501, {"error": "Panic Alert manager unavailable"})
                except Exception as e:
                    self._send_json(500, {"error": str(e)})
                return

            if path.endswith("/api/panic/toggle") or path == "/api/panic/toggle":
                try:
                    slot_num = int(body.get("slot") or 0)
                    turn_on = bool(body.get("state", False))
                    if panic_api and "toggle" in panic_api:
                        ok, res = panic_api["toggle"](slot_num, turn_on)
                        self._send_json(200 if ok else 400, res)
                    else:
                        self._send_json(501, {"error": "Panic Alert manager unavailable"})
                except Exception as e:
                    self._send_json(500, {"error": str(e)})
                return

            if path.endswith("/api/panic/reset_all") or path == "/api/panic/reset_all":
                try:
                    if panic_api and "reset_all" in panic_api:
                        ok, res = panic_api["reset_all"]()
                        self._send_json(200 if ok else 400, res)
                    else:
                        self._send_json(501, {"error": "Panic Alert manager unavailable"})
                except Exception as e:
                    self._send_json(500, {"error": str(e)})
                return

            self._send_json(404, {"error": "Not found"})

    def _serve():
        try:
            srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
            log_fn(f"[Ingress UI] Listening on 0.0.0.0:{port} (HA Sidebar Panel active)")
            srv.serve_forever()
        except Exception as e:
            log_fn(f"[!] Ingress UI failed to bind port {port}: {e}")

    t = threading.Thread(target=_serve, daemon=True, name="GavasahIngressUI")
    t.start()
