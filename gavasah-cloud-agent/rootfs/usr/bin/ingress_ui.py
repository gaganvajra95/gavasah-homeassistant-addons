#!/usr/bin/env python3
"""
GAVASAH Cloud Agent - Home Assistant Sidebar Ingress UI & Local API (Port 8099)
Provides:
1. Per-addon / Per-Z2M instance local monitoring mute toggles synced with Dealer Hub.
2. Hardware-bound Dealer Activation Lock screen when device is not activated.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Gavasah Cloud Agent</title>
<style>
  :root {
    --bg: #070b14;
    --card: #0f1626;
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
    padding: 20px;
    min-height: 100vh;
  }
  .container { max-width: 980px; margin: 0 auto; }
  .header {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 12px; padding: 18px 22px; background: var(--card);
    border: 1px solid var(--border); border-radius: 14px; margin-bottom: 18px;
  }
  .brand h1 { font-size: 19px; font-weight: 700; display: flex; align-items: center; gap: 10px; }
  .brand p { font-size: 12px; color: var(--muted); margin-top: 4px; }
  .pill {
    display: inline-flex; align-items: center; gap: 6px; padding: 6px 12px;
    border-radius: 999px; font-size: 12px; font-weight: 700; letter-spacing: 0.4px;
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
    background: var(--cyan); color: #04121d; border: none; padding: 10px 18px;
    border-radius: 8px; font-weight: 700; font-size: 13px; cursor: pointer;
  }
  .btn:hover { opacity: 0.9; }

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
  .toast {
    position: fixed; bottom: 18px; right: 18px; background: #1e293b; color: #f8fafc;
    border: 1px solid var(--cyan); padding: 10px 16px; border-radius: 10px;
    font-size: 13px; display: none; z-index: 99; box-shadow: 0 10px 25px rgba(0,0,0,0.4);
  }
</style>
</head>
<body>
<div class="container" id="app">
  <div style="text-align:center; padding:60px; color:#94a3b8;">Loading Gavasah Cloud Monitor...</div>
</div>
<div class="toast" id="toast"></div>

<script>
function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.style.display = 'block';
  setTimeout(() => { t.style.display = 'none'; }, 2800);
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
      await loadStatus();
    } else {
      showToast(d.error || 'Toggle failed');
    }
  } catch (e) {
    showToast('Error: ' + e.message);
  }
}

async function reverifyLicense() {
  showToast('Checking device activation with Dealer Hub...');
  try {
    await fetch('api/verify_license', { method: 'POST' });
    await loadStatus();
  } catch (e) {
    showToast('Verification failed: ' + e.message);
  }
}

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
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

async function loadStatus() {
  try {
    const r = await fetch('api/status?t=' + Date.now());
    const data = await r.json();
    const app = document.getElementById('app');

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

    const items = data.items || [];
    const z2mItems = items.filter(i => i.group === 'zigbee');
    const subsysItems = items.filter(i => i.group === 'subsystem');
    const mediaItems = items.filter(i => i.group === 'media');
    const addonItems = items.filter(i => i.group === 'addon');
    const coreItems = items.filter(i => i.group === 'core');

    app.innerHTML = `
      <div class="header">
        <div class="brand">
          <h1>🛡️ Gavasah Cloud Local Monitor <span class="tag">v${esc(data.version)}</span></h1>
          <p>Client: <b>${esc(data.client_id)}</b> &bull; Toggle off any TV, audio zone, add-on, Z2M instance, or subsystem to mute local error checks, alerts &amp; auto-healing.</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          <span class="pill pill-ok">DEVICE ACTIVATED</span>
          <button class="btn" style="padding:7px 12px;font-size:12px;" onclick="loadStatus()">↻ Refresh</button>
        </div>
      </div>
      ${renderSection('Zigbee2MQTT Instances & Zigbee', z2mItems)}
      ${renderSection('Automation Subsystems (KNX, Matter, Lutron, HVAC)', subsysItems)}
      ${renderSection('TVs, Audio & Media Systems (Per-Device Mute)', mediaItems)}
      ${renderSection('Installed Add-ons', addonItems)}
      ${renderSection('Other Integrations & Devices', coreItems)}
    `;
  } catch (e) {
    document.getElementById('app').innerHTML = `<div class="lock-screen"><h2>Connection Error</h2><p>${esc(e.message)}</p></div>`;
  }
}

loadStatus();
setInterval(loadStatus, 10000);
</script>
</body>
</html>
"""


def start_ingress_server(get_state_fn, toggle_fn, verify_fn, log_fn, port=8099):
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

            if path.endswith("/api/verify_license") or path == "/api/verify_license":
                res = verify_fn()
                self._send_json(200, res)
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
