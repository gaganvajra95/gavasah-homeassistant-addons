"""Built-in Local LAN Bridge (127.0.0.1:8765) embedded inside Gavasah Desktop."""
import json
import os
import re
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOWED_ORIGINS = {"https://dealer.gavasah.com", "http://localhost:3000", "http://127.0.0.1:3000"}


def _probe_port(ip_addr, port_num, timeout_sec=2.5):
    try:
        with socket.create_connection((ip_addr, int(port_num)), timeout=timeout_sec):
            pass
        req = urllib.request.Request(f"http://{ip_addr}:{int(port_num)}/api/")
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as r:
                return r.status in (200, 401)
        except urllib.error.HTTPError as he:
            return he.code in (200, 401, 403)
    except Exception:
        return False


def _ha_login(base_url, username, password):
    cid = f"{base_url}/"
    r1 = urllib.request.Request(
        f"{base_url}/auth/login_flow",
        data=json.dumps({"client_id": cid, "handler": ["homeassistant", None], "redirect_uri": cid}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(r1, timeout=6) as resp1:
        flow_id = json.loads(resp1.read().decode()).get("flow_id")
    if not flow_id:
        raise RuntimeError("Home Assistant did not return a login flow_id")
    r2 = urllib.request.Request(
        f"{base_url}/auth/login_flow/{flow_id}",
        data=json.dumps({"client_id": cid, "username": username, "password": password}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(r2, timeout=6) as resp2:
        step2 = json.loads(resp2.read().decode())
    if step2.get("type") != "create_entry" or not step2.get("result"):
        err_msg = (step2.get("description_placeholders") or {}).get("error") or (step2.get("errors") or {}).get("base") or "Invalid username or password"
        raise PermissionError(err_msg)
    form = urllib.parse.urlencode({"grant_type": "authorization_code", "code": step2["result"], "client_id": cid}).encode()
    r3 = urllib.request.Request(
        f"{base_url}/auth/token",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(r3, timeout=6) as resp3:
        tok = json.loads(resp3.read().decode()).get("access_token")
    if not tok:
        raise RuntimeError("OAuth token missing access_token")
    return tok


def _resolve_mac(base_url, auth_hdr, device_ip):
    try:
        with urllib.request.urlopen(urllib.request.Request(f"{base_url}/api/hassio/network/info", headers=auth_hdr), timeout=5) as r:
            ifaces = json.loads(r.read().decode()).get("data", {}).get("interfaces") or []
        mac = ""
        for itf in ifaces:
            m_val = str(itf.get("mac") or "").strip().upper()
            if m_val and m_val not in ("00:00:00:00:00:00", "UNKNOWN"):
                mac = m_val
                if itf.get("primary"):
                    break
        if mac:
            return mac
    except Exception:
        pass
    try:
        cmd = ["arp", "-a", device_ip] if os.name == "nt" else ["ip", "neigh", "show", device_ip]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=3).stdout or ""
        m = re.search(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", out)
        if m:
            return m.group(0).replace("-", ":").upper()
    except Exception:
        pass
    return ""


def execute_lan_initiation(body):
    ip = str(body.get("device_ip") or "").strip()
    user = str(body.get("username") or "").strip()
    pwd = str(body.get("password") or "").strip()
    title = str(body.get("title") or "GAVASAH Smart Gateway").strip()
    device_type = str(body.get("device_type") or "standard").strip()
    sn = str(body.get("serial_number") or "").strip()
    auth_secret = str(body.get("auth_secret") or "").strip()
    dash_port = int(body.get("dashboard_port") or 10001)
    ssh_port = int(body.get("ssh_port") or 22001)
    hub_host = str(body.get("hub_host") or "dealer.gavasah.com").strip()
    hub_ssh_port = int(body.get("hub_ssh_port") or 2222)
    logs = []
    if not ip or not user or not pwd or not sn or not auth_secret:
        return 400, {"ok": False, "failed_step": "probe", "step_error": "Missing parameters", "error": "Missing initiation parameters", "logs": logs}

    detected_port = None
    for cand in (80, 8123):
        if _probe_port(ip, cand):
            detected_port = cand
            break
    if not detected_port:
        return 502, {
            "ok": False, "unreachable": True, "failed_step": "probe", "step_error": "Unreachable on LAN",
            "logs": logs + [f"[Desktop Bridge] Probe failed: {ip} did not respond on port 80 or 8123"],
            "error": f"Device {ip} is not reachable on this LAN (ports 80 / 8123).",
        }
    base_url = f"http://{ip}:{detected_port}"
    logs.append(f"[Desktop Bridge] Reachability OK: {base_url}")

    try:
        tok = _ha_login(base_url, user, pwd)
    except Exception as ex:
        return 401, {
            "ok": False, "failed_step": "probe", "step_error": "Login failed",
            "logs": logs + [f"[Desktop Bridge] Login failed on {base_url}: {ex}"],
            "error": f"Unable to log in to {base_url}: {ex}",
        }
    logs.append(f"[Desktop Bridge] Authentication OK as '{user}'")
    hdr = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}
    mac = _resolve_mac(base_url, hdr, ip)
    logs.append(f"[Desktop Bridge] Hardware MAC: {mac or 'not exposed'}")

    try:
        urllib.request.urlopen(urllib.request.Request(f"{base_url}/api/config/core/update", data=json.dumps({"location_name": title}).encode(), headers=hdr, method="POST"), timeout=8).read()
        logs.append(f"[Desktop Bridge] Updated Core location_name -> '{title}'")
    except Exception as ex:
        return 502, {"ok": False, "failed_step": "rebrand", "step_error": "Rebrand failed", "logs": logs + [f"[Desktop Bridge] Core update error: {ex}"], "error": f"Failed to rebrand {base_url}: {ex}"}

    addon_configured = False
    try:
        with urllib.request.urlopen(urllib.request.Request(f"{base_url}/api/hassio/addons", headers=hdr), timeout=6) as ar:
            addons = json.loads(ar.read().decode()).get("data", {}).get("addons", [])
        ga = next((a for a in addons if "gavasah-cloud-agent" in str(a.get("slug", "")).lower()), None)
        if ga and ga.get("slug"):
            gslug = ga["slug"]
            opts = {
                "options": {
                    "client_id": "factory-unclaimed",
                    "serial_number": sn,
                    "auth_key": auth_secret,
                    "remote_dashboard_port": dash_port,
                    "remote_ssh_port": ssh_port,
                    "hub_host": hub_host,
                    "hub_ssh_port": hub_ssh_port,
                    "knx_gateway_ip": "127.0.0.1" if device_type == "knx_ip" else "",
                    "knx_gateway_port": 3671,
                }
            }
            urllib.request.urlopen(urllib.request.Request(f"{base_url}/api/hassio/addons/{gslug}/options", data=json.dumps(opts).encode(), headers=hdr, method="POST"), timeout=8).read()
            try:
                urllib.request.urlopen(urllib.request.Request(f"{base_url}/api/hassio/addons/{gslug}/restart", data=b"{}", headers=hdr, method="POST"), timeout=8).read()
            except Exception:
                pass
            addon_configured = True
            logs.append(f"[Desktop Bridge] Configured Gavasah add-on '{gslug}' with SN {sn}")
    except Exception as ad_ex:
        logs.append(f"[Desktop Bridge] Add-on options notice: {ad_ex}")

    try:
        with urllib.request.urlopen(urllib.request.Request(f"{base_url}/api/config", headers=hdr), timeout=6) as vr:
            v_name = json.loads(vr.read().decode()).get("location_name", "")
        if v_name != title:
            return 502, {"ok": False, "failed_step": "rebrand", "step_error": "Verification mismatch", "logs": logs + [f"[Desktop Bridge] Verification mismatch: got '{v_name}', expected '{title}'"], "error": f"Location mismatch after rebrand: '{v_name}'"}
        logs.append(f"[Desktop Bridge] Verified live on port {detected_port}: location_name='{v_name}'")
    except Exception as vex:
        return 502, {"ok": False, "failed_step": "rebrand", "step_error": "Verification failed", "logs": logs + [f"[Desktop Bridge] Verify failed: {vex}"], "error": f"Post-rebrand check failed: {vex}"}

    return 200, {
        "ok": True,
        "verified": True,
        "via": "desktop_lan_bridge",
        "detected_port": detected_port,
        "active_port": detected_port,
        "mac_address": mac,
        "addon_configured": addon_configured,
        "verified_location_name": title,
        "logs": logs,
    }


def start_embedded_bridge_server(port=8765):
    """Run local HTTP bridge at 127.0.0.1:port in a background daemon thread."""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _cors(self):
            orig = (self.headers.get("Origin") or "").strip()
            if orig in ALLOWED_ORIGINS:
                self.send_header("Access-Control-Allow-Origin", orig)
                self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Access-Control-Allow-Private-Network", "true")

        def _reply(self, code, obj):
            data = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self._cors()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            self.wfile.write(data)

        def do_OPTIONS(self):
            self.send_response(204)
            self._cors()
            self.end_headers()

        def do_GET(self):
            if self.path == "/health":
                self._reply(200, {"ok": True, "bridge": "gavasah-desktop-bridge", "port": port, "platform": sys.platform})
                return
            self._reply(404, {"error": "Not found"})

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0") or 0)
            raw_body = self.rfile.read(ln) if ln > 0 else b"{}"
            orig = (self.headers.get("Origin") or "").strip()
            if orig and orig not in ALLOWED_ORIGINS:
                self._reply(403, {"ok": False, "error": f"Origin not allowed: {orig}"})
                return
            if self.path == "/initiate":
                body = json.loads(raw_body.decode("utf-8") or "{}")
                code, res = execute_lan_initiation(body)
                self._reply(code, res)
                return
            self._reply(404, {"error": "Not found"})

    try:
        srv = ThreadingHTTPServer(("127.0.0.1", int(port)), _Handler)
        th = threading.Thread(target=srv.serve_forever, daemon=True, name="GavasahDesktopBridge")
        th.start()
        return srv
    except OSError:
        return None
