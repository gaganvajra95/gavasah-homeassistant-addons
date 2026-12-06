"""Cross-platform self-contained WireGuard tunnel manager for Gavasah Desktop."""
import base64
import ctypes
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

TUNNEL_NAME = "gavasah_lan"
LINUX_IFACE = "wg_gavasah"
MACOS_IFACE = "utun9"


def generate_wg_keypair():
    """Generate a real WireGuard Curve25519 (X25519) base64 private/public keypair."""
    priv_obj = x25519.X25519PrivateKey.generate()
    priv_bytes = priv_obj.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = priv_obj.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(priv_bytes).decode("ascii"), base64.b64encode(pub_bytes).decode("ascii")


def _app_state_dir():
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()
        d = os.path.join(base, "GavasahDesktop")
    elif sys.platform == "darwin":
        d = os.path.expanduser("~/Library/Application Support/GavasahDesktop")
    else:
        d = os.path.expanduser("~/.config/gavasah-desktop")
    os.makedirs(d, exist_ok=True)
    return d


def _vendor_dirs(subplat):
    candidates = []
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidates.append(os.path.join(sys._MEIPASS, "vendor", subplat))
    candidates.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor", subplat))
    return candidates


def _ensure_persistent_win_bin(src_path, name):
    """Copy bundled Windows service binary to persistent local dir (required by Windows SCM)."""
    bin_dir = os.path.join(_app_state_dir(), "bin")
    os.makedirs(bin_dir, exist_ok=True)
    dst_path = os.path.join(bin_dir, name)
    if (not os.path.exists(dst_path)) or os.path.getsize(dst_path) != os.path.getsize(src_path):
        shutil.copy2(src_path, dst_path)
    return dst_path


def _find_wireguard_binaries():
    if sys.platform == "win32":
        wg_exe = None
        wg_cli = None
        for vd in _vendor_dirs("win64"):
            p1 = os.path.join(vd, "wireguard.exe")
            p2 = os.path.join(vd, "wg.exe")
            if os.path.isfile(p1) and not wg_exe:
                wg_exe = _ensure_persistent_win_bin(p1, "wireguard.exe")
            if os.path.isfile(p2) and not wg_cli:
                wg_cli = _ensure_persistent_win_bin(p2, "wg.exe")
        if not wg_exe:
            cand = shutil.which("wireguard.exe") or r"C:\Program Files\WireGuard\wireguard.exe"
            if cand and os.path.exists(cand):
                wg_exe = cand
        if not wg_cli:
            cand2 = shutil.which("wg.exe") or r"C:\Program Files\WireGuard\wg.exe"
            if cand2 and os.path.exists(cand2):
                wg_cli = cand2
        return {"wireguard": wg_exe, "wg": wg_cli, "bundled": any(os.path.isfile(os.path.join(vd, "wireguard.exe")) for vd in _vendor_dirs("win64"))}

    if sys.platform == "darwin":
        wg_bin = None
        wggo_bin = None
        wq_bin = None
        for vd in _vendor_dirs("macos"):
            p1 = os.path.join(vd, "wg")
            p2 = os.path.join(vd, "wireguard-go")
            if os.path.isfile(p1):
                try:
                    os.chmod(p1, 0o755)
                except Exception:
                    pass
                wg_bin = p1
            if os.path.isfile(p2):
                try:
                    os.chmod(p2, 0o755)
                except Exception:
                    pass
                wggo_bin = p2
        for prefix in ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"):
            if not wg_bin and os.path.exists(os.path.join(prefix, "wg")):
                wg_bin = os.path.join(prefix, "wg")
            if not wggo_bin and os.path.exists(os.path.join(prefix, "wireguard-go")):
                wggo_bin = os.path.join(prefix, "wireguard-go")
            if not wq_bin and os.path.exists(os.path.join(prefix, "wg-quick")):
                wq_bin = os.path.join(prefix, "wg-quick")
        return {
            "wg": wg_bin or shutil.which("wg"),
            "wireguard_go": wggo_bin or shutil.which("wireguard-go"),
            "wg_quick": wq_bin or shutil.which("wg-quick"),
            "bundled": any(os.path.isfile(os.path.join(vd, "wg")) and os.path.isfile(os.path.join(vd, "wireguard-go")) for vd in _vendor_dirs("macos")),
        }

    wg_bin = None
    wggo_bin = None
    for vd in _vendor_dirs("linux"):
        p1 = os.path.join(vd, "wg")
        p2 = os.path.join(vd, "wireguard-go")
        if os.path.isfile(p1):
            try:
                os.chmod(p1, 0o755)
            except Exception:
                pass
            wg_bin = p1
        if os.path.isfile(p2):
            try:
                os.chmod(p2, 0o755)
            except Exception:
                pass
            wggo_bin = p2
    return {
        "wg": wg_bin or shutil.which("wg"),
        "wireguard_go": wggo_bin or shutil.which("wireguard-go"),
        "wg_quick": shutil.which("wg-quick"),
        "bundled": any(os.path.isfile(os.path.join(vd, "wg")) for vd in _vendor_dirs("linux")),
    }


def _is_windows_admin():
    if sys.platform != "win32":
        return os.geteuid() == 0
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run_elevated_win(exe_path, args, timeout_sec=20):
    """Run bundled WireGuard service command elevated via UAC if needed."""
    if _is_windows_admin():
        r = subprocess.run([exe_path] + args, capture_output=True, text=True, timeout=timeout_sec)
        return r.returncode == 0, (r.stdout + r.stderr).strip()

    arg_str = ", ".join("'" + a.replace("'", "''") + "'" for a in args)
    ps_cmd = (
        f"$p = Start-Process -FilePath '{exe_path}' -ArgumentList @({arg_str}) "
        f"-Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode"
    )
    r = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, timeout=timeout_sec + 15)
    return r.returncode == 0, (r.stderr or r.stdout or f"exit={r.returncode}").strip()


def _run_elevated_unix_shell(shell_script, timeout_sec=25):
    cmd = ["/bin/sh", "-c", shell_script]
    if os.geteuid() == 0:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
        return r.returncode == 0, (r.stdout + r.stderr).strip()
    if sys.platform == "darwin":
        esc = shell_script.replace("\\", "\\\\").replace('"', '\\"')
        osa = f'do shell script "{esc}" with administrator privileges'
        r = subprocess.run(["osascript", "-e", osa], capture_output=True, text=True, timeout=timeout_sec + 25)
        return r.returncode == 0, (r.stdout + r.stderr).strip()
    if shutil.which("sudo"):
        r_nopw = subprocess.run(["sudo", "-n"] + cmd, capture_output=True, text=True, timeout=timeout_sec)
        if r_nopw.returncode == 0:
            return True, r_nopw.stdout.strip()
    if shutil.which("pkexec"):
        r_pk = subprocess.run(["pkexec"] + cmd, capture_output=True, text=True, timeout=timeout_sec + 25)
        return r_pk.returncode == 0, (r_pk.stdout + r_pk.stderr).strip()
    r = subprocess.run(["sudo"] + cmd, capture_output=True, text=True, timeout=timeout_sec + 25)
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def build_wg_config_text(vpn_cfg, private_key, strip_address=False):
    """Build deterministic WireGuard config text (with or without Address line for wg setconf)."""
    allowed = vpn_cfg.get("allowed_ips")
    if isinstance(allowed, list):
        allowed_str = ", ".join(str(x).strip() for x in allowed if str(x).strip())
    else:
        allowed_str = str(allowed or "").strip()
    lines = ["[Interface]", f"PrivateKey = {private_key}"]
    if not strip_address:
        lines.append(f"Address = {vpn_cfg['desktop_wg_ip']}/32")
    lines.extend([
        "",
        "[Peer]",
        f"PublicKey = {vpn_cfg['server_public_key']}",
        f"Endpoint = {vpn_cfg['endpoint']}",
        f"AllowedIPs = {allowed_str}",
        f"PersistentKeepalive = {int(vpn_cfg.get('persistent_keepalive', 25))}",
    ])
    return "\n".join(lines) + "\n"


def _sanitize_cidrs(allowed):
    items = allowed if isinstance(allowed, list) else str(allowed or "").split(",")
    out = []
    for raw in items:
        c = str(raw).strip()
        if re.match(r"^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$", c):
            out.append(c if "/" in c else f"{c}/32")
    return out


class VpnManager:
    def __init__(self):
        self._lock = threading.RLock()
        self._active = None
        self._conf_path = os.path.join(_app_state_dir(), f"{TUNNEL_NAME}.conf")
        self._raw_conf_path = os.path.join(_app_state_dir(), f"{TUNNEL_NAME}_raw.conf")
        self._pending_privkey = None
        self._pending_pubkey = None
        self._unix_iface = None

    def prepare_keypair(self):
        with self._lock:
            priv, pub = generate_wg_keypair()
            self._pending_privkey = priv
            self._pending_pubkey = pub
            return pub

    def check_prerequisites(self):
        bins = _find_wireguard_binaries()
        if sys.platform == "win32":
            ready = bool(bins.get("wireguard"))
        elif sys.platform == "darwin":
            ready = bool(bins.get("wg_quick")) or bool(bins.get("wg") and bins.get("wireguard_go"))
        else:
            ready = bool(bins.get("wg_quick")) or bool(bins.get("wg"))
        return {
            "platform": sys.platform,
            "ready": ready,
            "bundled": bool(bins.get("bundled")),
            "binaries": bins,
        }

    def connect(self, vpn_cfg):
        with self._lock:
            prereq = self.check_prerequisites()
            if not prereq["ready"]:
                return {"ok": False, "error": "Bundled WireGuard engine missing from build package.", "prerequisites": prereq}

            priv = vpn_cfg.get("private_key") or self._pending_privkey
            if not priv:
                return {"ok": False, "error": "Missing ephemeral WireGuard private key"}

            if self._active:
                self.disconnect()

            conf_txt = build_wg_config_text(vpn_cfg, priv, strip_address=False)
            with open(self._conf_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(conf_txt)
            raw_txt = build_wg_config_text(vpn_cfg, priv, strip_address=True)
            with open(self._raw_conf_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(raw_txt)
            if sys.platform != "win32":
                for p in (self._conf_path, self._raw_conf_path):
                    try:
                        os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
                    except Exception:
                        pass

            bins = prereq["binaries"]
            cidrs = _sanitize_cidrs(vpn_cfg.get("allowed_ips"))
            desk_ip = vpn_cfg["desktop_wg_ip"]

            if sys.platform == "win32":
                svc_name = f"WireGuardTunnel${TUNNEL_NAME}"
                _run_elevated_win(bins["wireguard"], ["/uninstalltunnelservice", TUNNEL_NAME], timeout_sec=15)
                time.sleep(0.4)
                ok, err = _run_elevated_win(bins["wireguard"], ["/installtunnelservice", self._conf_path], timeout_sec=20)
                if not ok:
                    return {"ok": False, "error": f"Windows WireGuard tunnel failed: {err}"}
                started = False
                for _ in range(18):
                    sc = subprocess.run(["sc", "query", svc_name], capture_output=True, text=True, timeout=4)
                    if "RUNNING" in (sc.stdout or ""):
                        started = True
                        break
                    time.sleep(0.3)
                if not started:
                    return {"ok": False, "error": f"Windows WireGuard service '{svc_name}' failed to reach RUNNING state"}

            elif sys.platform == "darwin":
                if bins.get("wg") and bins.get("wireguard_go"):
                    iface = MACOS_IFACE
                    self._unix_iface = iface
                    routes_cmd = " && ".join(f"route -n add -net '{c}' -interface '{iface}'" for c in cidrs)
                    sh = (
                        f"rm -f /var/run/wireguard/{iface}.sock; "
                        f"'{bins['wireguard_go']}' '{iface}' && sleep 0.4 && "
                        f"'{bins['wg']}' setconf '{iface}' '{self._raw_conf_path}' && "
                        f"ifconfig '{iface}' inet '{desk_ip}' '{desk_ip}' netmask 255.255.255.255 up && "
                        f"{routes_cmd}"
                    )
                    ok, err = _run_elevated_unix_shell(sh, timeout_sec=25)
                else:
                    ok, err = _run_elevated_unix_shell(f"'{bins['wg_quick']}' down '{self._conf_path}' 2>/dev/null || true; '{bins['wg_quick']}' up '{self._conf_path}'", timeout_sec=25)
                if not ok:
                    return {"ok": False, "error": f"macOS WireGuard up failed: {err}"}

            else:
                if bins.get("wg"):
                    iface = LINUX_IFACE
                    self._unix_iface = iface
                    wggo = bins.get("wireguard_go") or ""
                    create_if = (
                        f"(ip link add dev {iface} type wireguard 2>/dev/null || "
                        + (f"('{wggo}' {iface} && sleep 0.4))" if wggo else "false)")
                    )
                    routes_cmd = " && ".join(f"ip route replace '{c}' dev {iface}" for c in cidrs)
                    sh = (
                        f"ip link delete dev {iface} 2>/dev/null || true; "
                        f"{create_if} && "
                        f"'{bins['wg']}' setconf {iface} '{self._raw_conf_path}' && "
                        f"ip addr add '{desk_ip}/32' dev {iface} && "
                        f"ip link set up dev {iface} && "
                        f"{routes_cmd}"
                    )
                    ok, err = _run_elevated_unix_shell(sh, timeout_sec=25)
                else:
                    ok, err = _run_elevated_unix_shell(f"'{bins['wg_quick']}' down '{self._conf_path}' 2>/dev/null || true; '{bins['wg_quick']}' up '{self._conf_path}'", timeout_sec=25)
                if not ok:
                    return {"ok": False, "error": f"Linux WireGuard up failed: {err}"}

            self._active = {
                "client_id": vpn_cfg.get("client_id"),
                "client_name": vpn_cfg.get("client_name"),
                "mode": vpn_cfg.get("mode", "full_l3"),
                "desktop_wg_ip": desk_ip,
                "gateway_wg_ip": vpn_cfg.get("gateway_wg_ip"),
                "virtual_subnet": vpn_cfg.get("virtual_subnet"),
                "lan_subnet": vpn_cfg.get("lan_subnet"),
                "relay_port": int(vpn_cfg.get("relay_port") or 39990),
                "auth_key": vpn_cfg.get("auth_key", ""),
                "device_map": vpn_cfg.get("device_map") or [],
                "connected_at": int(time.time()),
            }
            return {"ok": True, "session": dict(self._active)}

    def disconnect(self):
        with self._lock:
            bins = _find_wireguard_binaries()
            ok = True
            err = ""
            if sys.platform == "win32" and bins.get("wireguard"):
                sc = subprocess.run(["sc", "query", f"WireGuardTunnel${TUNNEL_NAME}"], capture_output=True, text=True, timeout=4)
                if sc.returncode == 0:
                    ok, err = _run_elevated_win(bins["wireguard"], ["/uninstalltunnelservice", TUNNEL_NAME], timeout_sec=15)
            elif sys.platform == "darwin":
                if self._unix_iface == MACOS_IFACE:
                    ok, err = _run_elevated_unix_shell(
                        f"ifconfig {MACOS_IFACE} down 2>/dev/null || true; rm -f /var/run/wireguard/{MACOS_IFACE}.sock /var/run/wireguard/{MACOS_IFACE}.name 2>/dev/null || true",
                        timeout_sec=15,
                    )
                elif bins.get("wg_quick") and os.path.exists(self._conf_path):
                    ok, err = _run_elevated_unix_shell(f"'{bins['wg_quick']}' down '{self._conf_path}'", timeout_sec=15)
            elif sys.platform != "win32":
                if self._unix_iface == LINUX_IFACE:
                    ok, err = _run_elevated_unix_shell(f"ip link delete dev {LINUX_IFACE} 2>/dev/null || true", timeout_sec=15)
                elif bins.get("wg_quick") and os.path.exists(self._conf_path):
                    ok, err = _run_elevated_unix_shell(f"'{bins['wg_quick']}' down '{self._conf_path}'", timeout_sec=15)

            for p in (self._conf_path, self._raw_conf_path):
                if os.path.exists(p):
                    try:
                        os.remove(p)
                    except Exception:
                        pass

            prev = self._active
            self._active = None
            self._unix_iface = None
            return {"ok": ok, "disconnected": prev, "error": err}

    def get_status(self):
        with self._lock:
            return {
                "connected": bool(self._active),
                "session": dict(self._active) if self._active else None,
                "prerequisites": self.check_prerequisites(),
            }
