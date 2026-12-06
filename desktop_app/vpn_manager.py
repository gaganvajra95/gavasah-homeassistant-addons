"""Cross-platform WireGuard tunnel manager for Gavasah Desktop (Windows, macOS, Linux)."""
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


def _find_wireguard_binaries():
    if sys.platform == "win32":
        wg_exe = shutil.which("wireguard.exe") or r"C:\Program Files\WireGuard\wireguard.exe"
        wg_cli = shutil.which("wg.exe") or r"C:\Program Files\WireGuard\wg.exe"
        return {
            "wireguard": wg_exe if os.path.exists(wg_exe) else None,
            "wg": wg_cli if os.path.exists(wg_cli) else None,
        }
    if sys.platform == "darwin":
        for prefix in ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"):
            wq = os.path.join(prefix, "wg-quick")
            wc = os.path.join(prefix, "wg")
            if os.path.exists(wq):
                return {"wg_quick": wq, "wg": wc if os.path.exists(wc) else shutil.which("wg")}
        return {"wg_quick": shutil.which("wg-quick"), "wg": shutil.which("wg")}
    return {"wg_quick": shutil.which("wg-quick"), "wg": shutil.which("wg")}


def _is_windows_admin():
    if sys.platform != "win32":
        return os.geteuid() == 0
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run_elevated_win(exe_path, args, timeout_sec=20):
    """Run WireGuard service command elevated via UAC if needed."""
    if _is_windows_admin():
        r = subprocess.run([exe_path] + args, capture_output=True, text=True, timeout=timeout_sec)
        return r.returncode == 0, (r.stdout + r.stderr).strip()

    # PowerShell Start-Process -Verb RunAs -Wait preserves exit code cleanly
    arg_str = ", ".join("'" + a.replace("'", "''") + "'" for a in args)
    ps_cmd = (
        f"$p = Start-Process -FilePath '{exe_path}' -ArgumentList @({arg_str}) "
        f"-Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode"
    )
    r = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, timeout=timeout_sec + 15)
    return r.returncode == 0, (r.stderr or r.stdout or f"exit={r.returncode}").strip()


def _run_elevated_unix(cmd_list, timeout_sec=25):
    if os.geteuid() == 0:
        r = subprocess.run(cmd_list, capture_output=True, text=True, timeout=timeout_sec)
        return r.returncode == 0, (r.stdout + r.stderr).strip()
    if sys.platform == "darwin":
        joined = " ".join("'" + c.replace("'", "'\\''") + "'" for c in cmd_list)
        osa = f'do shell script "{joined.replace(chr(34), chr(92) + chr(34))}" with administrator privileges'
        r = subprocess.run(["osascript", "-e", osa], capture_output=True, text=True, timeout=timeout_sec + 20)
        return r.returncode == 0, (r.stdout + r.stderr).strip()
    if shutil.which("sudo"):
        r_nopw = subprocess.run(["sudo", "-n"] + cmd_list, capture_output=True, text=True, timeout=timeout_sec)
        if r_nopw.returncode == 0:
            return True, r_nopw.stdout.strip()
    if shutil.which("pkexec"):
        r_pk = subprocess.run(["pkexec"] + cmd_list, capture_output=True, text=True, timeout=timeout_sec + 20)
        return r_pk.returncode == 0, (r_pk.stdout + r_pk.stderr).strip()
    r = subprocess.run(["sudo"] + cmd_list, capture_output=True, text=True, timeout=timeout_sec + 20)
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def build_wg_config_text(vpn_cfg, private_key):
    """Build deterministic INI config for WireGuard from hub /api/desktop/vpn/connect response."""
    allowed = vpn_cfg.get("allowed_ips")
    if isinstance(allowed, list):
        allowed_str = ", ".join(str(x).strip() for x in allowed if str(x).strip())
    else:
        allowed_str = str(allowed or "").strip()
    lines = [
        "[Interface]",
        f"PrivateKey = {private_key}",
        f"Address = {vpn_cfg['desktop_wg_ip']}/32",
        "",
        "[Peer]",
        f"PublicKey = {vpn_cfg['server_public_key']}",
        f"Endpoint = {vpn_cfg['endpoint']}",
        f"AllowedIPs = {allowed_str}",
        f"PersistentKeepalive = {int(vpn_cfg.get('persistent_keepalive', 25))}",
    ]
    return "\n".join(lines) + "\n"


class VpnManager:
    def __init__(self):
        self._lock = threading.RLock()
        self._active = None
        self._conf_path = os.path.join(_app_state_dir(), f"{TUNNEL_NAME}.conf")
        self._pending_privkey = None
        self._pending_pubkey = None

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
            hint = "Install official WireGuard for Windows (winget install WireGuard.WireGuard)" if not ready else ""
            can_auto_install = bool(shutil.which("winget"))
        elif sys.platform == "darwin":
            ready = bool(bins.get("wg_quick"))
            hint = "Install wireguard-tools via Homebrew (brew install wireguard-tools)" if not ready else ""
            can_auto_install = bool(shutil.which("brew"))
        else:
            ready = bool(bins.get("wg_quick"))
            hint = "Install wireguard-tools (sudo apt install wireguard-tools)" if not ready else ""
            can_auto_install = False
        return {
            "platform": sys.platform,
            "ready": ready,
            "binaries": bins,
            "install_hint": hint,
            "can_auto_install": can_auto_install,
        }

    def install_wireguard(self):
        if sys.platform == "win32" and shutil.which("winget"):
            r = subprocess.run(
                ["winget", "install", "--id", "WireGuard.WireGuard", "-e", "--accept-source-agreements", "--accept-package-agreements"],
                capture_output=True, text=True, timeout=180,
            )
            return {"ok": r.returncode == 0, "output": (r.stdout + r.stderr)[-600:]}
        if sys.platform == "darwin" and shutil.which("brew"):
            r = subprocess.run(["brew", "install", "wireguard-tools"], capture_output=True, text=True, timeout=180)
            return {"ok": r.returncode == 0, "output": (r.stdout + r.stderr)[-600:]}
        return {"ok": False, "output": self.check_prerequisites()["install_hint"]}

    def connect(self, vpn_cfg):
        with self._lock:
            prereq = self.check_prerequisites()
            if not prereq["ready"]:
                return {"ok": False, "needs_install": True, "error": prereq["install_hint"], "prerequisites": prereq}

            priv = vpn_cfg.get("private_key") or self._pending_privkey
            if not priv:
                return {"ok": False, "error": "Missing ephemeral WireGuard private key"}

            # Ensure previous tunnel is torn down cleanly first
            if self._active:
                self.disconnect()

            conf_txt = build_wg_config_text(vpn_cfg, priv)
            with open(self._conf_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(conf_txt)
            try:
                if sys.platform != "win32":
                    os.chmod(self._conf_path, stat.S_IRUSR | stat.S_IWUSR)
            except Exception:
                pass

            bins = prereq["binaries"]
            if sys.platform == "win32":
                # Clean any stale tunnel service of same name first
                svc_name = f"WireGuardTunnel${TUNNEL_NAME}"
                _run_elevated_win(bins["wireguard"], ["/uninstalltunnelservice", TUNNEL_NAME], timeout_sec=15)
                time.sleep(0.5)
                ok, err = _run_elevated_win(bins["wireguard"], ["/installtunnelservice", self._conf_path], timeout_sec=20)
                if not ok:
                    return {"ok": False, "error": f"Windows WireGuard tunnel install failed: {err}"}
                # Verify service actually enters RUNNING state
                started = False
                for _ in range(16):
                    sc = subprocess.run(["sc", "query", svc_name], capture_output=True, text=True, timeout=4)
                    if "RUNNING" in (sc.stdout or ""):
                        started = True
                        break
                    time.sleep(0.3)
                if not started:
                    return {"ok": False, "error": f"Windows WireGuard service '{svc_name}' failed to enter RUNNING state"}
            else:
                wq = bins["wg_quick"]
                _run_elevated_unix([wq, "down", self._conf_path], timeout_sec=12)
                ok, err = _run_elevated_unix([wq, "up", self._conf_path], timeout_sec=25)
                if not ok:
                    return {"ok": False, "error": f"WireGuard up failed: {err}"}

            self._active = {
                "client_id": vpn_cfg.get("client_id"),
                "client_name": vpn_cfg.get("client_name"),
                "mode": vpn_cfg.get("mode", "full_l3"),
                "desktop_wg_ip": vpn_cfg.get("desktop_wg_ip"),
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
            elif sys.platform != "win32" and bins.get("wg_quick") and os.path.exists(self._conf_path):
                ok, err = _run_elevated_unix([bins["wg_quick"], "down", self._conf_path], timeout_sec=15)

            if os.path.exists(self._conf_path):
                try:
                    os.remove(self._conf_path)
                except Exception:
                    pass

            prev = self._active
            self._active = None
            return {"ok": ok, "disconnected": prev, "error": err}

    def get_status(self):
        with self._lock:
            return {
                "connected": bool(self._active),
                "session": dict(self._active) if self._active else None,
                "prerequisites": self.check_prerequisites(),
            }
