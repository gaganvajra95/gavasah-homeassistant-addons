"""Gavasah Desktop Command Center (Windows, macOS, Linux) — Unified Portal + Remote LAN Tunnel."""
import os
import sys
import threading

import webview

# Support running as both module (`py -m desktop_app.app`) and PyInstaller frozen executable
BASE_PATH = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
if BASE_PATH not in sys.path:
    sys.path.insert(0, BASE_PATH)

from lan_bridge import start_embedded_bridge_server
from multicast_relay import MulticastLanRelay
from vpn_manager import VpnManager

DEFAULT_PORTAL_URL = os.environ.get("GAVASAH_PORTAL_URL", "https://dealer.gavasah.com/")


class DesktopApi:
    """JS-to-Python bridge exposed as window.pywebview.api inside Gavasah Desktop."""

    def __init__(self, bridge_port=8765):
        self.vpn = VpnManager()
        self.relay = MulticastLanRelay()
        self.bridge_port = bridge_port

    def get_app_info(self):
        return {
            "app": "GavasahDesktop",
            "version": "1.0.0",
            "platform": sys.platform,
            "bridge_port": self.bridge_port,
        }

    def prepare_keypair(self):
        return {"ok": True, "public_key": self.vpn.prepare_keypair()}

    def check_vpn_prerequisites(self):
        return self.vpn.check_prerequisites()

    def install_wireguard(self):
        return self.vpn.install_wireguard()

    def connect_vpn(self, vpn_cfg):
        res = self.vpn.connect(vpn_cfg)
        if not res.get("ok"):
            return res
        mode = str(vpn_cfg.get("mode") or "full_l3")
        relay_info = None
        if mode == "full_l3":
            relay_info = self.relay.start(
                gateway_wg_ip=vpn_cfg.get("gateway_wg_ip"),
                relay_port=int(vpn_cfg.get("relay_port") or 39990),
                auth_key=vpn_cfg.get("auth_key", ""),
                real_lan_subnet=vpn_cfg.get("lan_subnet", ""),
                virtual_subnet=vpn_cfg.get("virtual_subnet", ""),
            )
        else:
            self.relay.stop()
        res["relay"] = relay_info
        return res

    def disconnect_vpn(self):
        self.relay.stop()
        return self.vpn.disconnect()

    def get_vpn_status(self):
        st = self.vpn.get_status()
        st["app_info"] = self.get_app_info()
        return st

    def shutdown(self):
        try:
            self.relay.stop()
        except Exception:
            pass
        try:
            self.vpn.disconnect()
        except Exception:
            pass


def main():
    api = DesktopApi(bridge_port=8765)
    bridge_srv = start_embedded_bridge_server(8765)

    win = webview.create_window(
        "Gavasah Cloud Command Center",
        DEFAULT_PORTAL_URL,
        js_api=api,
        width=1420,
        height=880,
        min_size=(1024, 680),
        background_color="#050810",
    )

    def _on_closing():
        try:
            api.shutdown()
        except Exception:
            pass
        if bridge_srv:
            try:
                bridge_srv.shutdown()
            except Exception:
                pass

    win.events.closing += _on_closing
    webview.start(user_agent="Mozilla/5.0 GavasahDesktop/1.0")


if __name__ == "__main__":
    main()
