import base64
import importlib.util
import io
import json
import os
import py_compile
import sqlite3
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DESK_DIR = os.path.join(ROOT, "desktop_app")
DS_PATH = os.path.join(ROOT, "hub_server", "dealer_server.py")
RELAY_GW_PATH = os.path.join(ROOT, "gavasah-cloud-agent", "rootfs", "usr", "bin", "lan_relay.py")

if DESK_DIR not in sys.path:
    sys.path.insert(0, DESK_DIR)

import lan_bridge
import multicast_relay
import vpn_manager


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class DesktopRemoteLanTests(unittest.TestCase):
    def test_01_compile_desktop_and_agent_modules(self):
        for p in (
            os.path.join(DESK_DIR, "app.py"),
            os.path.join(DESK_DIR, "vpn_manager.py"),
            os.path.join(DESK_DIR, "multicast_relay.py"),
            os.path.join(DESK_DIR, "lan_bridge.py"),
            os.path.join(DESK_DIR, "build.py"),
            RELAY_GW_PATH,
        ):
            py_compile.compile(p, doraise=True)

    def test_02_wg_keygen_config_and_prereq_guard(self):
        mgr = vpn_manager.VpnManager()
        pub = mgr.prepare_keypair()
        self.assertEqual(len(base64.b64decode(pub)), 32)

        conf = vpn_manager.build_wg_config_text(
            {
                "desktop_wg_ip": "10.42.250.2",
                "server_public_key": "SpiDqVVfDrzrIlfmuDbffXVwQcWC2bb4J5TopI1q6Wk=",
                "endpoint": "dealer.gavasah.com:51820",
                "allowed_ips": ["10.42.0.1/32", "10.42.0.2/32", "10.99.1.0/24"],
                "persistent_keepalive": 25,
            },
            mgr._pending_privkey,
        )
        self.assertIn("Address = 10.42.250.2/32", conf)
        self.assertIn("AllowedIPs = 10.42.0.1/32, 10.42.0.2/32, 10.99.1.0/24", conf)
        raw_conf = vpn_manager.build_wg_config_text(
            {
                "desktop_wg_ip": "10.42.250.2",
                "server_public_key": "SpiDqVVfDrzrIlfmuDbffXVwQcWC2bb4J5TopI1q6Wk=",
                "endpoint": "dealer.gavasah.com:51820",
                "allowed_ips": ["10.42.0.1/32", "10.99.1.0/24"],
            },
            mgr._pending_privkey,
            strip_address=True,
        )
        self.assertNotIn("Address =", raw_conf)
        self.assertEqual(vpn_manager._sanitize_cidrs(["10.42.0.1", "10.99.1.0/24", "bad;rm"]), ["10.42.0.1/32", "10.99.1.0/24"])

        with patch.object(vpn_manager, "_find_wireguard_binaries", return_value={"wireguard": None, "wg_quick": None, "wg": None, "bundled": False}):
            res = mgr.connect({"desktop_wg_ip": "10.42.250.2", "server_public_key": "x", "endpoint": "e:1", "allowed_ips": []})
            self.assertFalse(res["ok"])
            self.assertIn("Bundled WireGuard", res["error"])

        with open(DS_PATH, "r", encoding="utf-8") as f:
            ds_src = f.read()
        self.assertIn("All-in-One Package:", ds_src)
        self.assertNotIn("brew install wireguard-tools", ds_src)
        self.assertNotIn("installDesktopWireGuard", ds_src)

        if os.name == "nt":
            pre_real = mgr.check_prerequisites()
            if os.path.isfile(os.path.join(DESK_DIR, "vendor", "win64", "wireguard.exe")):
                self.assertTrue(pre_real["ready"])
                self.assertTrue(pre_real["bundled"])

    def test_03_knx_search_response_ip_rewrite(self):
        # KNXnet/IP SEARCH_RESPONSE (0x0202) carrying HPAI control endpoint 192.168.6.30:3671
        pkt = bytes([0x06, 0x10, 0x02, 0x02, 0x00, 0x0E, 0x08, 0x01, 192, 168, 6, 30, 0x0E, 0x57])
        rewritten = multicast_relay.rewrite_knx_search_response_ip(pkt, "192.168.6", "10.99.1")
        self.assertEqual(list(rewritten[8:12]), [10, 99, 1, 30])

        # Non-SEARCH_RESPONSE packet stays unmodified
        other = bytes([0x06, 0x10, 0x02, 0x01, 0x00, 0x0E, 0x08, 0x01, 192, 168, 6, 30, 0x0E, 0x57])
        self.assertEqual(multicast_relay.rewrite_knx_search_response_ip(other, "192.168.6", "10.99.1"), other)

    def test_04_embedded_lan_bridge_origin_policy(self):
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        free_port = s.getsockname()[1]
        s.close()

        srv = lan_bridge.start_embedded_bridge_server(port=free_port)
        self.assertIsNotNone(srv)
        try:
            req_ok = urllib.request.Request(f"http://127.0.0.1:{free_port}/health", headers={"Origin": "https://dealer.gavasah.com"})
            with urllib.request.urlopen(req_ok, timeout=2) as r:
                d = json.loads(r.read().decode())
                self.assertTrue(d["ok"])
                self.assertEqual(r.headers.get("Access-Control-Allow-Origin"), "https://dealer.gavasah.com")
                self.assertEqual(r.headers.get("Access-Control-Allow-Private-Network"), "true")

            req_bad = urllib.request.Request(
                f"http://127.0.0.1:{free_port}/initiate",
                data=b"{}",
                headers={"Origin": "https://evil.example.com", "Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req_bad, timeout=2)
            self.assertEqual(ctx.exception.code, 403)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_05_hub_vpn_broker_rbac_and_nat_modes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            old_env = {k: os.environ.get(k) for k in ("BASE_DIR", "DB_FILE", "STATE_FILE", "AUTH_FILE", "LOGS_DIR", "MOCK_WG", "MOCK_NAT", "GAVASAH_INIT_OWNER_PASS")}
            os.environ["BASE_DIR"] = tmpdir
            os.environ["DB_FILE"] = os.path.join(tmpdir, "vpn_test.db")
            os.environ["STATE_FILE"] = os.path.join(tmpdir, "no_state.json")
            os.environ["AUTH_FILE"] = os.path.join(tmpdir, "no_auth.json")
            os.environ["LOGS_DIR"] = os.path.join(tmpdir, "logs")
            os.environ["MOCK_WG"] = "1"
            os.environ["MOCK_NAT"] = "1"
            os.environ["GAVASAH_INIT_OWNER_PASS"] = "test-owner-pw"
            try:
                ds = load_module("dealer_server_vpn_test", DS_PATH)
                db = sqlite3.connect(os.environ["DB_FILE"])
                db.execute(
                    """INSERT INTO clients (
                        client_id, name, dealer_id, dealer_name, integrator_id, integrator_name,
                        domain, auth_secret, dashboard_port, ssh_port, wg_ip, wg_pubkey, wg_privkey,
                        knx_ip, knx_port, last_heartbeat, status, remote_enabled, system_json, network_json, vpn_slot
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        "site-a", "Site A", "dealer_1", "Dealer 1", "int_1", "Tech 1",
                        "site-a.gavasah.com", "secA", 10001, 22001, "10.42.0.2", "PUBA" + "=" * 40, "PRIVA" + "=" * 39,
                        "192.168.6.30", 3671, 1796518000, "online", 1,
                        json.dumps({"auto_ip_status": {"devices": [{"title": "Apple TV", "live_ip": "192.168.6.10", "status": "online"}]}}),
                        json.dumps({"local_ipv4": "192.168.6.50"}), 1,
                    ),
                )
                db.execute(
                    """INSERT INTO clients (
                        client_id, name, dealer_id, dealer_name, integrator_id, integrator_name,
                        domain, auth_secret, dashboard_port, ssh_port, wg_ip, wg_pubkey, wg_privkey,
                        knx_ip, knx_port, last_heartbeat, status, remote_enabled, system_json, network_json, vpn_slot
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        "site-b", "Site B", "dealer_2", "Dealer 2", "int_2", "Tech 2",
                        "site-b.gavasah.com", "secB", 10002, 22002, "10.42.0.3", "PUBB" + "=" * 40, "PRIVB" + "=" * 39,
                        None, None, 1796518000, "online", 1,
                        "{}", json.dumps({"local_ipv4": "192.168.6.60"}), 2,
                    ),
                )
                db.commit()
                db.close()

                def _call(method, path, user_obj, body_obj=None, token="tok_default"):
                    h = ds.DealerPortalHandler.__new__(ds.DealerPortalHandler)
                    h.path = path
                    raw = json.dumps(body_obj).encode("utf-8") if body_obj is not None else b""
                    h.rfile = io.BytesIO(raw)
                    h.headers = {"Content-Length": str(len(raw)), "Authorization": f"Bearer {token}"}
                    sent = {}
                    h.get_authenticated_user = lambda: user_obj
                    h.send_json = lambda code, obj, extra_headers=None: sent.update({"code": code, "body": obj})
                    if method == "GET":
                        h.do_GET()
                    else:
                        h.do_POST()
                    return sent

                tech1 = {"id": "int_1", "role": "integrator", "name": "Tech 1"}
                tech2 = {"id": "int_2", "role": "integrator", "name": "Tech 2"}
                mfg = {"id": "owner_master", "role": "manufacturer", "name": "Owner"}

                # RBAC: Tech 1 sees ONLY site-a; Manufacturer sees both
                r1 = _call("GET", "/api/desktop/vpn/clients", tech1)
                self.assertEqual([c["client_id"] for c in r1["body"]["clients"]], ["site-a"])
                rm = _call("GET", "/api/desktop/vpn/clients", mfg)
                self.assertEqual({c["client_id"] for c in rm["body"]["clients"]}, {"site-a", "site-b"})

                # RBAC block: Tech 1 cannot connect to site-b
                r_forbid = _call("POST", "/api/desktop/vpn/connect", tech1, {"client_id": "site-b", "mode": "full_l3", "client_pubkey": "K" * 44}, token="tok_t1")
                self.assertEqual(r_forbid["code"], 403)

                # Default full_l3 connects cleanly with 10.99.1.0/24 and mapped device IPs
                rc = _call("POST", "/api/desktop/vpn/connect", tech1, {"client_id": "site-a", "mode": "full_l3", "client_pubkey": "K" * 44}, token="tok_t1")
                self.assertEqual(rc["code"], 200)
                self.assertEqual(rc["body"]["mode"], "full_l3")
                self.assertEqual(rc["body"]["virtual_subnet"], "10.99.1.0/24")
                self.assertIn("10.99.1.0/24", rc["body"]["allowed_ips"])
                dmap = {d["real_ip"]: d["virtual_ip"] for d in rc["body"]["device_map"]}
                self.assertEqual(dmap["192.168.6.30"], "10.99.1.30")
                self.assertEqual(dmap["192.168.6.10"], "10.99.1.10")

                # Switch Tech 1 to Direct LAN on site-a, verify Tech 2 cannot collide on same 192.168.6.0/24 for site-b
                rd1 = _call("POST", "/api/desktop/vpn/connect", tech1, {"client_id": "site-a", "mode": "direct_lan", "client_pubkey": "K" * 44}, token="tok_t1")
                self.assertEqual(rd1["code"], 200)
                rd2 = _call("POST", "/api/desktop/vpn/connect", tech2, {"client_id": "site-b", "mode": "direct_lan", "client_pubkey": "M" * 44}, token="tok_t2")
                self.assertEqual(rd2["code"], 409)

                # Tech 2 uses nat_1to1 (10.99.2.0/24) simultaneously with zero conflict
                rn2 = _call("POST", "/api/desktop/vpn/connect", tech2, {"client_id": "site-b", "mode": "nat_1to1", "client_pubkey": "M" * 44}, token="tok_t2")
                self.assertEqual(rn2["code"], 200)
                self.assertEqual(rn2["body"]["virtual_subnet"], "10.99.2.0/24")

                # Disconnect cleans up
                r_disc = _call("POST", "/api/desktop/vpn/disconnect", tech1, token="tok_t1")
                self.assertTrue(r_disc["body"]["disconnected"])

                # Desktop download releases & file streaming (available to all authenticated roles, 401 when unauth)
                import tarfile
                import zipfile
                sys.path.insert(0, DESK_DIR)
                import build as build_mod
                dl_dir = os.path.join(tmpdir, "downloads")
                os.makedirs(dl_dir, exist_ok=True)
                ds.DOWNLOADS_DIR = dl_dir
                mac_z, lin_t = build_mod.build_portable_bundles(dl_dir)
                with zipfile.ZipFile(mac_z) as zf:
                    names = set(zf.namelist())
                    self.assertIn("GavasahCommandCenter/Gavasah Desktop.command", names)
                    self.assertEqual((zf.getinfo("GavasahCommandCenter/Gavasah Desktop.command").external_attr >> 16) & 0o777, 0o755)
                with tarfile.open(lin_t) as tf:
                    ti = tf.getmember("GavasahCommandCenter/run-gavasah-desktop.sh")
                    self.assertEqual(ti.mode & 0o777, 0o755)
                with open(os.path.join(dl_dir, "GavasahCommandCenter.exe"), "wb") as wf:
                    wf.write(b"MZ_TEST_EXE_BYTES")

                r_unauth = _call("GET", "/api/desktop/releases", None)
                self.assertEqual(r_unauth["code"], 401)
                r_rel = _call("GET", "/api/desktop/releases", tech1)
                self.assertEqual(r_rel["code"], 200)
                self.assertTrue(r_rel["body"]["releases"]["windows"]["available"])
                self.assertTrue(r_rel["body"]["releases"]["macos"]["available"])
                self.assertTrue(r_rel["body"]["releases"]["linux"]["available"])

                # Verify raw binary stream for integrator role via real do_GET
                h_dl = ds.DealerPortalHandler.__new__(ds.DealerPortalHandler)
                h_dl.path = "/api/desktop/download?os=windows"
                h_dl.headers = {}
                h_dl.get_authenticated_user = lambda: tech1
                h_dl.send_response = lambda c: setattr(h_dl, "_status", c)
                h_dl._hdrs = {}
                h_dl.send_header = lambda k, v: h_dl._hdrs.update({k: v})
                h_dl.end_headers = lambda: None
                h_dl.wfile = io.BytesIO()
                h_dl.do_GET()
                self.assertEqual(h_dl._status, 200)
                self.assertEqual(h_dl.wfile.getvalue(), b"MZ_TEST_EXE_BYTES")
                self.assertIn("GavasahCommandCenter.exe", h_dl._hdrs.get("Content-Disposition", ""))
            finally:
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_06_windows_publisher_version_info_and_signing_hook(self):
        build_mod = load_module("desktop_build_v", os.path.join(DESK_DIR, "build.py"))
        with tempfile.TemporaryDirectory() as td:
            vf = build_mod.write_win_version_file(os.path.join(td, "ver.txt"))
            with open(vf, "r", encoding="utf-8") as f:
                txt = f.read()
            self.assertIn("GAVASAH Soft Tech Private Limited", txt)
            self.assertIn("Gavasah Command Center", txt)
            self.assertIn("GavasahCommandCenter.exe", txt)
            if os.name == "nt":
                from PyInstaller.utils.win32 import versioninfo
                parsed = versioninfo.load_version_info_from_text_file(vf)
                self.assertIsNotNone(parsed)
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(build_mod.sign_windows_binary("nonexistent.exe", require=False))
            with self.assertRaises(RuntimeError):
                build_mod.sign_windows_binary("nonexistent.exe", require=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
