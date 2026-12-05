#!/usr/bin/env python3
"""
GAVASAH Cloud Agent - Auto IP Address & MAC Tracking Engine.
Discovers IP-based integrations registered in Home Assistant, probes live
reachability and MAC->IP bindings on the LAN, persists per-device toggles,
and runs `auto_find_ip_using_mac_add` to update HA config entries safely.
"""
import concurrent.futures
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
import urllib.request

AUTO_IP_CONFIG_FILE = "/data/auto_ip_config.json"
AUTO_IP_STATE_FILE = "/data/auto_ip_state.json"

STORAGE_CANDIDATES = (
    "/homeassistant/.storage",
    "/config/.storage",
    "/mnt/data/supervisor/homeassistant/.storage",
)

IP_FIELD_CANDIDATES = (
    "host",
    "ip_address",
    "ip",
    "address",
    "url",
    "base_url",
    "server",
    "gateway_ip",
    "broker",
)

SKIP_DOMAINS = {
    "hassio",
    "sun",
    "zone",
    "person",
    "mobile_app",
    "met",
    "radio_browser",
    "backup",
    "analytics",
    "default_config",
    "go2rtc",
    "marketplace",
    "spook",
    "browser_mod",
    "adaptive_lighting",
    "switch_as_x",
    "utility_meter",
    "integration",
    "tuya",
    "co2signal",
    "forecast_solar",
    "duckdns",
    "voip",
    "matter",
    "zha",
    "zigbee",
    "mcp",
}

DUAL_NIC_DOMAINS = {
    "apple_tv", "samsungtv", "webostv", "lg_webos", "lg_soundbar",
    "braviatv", "androidtv", "androidtv_remote", "denonavr", "marantz",
    "onkyo", "yamaha", "yamaha_musiccast", "heos", "sonos", "bluesound",
    "roku", "kodi", "plex", "homekit_controller", "philips_js",
    "vizio", "panasonic_viera", "firetv",
}

DEFAULT_DOMAIN_PORTS = {
    "esphome": 6053,
    "onvif": 80,
    "hikvision_next": 80,
    "powertag_gateway": 502,
    "llmvision": 11434,
    "tplink_omada": 443,
    "apple_tv": 7000,
    "frigate": 5000,
    "dlna_dmr": 49152,
    "dlna_dms": 2869,
    "knx": 3671,
    "broadlink": 80,
    "wiz": 38899,
    "smlight": 80,
    "shelly": 80,
    "tasmota": 80,
    "hue": 80,
    "samsungtv": 8001,
    "webostv": 3000,
    "braviatv": 80,
    "denonavr": 8080,
    "yamaha": 80,
    "sonos": 1400,
    "androidtv_remote": 6466,
    "androidtv": 5555,
    "lutron": 23,
    "lutron_caseta": 8081,
    "coolmaster": 10102,
}

IPV4_RE = re.compile(r"(?<![0-9])((?:\d{1,3}\.){3}\d{1,3})(?![0-9])")
STRICT_MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}[:\-]?){5}[0-9a-fA-F]{2}$")

_IO_LOCK = threading.Lock()
_SCAN_LOCK = threading.Lock()
_UPDATE_LOCK = threading.Lock()
_RUNTIME = {
    "scanning": False,
    "updating": False,
    "last_scan_ts": 0,
    "last_update_ts": 0,
    "last_action": "",
    "last_error": "",
    "devices": [],
}


def normalize_mac(value):
    """Normalizes any 12-hex MAC representation to lowercase colon-separated form."""
    if not value or not isinstance(value, str):
        return ""
    s = value.strip()
    if not STRICT_MAC_RE.match(s):
        return ""
    hex_only = re.sub(r"[^0-9a-fA-F]", "", s).lower()
    if len(hex_only) != 12 or hex_only in ("000000000000", "ffffffffffff"):
        return ""
    return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))


def _is_valid_device_ipv4(ip_str):
    """Returns True for valid unicast LAN/host IPv4 addresses (rejects loopback/multicast)."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except Exception:
        return False
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local:
        return False
    return str(addr) != "255.255.255.255"


def resolve_storage_dir():
    """Returns the first existing Home Assistant .storage directory."""
    for path in STORAGE_CANDIDATES:
        if os.path.isdir(path):
            return path
    return STORAGE_CANDIDATES[0]


def _load_json(path, default):
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, type(default)):
                return data
    except Exception:
        pass
    return json.loads(json.dumps(default))


def _save_json_atomic(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def load_auto_ip_config():
    with _IO_LOCK:
        cfg = _load_json(AUTO_IP_CONFIG_FILE, {"enabled_entries": {}})
        if not isinstance(cfg.get("enabled_entries"), dict):
            cfg["enabled_entries"] = {}
        return cfg


def save_auto_ip_config(cfg):
    with _IO_LOCK:
        _save_json_atomic(AUTO_IP_CONFIG_FILE, cfg)


def load_auto_ip_state():
    with _IO_LOCK:
        st = _load_json(
            AUTO_IP_STATE_FILE,
            {"learned_macs": {}, "last_update_by_entry": {}, "history": []},
        )
        if not isinstance(st.get("learned_macs"), dict):
            st["learned_macs"] = {}
        if not isinstance(st.get("last_update_by_entry"), dict):
            st["last_update_by_entry"] = {}
        if not isinstance(st.get("history"), list):
            st["history"] = []
        return st


def save_auto_ip_state(st):
    with _IO_LOCK:
        _save_json_atomic(AUTO_IP_STATE_FILE, st)


def _extract_ip_and_field(entry):
    """Finds the registered IPv4, storage section, exact key name, and probe port from a config entry."""
    dom = str(entry.get("domain", "")).strip().lower()
    for section_name in ("data", "options"):
        sec = entry.get(section_name)
        if not isinstance(sec, dict):
            continue
        for key in IP_FIELD_CANDIDATES:
            if key not in sec:
                continue
            val = sec.get(key)
            if not isinstance(val, str):
                continue
            for m in IPV4_RE.finditer(val):
                cand = m.group(1)
                if _is_valid_device_ipv4(cand):
                    port = None
                    try:
                        p_raw = sec.get("port") or (entry.get("data") or {}).get("port")
                        if p_raw:
                            port = int(p_raw)
                    except Exception:
                        port = None
                    if not port:
                        pm = re.search(rf"{re.escape(cand)}:(\d{{1,5}})", val)
                        if pm:
                            port = int(pm.group(1))
                    if not port:
                        port = DEFAULT_DOMAIN_PORTS.get(dom)
                    return cand, section_name, key, port
    return None, None, None, None


def _build_device_registry_mac_maps(storage_dir):
    """Maps config_entry_id -> primary MAC and same-device multi-NIC MACs (when entry owns 1 device)."""
    macs_per_eid = {}
    devs_per_eid = {}
    by_url_ip = {}
    dr_path = os.path.join(storage_dir, "core.device_registry")
    if not os.path.exists(dr_path):
        return {}, {}, by_url_ip
    try:
        dr = _load_json(dr_path, {})
        for dev in dr.get("data", {}).get("devices", []):
            if not isinstance(dev, dict):
                continue
            dev_macs = []
            for conn in dev.get("connections") or []:
                if isinstance(conn, (list, tuple)) and len(conn) >= 2 and str(conn[0]).lower() == "mac":
                    nm = normalize_mac(str(conn[1]))
                    if nm and nm not in dev_macs:
                        dev_macs.append(nm)
            ce_ids = set(dev.get("config_entries") or [])
            pce = dev.get("primary_config_entry")
            if pce:
                ce_ids.add(pce)
            sub_map = dev.get("config_entries_subentries")
            if isinstance(sub_map, dict):
                ce_ids.update(sub_map.keys())
            for eid in ce_ids:
                if eid:
                    devs_per_eid[eid] = devs_per_eid.get(eid, 0) + 1
                    if dev_macs:
                        macs_per_eid.setdefault(eid, set()).update(dev_macs)
            if not dev_macs:
                continue
            cu = str(dev.get("configuration_url") or "")
            if cu and len(dev_macs) == 1:
                m = IPV4_RE.search(cu)
                if m and _is_valid_device_ipv4(m.group(1)):
                    by_url_ip.setdefault(m.group(1), set()).add(dev_macs[0])
    except Exception:
        pass
    # Bind MACs only when the config entry owns exactly 1 device record in device_registry
    # (supports dual-NIC LAN+Wi-Fi on one device while blocking hubs like tplink_omada).
    by_entry_id = {
        eid: next(iter(ms))
        for eid, ms in macs_per_eid.items()
        if devs_per_eid.get(eid, 0) == 1 and len(ms) == 1
    }
    alt_macs_by_eid = {
        eid: sorted(ms)
        for eid, ms in macs_per_eid.items()
        if devs_per_eid.get(eid, 0) == 1 and 1 <= len(ms) <= 4
    }
    clean_by_url_ip = {ip: next(iter(ms)) for ip, ms in by_url_ip.items() if len(ms) == 1}
    return by_entry_id, alt_macs_by_eid, clean_by_url_ip


def _resolve_entry_mac(entry, reg_ip, by_entry_id, alt_macs_by_eid, by_url_ip, learned_macs):
    """Resolves primary MAC + any known multi-interface (LAN/Wi-Fi) alternate MACs."""
    eid = str(entry.get("entry_id") or "").strip()
    primary = ""
    source = ""
    alt_set = list(alt_macs_by_eid.get(eid, []))

    learned = learned_macs.get(eid) if isinstance(learned_macs, dict) else None
    if isinstance(learned, dict):
        for am in learned.get("alt_macs") or []:
            nam = normalize_mac(str(am or ""))
            if nam and nam not in alt_set:
                alt_set.append(nam)

    for sec_name in ("data", "options"):
        sec = entry.get(sec_name)
        if isinstance(sec, dict):
            for k in ("mac", "mac_address"):
                mac = normalize_mac(str(sec.get(k) or ""))
                if mac:
                    primary, source = mac, "config"
                    break
        if primary:
            break

    if not primary:
        uid_mac = normalize_mac(str(entry.get("unique_id") or ""))
        if uid_mac:
            primary, source = uid_mac, "unique_id"

    if not primary and eid in by_entry_id:
        primary, source = by_entry_id[eid], "device_registry"

    if not primary and reg_ip and reg_ip in by_url_ip:
        primary, source = by_url_ip[reg_ip], "device_url"

    if not primary and isinstance(learned, dict):
        lmac = normalize_mac(str(learned.get("mac") or ""))
        if lmac:
            primary, source = lmac, "learned_arp"

    if primary and primary not in alt_set:
        alt_set.insert(0, primary)

    return primary, source, alt_set


def _read_config_entries_raw(storage_dir):
    ce_path = os.path.join(storage_dir, "core.config_entries")
    if os.path.exists(ce_path):
        data = _load_json(ce_path, {})
        entries = data.get("data", {}).get("entries", [])
        if isinstance(entries, list):
            return entries
    return []


def _get_live_entry_states():
    """Fetches live HA entry state map {entry_id: state} from Supervisor Core API."""
    tok = os.environ.get("SUPERVISOR_TOKEN", "")
    states = {}
    if not tok:
        return states
    try:
        req = urllib.request.Request(
            "http://supervisor/core/api/config/config_entries/entry",
            headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        entries = payload.get("data", payload) if isinstance(payload, dict) else payload
        if isinstance(entries, list):
            for e in entries:
                if isinstance(e, dict) and e.get("entry_id"):
                    states[e["entry_id"]] = e.get("state", "")
    except Exception:
        pass
    return states


def _get_local_subnets():
    """Returns list of (iface, local_ip, ipaddress.IPv4Network) for physical/LAN interfaces."""
    subnets = []
    try:
        out = subprocess.check_output(
            ["ip", "-o", "-4", "addr", "show"], text=True, timeout=3
        )
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            iface = parts[1]
            if (
                iface == "lo"
                or iface.startswith("docker")
                or iface.startswith("veth")
                or iface.startswith("br-")
                or iface.startswith("wg")
                or iface == "hassio"
            ):
                continue
            cidr = parts[3]
            try:
                iface_ip = ipaddress.IPv4Interface(cidr)
                net = iface_ip.network
                if net.prefixlen < 24:
                    net = ipaddress.IPv4Network(f"{iface_ip.ip}/24", strict=False)
                subnets.append((iface, str(iface_ip.ip), net))
            except Exception:
                continue
    except Exception:
        pass
    return subnets


def _probe_host(ip_str, tcp_port=None):
    """Returns True if ip_str responds to ICMP ping or TCP connect on tcp_port."""
    try:
        res = subprocess.run(
            ["ping", "-c", "1", "-W", "1", ip_str],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.5,
        )
        if res.returncode == 0:
            return True
    except Exception:
        pass
    ports = [p for p in (tcp_port, 80, 443, 6053) if p]
    for port in dict.fromkeys(ports):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.35)
        try:
            sock.connect((ip_str, int(port)))
            return True
        except Exception:
            pass
        finally:
            sock.close()
    return False


def _discover_broadlink_udp(local_ip, bcast_ip):
    """Returns {normalized_mac: ip} from Broadlink UDP port 80 broadcast discovery."""
    found = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.settimeout(1.2)
        s.bind(("", 0))
        lport = s.getsockname()[1]
        pkt = bytearray(0x30)
        pkt[0x18:0x1C] = socket.inet_aton(local_ip)[::-1]
        pkt[0x1C:0x1E] = struct.pack("<H", lport)
        pkt[0x26] = 6
        pkt[0x20:0x22] = struct.pack("<H", (0xBEAF + sum(pkt)) & 0xFFFF)
        for target in {bcast_ip, "255.255.255.255"}:
            try:
                s.sendto(pkt, (target, 80))
            except Exception:
                pass
        deadline = time.time() + 1.2
        while time.time() < deadline:
            try:
                data, addr = s.recvfrom(1024)
                if len(data) >= 0x40:
                    mac = ":".join(f"{b:02x}" for b in data[0x3A:0x40][::-1])
                    found[mac] = addr[0]
            except socket.timeout:
                break
    except Exception:
        pass
    finally:
        s.close()
    return found


def _discover_wiz_udp(bcast_ip):
    """Returns {normalized_mac: ip} from WiZ UDP port 38899 broadcast discovery."""
    found = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.settimeout(1.2)
        s.bind(("", 0))
        msg = b'{"method":"getSystemConfig","params":{}}'
        for target in {bcast_ip, "255.255.255.255"}:
            try:
                s.sendto(msg, (target, 38899))
            except Exception:
                pass
        deadline = time.time() + 1.2
        while time.time() < deadline:
            try:
                data, addr = s.recvfrom(2048)
                obj = json.loads(data.decode("utf-8", errors="ignore"))
                mac = normalize_mac(str(obj.get("result", {}).get("mac", "")))
                if mac:
                    found[mac] = addr[0]
            except socket.timeout:
                break
            except Exception:
                continue
    except Exception:
        pass
    finally:
        s.close()
    return found


def _discover_knx_udp(local_ip):
    """Sends a KNXnet/IP Search Request (0x0201) and collects responding KNX gateway IPs."""
    found_ips = set()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.settimeout(1.0)
        s.bind(("", 0))
        lport = s.getsockname()[1]
        hpai = struct.pack("!BB4sH", 8, 1, socket.inet_aton(local_ip), lport)
        pkt = struct.pack("!BBHH", 6, 0x10, 0x0201, 6 + len(hpai)) + hpai
        for target in ("224.0.23.12", "255.255.255.255"):
            try:
                s.sendto(pkt, (target, 3671))
            except Exception:
                pass
        deadline = time.time() + 1.0
        while time.time() < deadline:
            try:
                data, addr = s.recvfrom(512)
                if len(data) >= 6 and data[0] == 6 and data[1] == 0x10:
                    found_ips.add(addr[0])
            except socket.timeout:
                break
    except Exception:
        pass
    finally:
        s.close()
    return found_ips


def _parse_ip_neigh():
    """Parses `ip neigh show` into {ip: {'mac': mac, 'state': state, 'iface': dev}}."""
    table = {}
    try:
        out = subprocess.check_output(["ip", "-4", "neigh", "show"], text=True, timeout=3)
        for line in out.splitlines():
            parts = line.split()
            if not parts:
                continue
            ip_str = parts[0]
            state = parts[-1].upper() if parts else ""
            mac = ""
            iface = ""
            if "lladdr" in parts:
                idx = parts.index("lladdr")
                if idx + 1 < len(parts):
                    mac = normalize_mac(parts[idx + 1])
            if "dev" in parts:
                idx = parts.index("dev")
                if idx + 1 < len(parts):
                    iface = parts[idx + 1]
            table[ip_str] = {"mac": mac, "state": state, "iface": iface}
    except Exception:
        pass
    return table


def _sweep_subnets_and_probes(subnets, target_probes):
    """Actively sweeps local subnets + probes registered IPs to refresh ARP and reachability."""
    udp_discovered = {}
    knx_ips = set()
    sweep_ips = set()
    for _iface, local_ip, net in subnets:
        bcast = str(net.broadcast_address)
        udp_discovered.update(_discover_broadlink_udp(local_ip, bcast))
        udp_discovered.update(_discover_wiz_udp(bcast))
        knx_ips.update(_discover_knx_udp(local_ip))
        for host in net.hosts():
            sweep_ips.add(str(host))

    # Rapid UDP discard trigger primes kernel ARP before parallel ping verification
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for ip_str in sweep_ips:
            try:
                sock.sendto(b"\x00", (ip_str, 9))
            except Exception:
                pass
    finally:
        sock.close()

    all_ips = set(sweep_ips)
    port_by_ip = {}
    for ip_str, pport in target_probes:
        all_ips.add(ip_str)
        if pport and ip_str not in port_by_ip:
            port_by_ip[ip_str] = pport

    reachable_ips = set(knx_ips)
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        fut_map = {ex.submit(_probe_host, ip, port_by_ip.get(ip)): ip for ip in all_ips}
        for fut, ip in fut_map.items():
            try:
                if fut.result():
                    reachable_ips.add(ip)
            except Exception:
                pass

    neigh = _parse_ip_neigh()
    return neigh, reachable_ips, udp_discovered


def scan_network_and_devices(log_fn=None):
    """
    Scans all HA IP config entries against live network ARP/ping/TCP/UDP discovery.
    Updates /data/auto_ip_state.json (learned MACs & latest snapshot) and returns snapshot.
    """
    with _SCAN_LOCK:
        _RUNTIME["scanning"] = True
        try:
            storage_dir = resolve_storage_dir()
            entries = _read_config_entries_raw(storage_dir)
            live_states = _get_live_entry_states()
            by_eid, alt_macs_by_eid, by_url_ip = _build_device_registry_mac_maps(storage_dir)
            cfg = load_auto_ip_config()
            enabled_map = cfg.get("enabled_entries", {})
            state_doc = load_auto_ip_state()
            learned_macs = state_doc.get("learned_macs", {})

            candidates = []
            target_probes = []
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                if str(entry.get("source", "")).lower() == "ignore" or entry.get("disabled_by"):
                    continue
                dom = str(entry.get("domain", "")).strip().lower()
                eid = str(entry.get("entry_id") or "").strip()
                if not dom or not eid or dom in SKIP_DOMAINS:
                    continue
                reg_ip, sec_name, ip_field, probe_port = _extract_ip_and_field(entry)
                if not reg_ip:
                    continue
                mac, mac_source, alt_macs = _resolve_entry_mac(entry, reg_ip, by_eid, alt_macs_by_eid, by_url_ip, learned_macs)
                candidates.append({
                    "entry_id": eid,
                    "name": str(entry.get("title") or "").strip() or dom.replace("_", " ").title(),
                    "domain": dom,
                    "ha_state": live_states.get(eid, ""),
                    "registered_ip": reg_ip,
                    "storage_section": sec_name,
                    "ip_field": ip_field,
                    "probe_port": probe_port,
                    "mac": mac,
                    "mac_source": mac_source,
                    "alt_macs": alt_macs,
                })
                target_probes.append((reg_ip, probe_port))

            subnets = _get_local_subnets()
            neigh, reachable_ips, udp_discovered = _sweep_subnets_and_probes(subnets, target_probes)

            explicit_macs = {
                c["mac"] for c in candidates if c["mac"] and c["mac_source"] != "learned_arp"
            }

            # Build best live IP lookup by MAC using active reachability only (prevents stale ARP false positives)
            mac_to_live_ip = {}
            for ip_str, info in neigh.items():
                m = info.get("mac")
                st = info.get("state", "")
                if not m or st in ("FAILED", "INCOMPLETE") or ip_str not in reachable_ips:
                    continue
                score = 2 if st == "REACHABLE" else 1
                prev = mac_to_live_ip.get(m)
                if not prev or score > prev[0]:
                    mac_to_live_ip[m] = (score, ip_str)

            best_ip_by_mac = {m: v[1] for m, v in mac_to_live_ip.items()}
            for m, ip_str in udp_discovered.items():
                best_ip_by_mac[m] = ip_str
                reachable_ips.add(ip_str)

            now_ts = int(time.time())
            devices = []
            learned_changed = False
            for c in candidates:
                eid = c["entry_id"]
                reg_ip = c["registered_ip"]
                mac = c["mac"]
                mac_source = c["mac_source"]
                reg_neigh = neigh.get(reg_ip, {})
                reg_arp_mac = reg_neigh.get("mac", "")
                reg_alive = reg_ip in reachable_ips

                # Discard previously learned MAC if another integration explicitly owns that MAC
                if mac_source == "learned_arp" and mac in explicit_macs:
                    mac = ""
                    mac_source = ""
                    learned_macs.pop(eid, None)
                    learned_changed = True

                # Learn MAC if registered IP is genuinely reachable and MAC is not owned by another integration
                if not mac and reg_alive and reg_arp_mac and reg_arp_mac not in explicit_macs:
                    mac = reg_arp_mac
                    mac_source = "learned_arp"
                    learned_macs[eid] = {"mac": mac, "ip": reg_ip, "updated_at": now_ts}
                    learned_changed = True
                elif mac and mac_source == "learned_arp" and best_ip_by_mac.get(mac):
                    learned_macs[eid] = {"mac": mac, "ip": best_ip_by_mac[mac], "updated_at": now_ts}

                live_ip = None
                status = "offline"
                reason = ""
                alt_macs = list(c.get("alt_macs") or [])

                if mac or alt_macs:
                    search_macs = [m for m in ([mac] + alt_macs) if m]
                    matched_mac = ""
                    found_ip = None
                    for cand_mac in dict.fromkeys(search_macs):
                        ip_hit = best_ip_by_mac.get(cand_mac)
                        if ip_hit:
                            found_ip = ip_hit
                            matched_mac = cand_mac
                            break
                    if found_ip:
                        live_ip = found_ip
                        status = "online"
                        if matched_mac and matched_mac != mac:
                            mac = matched_mac
                        if found_ip != reg_ip:
                            reason = f"MAC detected at new IP {found_ip} (was {reg_ip})"
                    elif not reg_alive:
                        status = "offline"
                        reason = f"Device unreachable at {reg_ip}"
                    elif reg_arp_mac and reg_arp_mac not in search_macs:
                        is_locally_admin_uid = False
                        try:
                            if mac and (int(mac.split(":")[0], 16) & 2) != 0:
                                is_locally_admin_uid = True
                        except Exception:
                            pass
                        # Dual-NIC LAN+Wi-Fi devices (e.g. Apple TV) switch active MAC without changing HA integration state
                        if (
                            c["ha_state"] == "loaded"
                            and reg_arp_mac not in explicit_macs
                            and (c["domain"] in DUAL_NIC_DOMAINS or is_locally_admin_uid)
                        ):
                            live_ip = reg_ip
                            status = "online"
                            learned_entry = learned_macs.get(eid) if isinstance(learned_macs.get(eid), dict) else {}
                            stored_alts = [m for m in dict.fromkeys([mac] + list(learned_entry.get("alt_macs") or []) + [reg_arp_mac]) if m]
                            learned_macs[eid] = {"mac": reg_arp_mac, "ip": reg_ip, "alt_macs": stored_alts, "updated_at": now_ts}
                            learned_changed = True
                            mac = reg_arp_mac
                            mac_source = "dual_nic_arp"
                        else:
                            status = "offline"
                            reason = f"IP {reg_ip} now belongs to MAC {reg_arp_mac}"
                    else:
                        # Cross-VLAN L3 reachable device with known MAC from HA config
                        live_ip = reg_ip
                        status = "online"
                else:
                    if reg_alive:
                        live_ip = reg_ip
                        status = "online"
                    else:
                        status = "offline"
                        reason = f"Host {reg_ip} unreachable"

                ip_changed = bool(status == "online" and live_ip and live_ip != reg_ip)
                devices.append({
                    "entry_id": eid,
                    "name": c["name"],
                    "domain": c["domain"],
                    "ha_state": c["ha_state"],
                    "registered_ip": reg_ip,
                    "live_ip": live_ip,
                    "mac": mac,
                    "mac_source": mac_source,
                    "ip_field": c["ip_field"],
                    "storage_section": c["storage_section"],
                    "status": status,
                    "ip_changed": ip_changed,
                    "auto_ip_enabled": bool(enabled_map.get(eid, True)),
                    "reason": reason,
                })

            devices.sort(
                key=lambda x: (
                    0 if x["ip_changed"] else 1,
                    0 if x["status"] == "offline" else 1,
                    x["name"].lower(),
                )
            )
            if learned_changed:
                state_doc["learned_macs"] = learned_macs
                save_auto_ip_state(state_doc)

            _RUNTIME["devices"] = devices
            _RUNTIME["last_scan_ts"] = now_ts
            return {
                "devices": devices,
                "last_scan_ts": now_ts,
                "last_update_ts": _RUNTIME["last_update_ts"],
                "last_action": _RUNTIME["last_action"],
                "last_error": _RUNTIME["last_error"],
                "scanning": False,
                "updating": _RUNTIME["updating"],
            }
        finally:
            _RUNTIME["scanning"] = False


def _supervisor_request(endpoint, method="GET", payload=None, timeout=30):
    tok = os.environ.get("SUPERVISOR_TOKEN", "")
    if not tok:
        raise RuntimeError("Missing SUPERVISOR_TOKEN")
    data = json.dumps(payload or {}).encode("utf-8") if method == "POST" else None
    req = urllib.request.Request(
        f"http://supervisor/{endpoint}",
        data=data,
        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
        method=method,
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _apply_config_entry_ip_updates(changes, log_fn=None):
    """
    Safely stops HA Core, updates changed IP addresses in .storage/core.config_entries
    atomically, and restarts HA Core.
    `changes` is list of dicts: {entry_id, name, domain, mac, old_ip, new_ip, storage_section, ip_field}
    """
    if not changes:
        return False, "No changes to apply"

    storage_dir = resolve_storage_dir()
    ce_path = os.path.join(storage_dir, "core.config_entries")
    if not os.path.exists(ce_path):
        return False, f"Config entries storage not found at {ce_path}"

    def _log(m):
        if log_fn:
            log_fn(m)

    _log(f"[AUTO_IP] Stopping HA Core to update {len(changes)} IP config entry(ies)...")
    _supervisor_request("core/stop", method="POST", payload={}, timeout=60)

    for _ in range(45):
        time.sleep(1)
        try:
            info = _supervisor_request("core/info", method="GET", timeout=5)
            st = str(info.get("data", {}).get("state", "")).lower()
            if st in ("stopped", "error", "unknown", ""):
                break
        except Exception:
            pass
    time.sleep(2)

    applied = []
    try:
        bak_path = f"{ce_path}.bak_autoip"
        shutil.copy2(ce_path, bak_path)
        doc = _load_json(ce_path, {})
        entries = doc.get("data", {}).get("entries", [])
        by_id = {c["entry_id"]: c for c in changes}

        for entry in entries:
            eid = entry.get("entry_id")
            chg = by_id.get(eid)
            if not chg:
                continue
            sec = entry.get(chg["storage_section"])
            field = chg["ip_field"]
            if not isinstance(sec, dict) or field not in sec or not isinstance(sec[field], str):
                continue
            old_val = sec[field]
            new_val = old_val.replace(chg["old_ip"], chg["new_ip"], 1)
            if new_val != old_val:
                sec[field] = new_val
                applied.append(chg)

        if applied:
            _save_json_atomic(ce_path, doc)
            _log(f"[AUTO_IP] Atomically updated {len(applied)} entry(ies) in {ce_path}")
    finally:
        _log("[AUTO_IP] Starting Home Assistant Core...")
        _supervisor_request("core/start", method="POST", payload={}, timeout=60)

    return True, applied


def auto_find_ip_using_mac_add(trigger="auto", target_entry_id=None, log_fn=None):
    """
    Function `auto find ip using mac add`:
    Uses each enabled device's MAC address to check whether its live LAN IP differs from
    the IP currently registered in Home Assistant, and automatically updates HA config
    entries when enabled. Devices with their toggle disabled are never modified.
    """
    if not _UPDATE_LOCK.acquire(blocking=False):
        return {"ok": False, "busy": True, "message": "Auto IP update already in progress"}

    def _log(m):
        if log_fn:
            log_fn(m)

    try:
        snapshot = scan_network_and_devices(log_fn=log_fn)
        devices = snapshot.get("devices", [])
        state_doc = load_auto_ip_state()
        last_upd_map = state_doc.get("last_update_by_entry", {})
        now_ts = int(time.time())

        candidates = []
        for d in devices:
            if target_entry_id and d["entry_id"] != target_entry_id:
                continue
            if not d["auto_ip_enabled"]:
                continue
            if not d["mac"] or not d["ip_changed"] or not d["live_ip"]:
                continue
            prev_ts = int(last_upd_map.get(d["entry_id"], 0) or 0)
            if now_ts - prev_ts < 90:
                continue
            candidates.append(d)

        if not candidates:
            return {
                "ok": True,
                "updated": [],
                "devices": devices,
                "last_scan_ts": snapshot["last_scan_ts"],
                "message": "No enabled IP changes detected",
            }

        # Re-verify each candidate's MAC->IP mapping before touching Core config
        subnets = _get_local_subnets()
        verify_probes = [(d["live_ip"], None) for d in candidates]
        neigh, reachable, udp_disc = _sweep_subnets_and_probes(subnets, verify_probes)
        verified_changes = []
        for d in candidates:
            lip = d["live_ip"]
            mac = d["mac"]
            arp_mac = neigh.get(lip, {}).get("mac", "")
            if udp_disc.get(mac) == lip or (arp_mac == mac and lip in reachable) or (arp_mac == mac):
                verified_changes.append({
                    "entry_id": d["entry_id"],
                    "name": d["name"],
                    "domain": d["domain"],
                    "mac": mac,
                    "old_ip": d["registered_ip"],
                    "new_ip": lip,
                    "storage_section": d["storage_section"],
                    "ip_field": d["ip_field"],
                })

        if not verified_changes:
            return {
                "ok": True,
                "updated": [],
                "devices": devices,
                "last_scan_ts": snapshot["last_scan_ts"],
                "message": "Candidate IP change failed live MAC verification",
            }

        _RUNTIME["updating"] = True
        _RUNTIME["last_error"] = ""
        ok, applied = _apply_config_entry_ip_updates(verified_changes, log_fn=log_fn)
        if ok and isinstance(applied, list) and applied:
            summary_parts = [f"{a['name']} ({a['old_ip']} -> {a['new_ip']})" for a in applied]
            summary = "Updated: " + ", ".join(summary_parts)
            _RUNTIME["last_update_ts"] = int(time.time())
            _RUNTIME["last_action"] = summary
            for a in applied:
                last_upd_map[a["entry_id"]] = _RUNTIME["last_update_ts"]
                state_doc["history"].append({**a, "ts": _RUNTIME["last_update_ts"], "trigger": trigger})
            state_doc["history"] = state_doc["history"][-50:]
            state_doc["last_update_by_entry"] = last_upd_map
            save_auto_ip_state(state_doc)
            _log(f"[AUTO_IP] {summary}")
            # Refresh snapshot after update
            try:
                scan_network_and_devices(log_fn=log_fn)
            except Exception:
                pass
            return {"ok": True, "updated": applied, "message": summary, "devices": _RUNTIME["devices"]}

        msg = applied if isinstance(applied, str) else "No entries updated"
        return {"ok": False, "updated": [], "message": msg, "devices": devices}
    except Exception as e:
        _RUNTIME["last_error"] = str(e)
        _log(f"[AUTO_IP] Error in auto_find_ip_using_mac_add: {e}")
        return {"ok": False, "error": str(e), "devices": _RUNTIME["devices"]}
    finally:
        _RUNTIME["updating"] = False
        _UPDATE_LOCK.release()


def get_auto_ip_status(log_fn=None):
    """Returns cached Auto IP Address device table and metadata immediately."""
    if not _RUNTIME["devices"] and not _RUNTIME["scanning"]:
        try:
            scan_network_and_devices(log_fn=log_fn)
        except Exception:
            pass
    cfg = load_auto_ip_config()
    enabled_map = cfg.get("enabled_entries", {})
    devs = []
    for d in _RUNTIME["devices"]:
        item = dict(d)
        item["auto_ip_enabled"] = bool(enabled_map.get(item["entry_id"], True))
        devs.append(item)
    return {
        "devices": devs,
        "last_scan_ts": _RUNTIME["last_scan_ts"],
        "last_update_ts": _RUNTIME["last_update_ts"],
        "last_action": _RUNTIME["last_action"],
        "last_error": _RUNTIME["last_error"],
        "scanning": _RUNTIME["scanning"],
        "updating": _RUNTIME["updating"],
    }


def set_auto_ip_toggle(entry_id, enabled, log_fn=None):
    """Enables or disables `auto find ip using mac add` for a device and triggers sync if enabled."""
    eid = str(entry_id or "").strip()
    if not eid:
        return False, {"error": "Missing entry_id"}
    cfg = load_auto_ip_config()
    cfg["enabled_entries"][eid] = bool(enabled)
    save_auto_ip_config(cfg)

    for d in _RUNTIME["devices"]:
        if d.get("entry_id") == eid:
            d["auto_ip_enabled"] = bool(enabled)

    if log_fn:
        log_fn(f"[AUTO_IP] Toggle for {eid[:8]} set to {'ENABLED' if enabled else 'DISABLED'}")

    if enabled:
        threading.Thread(
            target=auto_find_ip_using_mac_add,
            args=("toggle", eid, log_fn),
            daemon=True,
        ).start()

    return True, {"ok": True, "entry_id": eid, "enabled": bool(enabled)}


def start_auto_ip_loop(is_activated_fn, log_fn=None, interval=60):
    """Starts background monitor loop checking live IPs & running `auto_find_ip_using_mac_add`."""
    def _loop():
        time.sleep(8)
        while True:
            try:
                if is_activated_fn():
                    auto_find_ip_using_mac_add(trigger="periodic", log_fn=log_fn)
            except Exception as e:
                if log_fn:
                    log_fn(f"[AUTO_IP] Background loop error: {e}")
            time.sleep(interval)

    t = threading.Thread(target=_loop, daemon=True, name="GavasahAutoIPManager")
    t.start()
    return t
