"""Cross-platform UDP Multicast/Broadcast LAN Discovery Relay for Gavasah Desktop."""
import base64
import json
import socket
import struct
import threading

# Discovery endpoints monitored locally while Full Layer-3 NAT mode is active
DEFAULT_DISCOVERY_SPECS = [
    ("knx", "224.0.23.12", 3671),      # KNXnet/IP multicast search
    ("mdns", "224.0.0.251", 5353),     # mDNS / Bonjour / Lutron / ESPHome / HomeKit
    ("ssdp", "239.255.255.250", 1900), # UPnP / SSDP
    ("bacnet", "0.0.0.0", 47808),      # BACnet/IP Who-Is broadcast
    ("artnet", "0.0.0.0", 6454),       # Art-Net Poll
]


def rewrite_knx_search_response_ip(payload_bytes, real_prefix, virtual_prefix):
    """Rewrite KNXnet/IP SEARCH_RESPONSE (0x0202) HPAI IPv4 address from remote LAN to 10.99.<slot>.host."""
    if len(payload_bytes) < 14:
        return payload_bytes
    # KNXnet/IP header: 0x06 0x10 <service_type_hi> <service_type_lo> ...
    if payload_bytes[0] != 0x06 or payload_bytes[1] != 0x10:
        return payload_bytes
    svc = (payload_bytes[2] << 8) | payload_bytes[3]
    if svc != 0x0202:  # SEARCH_RESPONSE
        return payload_bytes
    # HPAI control endpoint starts at byte 6: [len=8, proto=1(UDP), ip0, ip1, ip2, ip3, port_hi, port_lo]
    if payload_bytes[6] == 8 and payload_bytes[7] in (1, 2) and real_prefix and virtual_prefix:
        ip_str = ".".join(str(b) for b in payload_bytes[8:12])
        if ip_str.startswith(real_prefix + "."):
            last_octet = int(ip_str.split(".")[-1])
            virt_bytes = bytes(int(x) for x in virtual_prefix.split(".")) + bytes([last_octet])
            out = bytearray(payload_bytes)
            out[8:12] = virt_bytes
            return bytes(out)
    return payload_bytes


class MulticastLanRelay:
    """Forwards LAN discovery UDP datagrams across WireGuard to gateway_wg_ip:relay_port."""

    def __init__(self):
        self._lock = threading.Lock()
        self._running = False
        self._threads = []
        self._sockets = []
        self._active_cfg = None

    def start(self, gateway_wg_ip, relay_port=39990, auth_key="", real_lan_subnet="", virtual_subnet=""):
        self.stop()
        if not gateway_wg_ip:
            return {"ok": False, "error": "gateway_wg_ip required for multicast relay"}
        real_prefix = ".".join(real_lan_subnet.split(".")[:3]) if "." in str(real_lan_subnet) else ""
        virt_prefix = ".".join(virtual_subnet.split(".")[:3]) if "." in str(virtual_subnet) else ""
        with self._lock:
            self._running = True
            self._active_cfg = {
                "gateway_wg_ip": gateway_wg_ip,
                "relay_port": int(relay_port or 39990),
                "auth_key": auth_key,
                "real_prefix": real_prefix,
                "virt_prefix": virt_prefix,
            }
            bound = []
            skipped = []
            for label, grp, port in DEFAULT_DISCOVERY_SPECS:
                try:
                    sock = self._bind_discovery_socket(grp, port)
                    self._sockets.append(sock)
                    th = threading.Thread(
                        target=self._relay_loop,
                        args=(sock, label, grp, port),
                        daemon=True,
                        name=f"GavasahRelay-{label}",
                    )
                    th.start()
                    self._threads.append(th)
                    bound.append(f"{label}:{port}")
                except Exception as ex:
                    skipped.append(f"{label}:{port} ({ex})")
            return {"ok": True, "bound": bound, "skipped": skipped}

    def stop(self):
        with self._lock:
            self._running = False
            for s in self._sockets:
                try:
                    s.close()
                except Exception:
                    pass
            self._sockets.clear()
            self._threads.clear()
            self._active_cfg = None

    @staticmethod
    def _bind_discovery_socket(mcast_group, port):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except Exception:
                pass
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        except Exception:
            pass
        sock.bind(("", int(port)))
        if mcast_group != "0.0.0.0":
            mreq = struct.pack("4s4s", socket.inet_aton(mcast_group), socket.inet_aton("0.0.0.0"))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        sock.settimeout(0.8)
        return sock

    def _relay_loop(self, sock, label, mcast_group, port):
        cfg = self._active_cfg
        if not cfg:
            return
        target = (cfg["gateway_wg_ip"], cfg["relay_port"])
        while self._running:
            try:
                data, src_addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                continue
            # Avoid looping packets already originating from WireGuard overlay
            if src_addr[0].startswith("10.42.") or src_addr[0].startswith("10.99."):
                continue

            req_pkt = json.dumps({
                "auth_key": cfg["auth_key"],
                "proto": label,
                "dst_group": mcast_group,
                "dst_port": port,
                "payload_b64": base64.b64encode(data).decode("ascii"),
            }).encode("utf-8")

            try:
                tun_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                tun_sock.settimeout(1.4)
                tun_sock.sendto(req_pkt, target)
                while True:
                    resp_raw, _ = tun_sock.recvfrom(8192)
                    resp_obj = json.loads(resp_raw.decode("utf-8"))
                    if not resp_obj.get("ok"):
                        break
                    raw_reply = base64.b64decode(resp_obj.get("payload_b64", ""))
                    if raw_reply:
                        raw_reply = rewrite_knx_search_response_ip(raw_reply, cfg["real_prefix"], cfg["virt_prefix"])
                        sock.sendto(raw_reply, src_addr)
            except (socket.timeout, Exception):
                pass
            finally:
                try:
                    tun_sock.close()
                except Exception:
                    pass
