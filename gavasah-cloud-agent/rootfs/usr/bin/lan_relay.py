#!/usr/bin/env python3
"""Gavasah Gateway WireGuard-to-LAN UDP Multicast/Broadcast Discovery Relay."""
import argparse
import base64
import hmac
import json
import signal
import socket
import sys
import time

STOP = False


def _on_sig(*_):
    global STOP
    STOP = True


def _is_multicast(ip_str):
    try:
        first = int(str(ip_str).split(".")[0])
        return 224 <= first <= 239
    except Exception:
        return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--wg-ip", required=True)
    parser.add_argument("--lan-ip", default="0.0.0.0")
    parser.add_argument("--auth-key", required=True)
    parser.add_argument("--port", type=int, default=39990)
    args = parser.parse_args()

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)

    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.wg_ip, args.port))
    srv.settimeout(1.0)
    print(f"[+] LAN discovery relay listening on {args.wg_ip}:{args.port} (LAN IF IP: {args.lan_ip})", flush=True)

    while not STOP:
        try:
            raw, peer_addr = srv.recvfrom(8192)
        except socket.timeout:
            continue
        except OSError:
            break

        try:
            req = json.loads(raw.decode("utf-8"))
        except Exception:
            continue

        pkt_key = str(req.get("auth_key") or "")
        if not hmac.compare_digest(pkt_key, args.auth_key):
            continue

        dst_group = str(req.get("dst_group") or "255.255.255.255").strip()
        if dst_group == "0.0.0.0":
            dst_group = "255.255.255.255"
        try:
            dst_port = int(req.get("dst_port") or 0)
            payload = base64.b64decode(req.get("payload_b64") or "")
        except Exception:
            continue
        if dst_port <= 0 or dst_port > 65535 or not payload:
            continue

        lan_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            lan_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            if args.lan_ip and args.lan_ip != "0.0.0.0":
                try:
                    lan_sock.bind((args.lan_ip, 0))
                    if _is_multicast(dst_group):
                        lan_sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(args.lan_ip))
                        lan_sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)
                except Exception:
                    pass
            lan_sock.sendto(payload, (dst_group, dst_port))
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline and not STOP:
                lan_sock.settimeout(max(0.05, deadline - time.monotonic()))
                try:
                    resp_data, r_addr = lan_sock.recvfrom(4096)
                except socket.timeout:
                    break
                pkt = json.dumps({
                    "ok": True,
                    "src_ip": r_addr[0],
                    "src_port": r_addr[1],
                    "payload_b64": base64.b64encode(resp_data).decode("ascii"),
                }).encode("utf-8")
                srv.sendto(pkt, peer_addr)
        except Exception:
            pass
        finally:
            try:
                lan_sock.close()
            except Exception:
                pass


if __name__ == "__main__":
    main()
