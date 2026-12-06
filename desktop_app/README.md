# Gavasah Cloud Command Center (Desktop App)

Cross-platform desktop application for **Windows**, **macOS**, and **Linux** combining:
1. Full **Manufacturer, Dealer & Integrator Web Portal** (`https://dealer.gavasah.com`).
2. **Remote LAN VPN Connectivity** (`Connect` / `Disconnect` per client site) over Gavasah WireGuard Mesh with selectable connection modes:
   - **Full Layer-3 Virtual NAT + UDP Multicast/Broadcast Relay** *(Default)*: maps client LAN to a conflict-free virtual subnet (`10.99.<slot>.0/24`) and relays discovery broadcasts (`KNX 224.0.23.12:3671`, `mDNS 224.0.0.251:5353`, `SSDP 239.255.255.250:1900`, `BACnet`, `Art-Net`) so proprietary LAN-only tools discover and program devices remotely.
   - **1:1 NAT Virtual Subnet Only (`10.99.<slot>.0/24`)**: conflict-free L3 unicast mapping without broadcast relay.
   - **Direct LAN / Specific `/32` Device IPs**: direct remote subnet routing when no local subnet overlap exists.
3. **Built-in Local LAN Bridge (`127.0.0.1:8765`)** for initiating/rebranding KNX-IP & Standard gateways from any workshop LAN without downloading extra scripts.

## Prerequisites
- **Windows**: WireGuard for Windows (`winget install WireGuard.WireGuard` — also offered in-app on first connect).
- **macOS**: `brew install wireguard-tools`
- **Linux**: `sudo apt install wireguard-tools iproute2`

## Run from Source
```bash
pip install -r desktop_app/requirements.txt
python desktop_app/app.py
```

## Build Standalone Executable / App Bundle
```bash
python desktop_app/build.py
```
Artifacts are written to `desktop_app/dist/` (`GavasahCommandCenter.exe` on Windows, `GavasahCommandCenter.app` on macOS, `GavasahCommandCenter` on Linux). Multi-platform installers are also built via `.github/workflows/build-desktop.yml`.
