# Gavasah Cloud Command Center (Desktop App)

Cross-platform **all-in-one self-contained** desktop application for **Windows**, **macOS**, and **Linux** combining:
1. Full **Manufacturer, Dealer & Integrator Web Portal** (`https://dealer.gavasah.com`).
2. **Bundled WireGuard Remote LAN Engine** (`Connect` / `Disconnect` per client site — no separate WireGuard install needed by end users) with selectable connection modes:
   - **Full Layer-3 Virtual NAT + UDP Multicast/Broadcast Relay** *(Default)*: maps client LAN to `10.99.<slot>.0/24` and relays discovery broadcasts (`KNX`, `mDNS`, `SSDP`, `BACnet`, `Art-Net`) so proprietary LAN-only tools discover and program devices remotely.
   - **1:1 NAT Virtual Subnet Only (`10.99.<slot>.0/24`)**: conflict-free L3 unicast mapping without broadcast relay.
   - **Direct LAN / Specific `/32` Device IPs**: direct remote subnet routing when no local subnet overlap exists.
3. **Built-in Local LAN Bridge (`127.0.0.1:8765`)** for initiating/rebranding KNX-IP & Standard gateways from any workshop LAN without downloading extra scripts.

## Run from Source
```bash
pip install -r desktop_app/requirements.txt
python desktop_app/app.py
```

## Build Self-Contained Package (Including Bundled WireGuard Runtime)
```bash
python desktop_app/build.py
```
Artifacts are written to `desktop_app/dist/`:
- `GavasahCommandCenter.exe` (Windows — embeds official signed `wireguard.exe` + `wg.exe`)
- `GavasahCommandCenter-macOS.zip` (macOS — `.app` bundle embedding `wireguard-go` + `wg` when built on macOS)
- `GavasahCommandCenter-Linux.tar.gz` (Linux — single-file executable embedding `wg` + `wireguard-go` when built on Linux)
