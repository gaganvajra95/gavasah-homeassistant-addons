# Changelog

All notable changes to the **Gavasah Cloud Agent** add-on will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.5.5] - 2026-12-06
### Fixed
- Avoid binding child client MAC addresses from `core.device_registry` to multi-device controllers/hubs (e.g., `tplink_omada`).

## [1.5.4] - 2026-12-06
### Added
- Left-sidebar multi-tab layout in **Gavasah Cloud Local Monitor** (`Auto Healing & Alerts` and `Auto IP Address`).
- **Auto IP Address** tab listing all Home Assistant IP devices with live LAN IP, HA-registered IP, MAC address, and live `ONLINE` / `OFFLINE` / `IP CHANGED` indicators.
- Per-device toggle linked to `auto_find_ip_using_mac_add` to automatically detect IP changes via MAC address and update Home Assistant config entries safely when enabled (never modifying disabled devices).

## [1.5.3] - 2026-11-30
### Added
- Hardware MAC discovery, factory provisioning sync, and automatic restart handling on factory revert.

## [1.5.2] - 2026-11-30
### Fixed
- Restored add-on store metadata/icon in `config.yaml` and clean factory revert lifecycle.

## [1.5.1] - 2026-11-30
### Added
- Zero-touch serial number auto-provisioning flow.
