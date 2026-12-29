# Changelog

All notable changes to the **Gavasah Cloud Agent** add-on will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.5.21] - 2026-12-30
### Changed
- Simplified panic switch idle status label in the `Panic Alert System` UI from `OFF (Armed)` to `OFF`.

## [1.5.20] - 2026-12-30
### Changed
- Reduced audible panic notification repeat loop interval (`AUDIO_LOOP_INTERVAL_SEC`) from `60s` to `30s` between loop starts until the trigger switches OFF.

## [1.5.19] - 2026-12-30
### Added
- **Calling Bell Tone Before Spoken Emergency Message**: Added a synthesized dual-note Calling Bell ("Ding-Dong") audio chime (`GET /api/panic/bell.wav` on Add-on Ingress and Cloud Hub for Cast/DLNA/Sonos/Music Assistant `media_player.play_media`, and native `amzn_sfx_doorbell_chime_01` for Alexa speakers) played at the start of every alert right before speaking the text from the slot's message box.
- **1-Minute Repeat Loop Until Trigger Turned Off**: Continuously repeats audible playback (Calling Bell + exact slot message text + configured sirens/chimes) every `60s` measured from the start of each cycle until the panic entity switches `OFF` (or `Reset All OFF` stops the loop immediately).

## [1.5.18] - 2026-12-30
### Added
- **Automatic Saving (Zero Save Button Clicks Required)**: Every edit to House Name, Room Names, Emergency Messages, Audible Devices, and Emergency Mobile Numbers in the `Panic Alert System` tab auto-saves cleanly (immediately on toggle/checkbox clicks, `450ms` debounced while typing, plus on blur/toggle/tab close) without dropping input focus or closing open device lists.
- **Persistent Config Mirror Across Updates (`/config/.gavasah_panic_config_backup.json`)**: Mirrors panic configuration atomically inside `/config` alongside `/data/panic_alert_config.json` and serializes HA entity ID updates under `_LOCK` so existing settings, phone numbers, custom messages, and device selections are never lost or overwritten during add-on updates or reinstalls.

## [1.5.17] - 2026-12-30
### Added
- **Per-Room Audible Notification Devices (`panic_alert_manager.py` & `ingress_ui.py`)**: Automatically discovers all Home Assistant audible alert devices (`media_player.*` speakers/TVs, Alexa speakers via `notify.alexa_media`, `siren.*`, chime/bell/buzzer switches/buttons, and alert scripts/notify targets). Each room now lists all available devices via an interactive multi-select picker, keeps every selected device visibly pinned as a removable badge on that room row, and automatically triggers TTS/Alexa announcements, sirens, and chimes in parallel when triggered (silencing selected `siren.*` entities on Reset OFF).

## [1.5.16] - 2026-12-30
### Changed
- **Instant Room Name -> Emergency Message Sync**: Changing any slot's **Editable Room / Entity Name** immediately updates its **Emergency WhatsApp Message** field live while typing (plus the Sample WhatsApp Preview when Slot 1 changes), while preserving purely manual custom messages that do not reference the room name.

## [1.5.15] - 2026-12-30
### Added
- **Editable House Name Slot**: Added a House / Property Name field in the `Panic Alert System` tab that defaults automatically to the site name registered in the Dealer Dashboard (`client_name`), while letting homeowners customize or restore the Dealer default at any time.

### Changed
- **Homeowner-Friendly WhatsApp Panic Messages**: Replaced technical phrasing (`Gateway`, `Entity / Slot`, 24h timestamp, and technical footer) with warm, plain-language emergency messages showing the House Name, Area/Room, emergency message, and 12-hour time (`🚨 EMERGENCY ALERT — <House Name>`). Also upgraded untouched default slot templates cleanly.

## [1.5.14] - 2026-12-30
### Added
- **Panic Alert System Tab (Add-on Sidebar UI)**: Added a dedicated `Panic Alert System` view with 10 editable slot/entity configurations (`input_boolean.gavasah_panic_slot_1..10`), 10 customizable emergency WhatsApp messages (one per entity), live panic toggles with `Reset All OFF`, broadcast dispatch history, and 10 private emergency mobile notification number slots.
- **Native Home Assistant Panic Entities & Real-Time Triggering**: Automatically creates and syncs all 10 separate `input_boolean.gavasah_panic_slot_1..10` helpers (`Panic Alert - <Room/Label>`) over HA WebSocket/REST APIs and monitors state transitions continuously (`panic_alert_manager.py`). When any of the 10 entities is triggered ON (from HA dashboards, KNX automations, or the add-on UI), that entity's custom emergency message is broadcast via WhatsApp simultaneously to all configured numbers in the 10 emergency contact slots.
- **Strict Emergency Recipient Isolation**: Panic triggers route exclusively via `POST /api/panic_alert` to the gateway's 10 configured emergency mobile numbers and never notify dealers, integrators, or manufacturer contacts.

## [1.5.13] - 2026-12-29
### Changed
- Increased Autonomous Self-Healing Engine local remediation cooldown (`HEALING_COOLDOWN_SEC`) from `60s` to `300s` (5 minutes between attempts) to survive multi-minute coordinator/Wi-Fi dropouts before escalating.

### Fixed
- Synced reported `ADDON_VERSION` (`1.5.13`) and read installed add-on version dynamically from Supervisor (`addons/self/info`) so gateways do not trigger false add-on auto-update loops.

## [1.5.12] - 2026-12-06
### Added
- Remote LAN **1:1 NAT** (`NETMAP` `10.99.<slot>.0/24` ↔ local LAN + `MASQUERADE`) and `lan_relay.py` WireGuard-authenticated UDP multicast/broadcast LAN discovery relay (`KNX`, `mDNS`, `SSDP`, `BACnet`, `Art-Net`) for the **Gavasah Desktop Command Center**.

## [1.5.11] - 2026-12-06
### Fixed
- Supported dual-interface (LAN + Wi-Fi) devices (such as Apple TV, smart TVs, and AVRs) in **Auto IP Address** (`auto_ip_manager.py`): when a device switches interfaces at a reachable IP while HA reports `loaded`, records the active interface MAC as an alternate MAC so it reports `online` and tracks future DHCP IP changes across both LAN and Wi-Fi interfaces.

## [1.5.10] - 2026-12-06
### Added
- Detected **Node-RED** (`nodered`) Supervisor add-on and Home Assistant integration telemetry for Dealer Hub visibility.

### Changed
- Emitted sanitized `muted` stubs for muted subsystems, Z2M instances, and integrations (stripping IPs, errors, and live probe payloads) so Dealer Dashboard displays them cleanly as `(Muted)` without leaking faults or sensor telemetry.

## [1.5.9] - 2026-12-06
### Added
- Reported all non-system Home Assistant integrations (`core_integrations`) to Dealer Hub combining Core entry state and live LAN reachability from `auto_ip_manager` (detecting offline LAN devices even when HA Core still reports `loaded`).

### Changed
- Enforced strict edge-level mute privacy: any muted subsystem, Z2M instance, domain, or config entry is omitted completely from outgoing HTTP heartbeats, MQTT telemetry/events, and Self-Healing payloads.
- Updated `update_addon` and `update_all` handlers to discover the `update.*gavasah*` Core entity dynamically and upgrade cleanly to the latest release.

## [1.5.8] - 2026-12-06
### Changed
- Grouped items under **Other Integrations & Devices** in the **Auto Healing & Alerts** tab by integration domain (`ESPHome`, `Broadlink`, `WiZ`, `ONVIF`, etc.).

## [1.5.7] - 2026-12-06
### Changed
- Grouped devices in **Auto IP Address** tab into collapsible/titled sections by Home Assistant integration (ESPHome, Broadlink, WiZ, ONVIF, etc.).

### Fixed
- Prevented 10-second background polling refreshes from resetting scroll position back to the top of the page (skips unchanged DOM re-renders and preserves scroll/height across updates).

## [1.5.6] - 2026-12-06
### Changed
- Enabled **Auto Find IP via MAC** (`auto_find_ip_using_mac_add`) toggle by default for all IP devices (with explicit opt-out preserved per device).

### Fixed
- Prevented ARP MAC learning from adopting a MAC address already explicitly bound to another Home Assistant integration on the same IP.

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
