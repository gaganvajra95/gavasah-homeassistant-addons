#!/usr/bin/env python3
"""
GAVASAH Cloud Agent - Panic Alert System Manager.
Manages 10 editable Home Assistant panic toggle entities (one per room)
and 10 isolated emergency mobile notification slots.
Alerts triggered here dispatch ONLY to the 10 gateway-configured numbers
and never notify dealers, integrators, or manufacturer contacts.
"""
import concurrent.futures
import datetime
import io
import json
import math
import os
import re
import socket
import ssl
import struct
import threading
import time
import urllib.request
import wave

PANIC_CONFIG_FILE = os.environ.get("PANIC_CONFIG_FILE", "/data/panic_alert_config.json")
PANIC_STATE_FILE = os.environ.get("PANIC_STATE_FILE", "/data/panic_alert_state.json")
PANIC_BACKUP_CONFIG_FILE = os.environ.get(
    "PANIC_BACKUP_CONFIG_FILE",
    "/config/.gavasah_panic_config_backup.json" if (os.path.isdir("/config") and PANIC_CONFIG_FILE == "/data/panic_alert_config.json") else "",
)
SUPERVISOR_URL = os.environ.get("SUPERVISOR_URL", "http://supervisor")
SUPERVISOR_TOKEN = os.environ.get("SUPERVISOR_TOKEN", "")

NUM_SLOTS = 10
DEFAULT_ROOM_NAMES = [
    "Master Bedroom",
    "Living Room",
    "Kitchen",
    "Kids Room",
    "Guest Suite",
    "Main Entrance",
    "Home Theater",
    "Terrace / Patio",
    "Elderly Care Room",
    "Study Room",
]

_LOCK = threading.RLock()
_DEDUP_LOCK = threading.Lock()
_HA_SYNC_LOCK = threading.Lock()
_AUDIO_LOOP_LOCK = threading.Lock()
_AUDIO_LOOP_STOPS = {}       # slot_num -> threading.Event
_BELL_WAV_CACHE = None
AUDIO_LOOP_INTERVAL_SEC = float(os.environ.get("PANIC_AUDIO_LOOP_INTERVAL_SEC", "30.0"))
_LAST_TRIGGER_MONO = {}      # slot -> monotonic ts (anti-double-fire guard)
_LAST_ENTITY_STATES = {}     # entity_id -> 'on' | 'off'
_UI_ACTION_PENDING = {}      # slot -> {'target': 'on'|'off', 'mono': float}
_STARTED = False


def _load_json(path, default):
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return data
    except Exception:
        pass
    return dict(default)


def _save_json_atomic(path, obj):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}.{threading.get_ident()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
    os.replace(tmp, path)


def normalize_phone(raw_val):
    """Preserves valid digits (with optional 91 prefix for 10-digit Indian mobiles)."""
    raw_str = str(raw_val or "").strip()
    digits = re.sub(r"[^0-9]", "", raw_str)
    if not digits:
        return ""
    if len(digits) == 10 and digits[0] in ("6", "7", "8", "9"):
        digits = "91" + digits
    return digits


_LEGACY_DEFAULT_RE = re.compile(r"^URGENT PANIC ALERT \((.+)\): Emergency triggered\. Immediate assistance required!$")


def _default_message(room_name):
    return f"Emergency help is needed in the {room_name} right now! Please check in or call immediately."


def _resolve_house_name(cfg, opts=None, default_house_name=""):
    dealer_def = str(default_house_name or "").strip()
    custom = str((cfg or {}).get("house_name") or "").strip()
    if custom and (not dealer_def or custom != dealer_def):
        return custom, dealer_def, True
    effective = custom or dealer_def or str((opts or {}).get("client_id") or "").strip() or "My Home"
    return effective, dealer_def, False


def _default_config():
    return {
        "house_name": "",
        "slots": [
            {
                "slot": i,
                "room_name": DEFAULT_ROOM_NAMES[i - 1],
                "message": _default_message(DEFAULT_ROOM_NAMES[i - 1]),
                "entity_id": f"input_boolean.gavasah_panic_slot_{i}",
                "ha_id": "",
                "enabled": True,
                "audio_devices": [],
            }
            for i in range(1, NUM_SLOTS + 1)
        ],
        "contacts": [
            {
                "slot": i,
                "label": f"Emergency Contact {i}",
                "phone": "",
                "enabled": True,
            }
            for i in range(1, NUM_SLOTS + 1)
        ],
    }


def load_panic_config():
    with _LOCK:
        raw = None
        restored_from_backup = False
        if os.path.exists(PANIC_CONFIG_FILE):
            try:
                with open(PANIC_CONFIG_FILE, "r", encoding="utf-8") as f:
                    parsed = json.load(f)
                    if isinstance(parsed, dict) and parsed.get("slots"):
                        raw = parsed
            except Exception:
                raw = None

        if raw is None and PANIC_BACKUP_CONFIG_FILE and os.path.exists(PANIC_BACKUP_CONFIG_FILE):
            try:
                with open(PANIC_BACKUP_CONFIG_FILE, "r", encoding="utf-8") as bf:
                    bparsed = json.load(bf)
                    if isinstance(bparsed, dict) and bparsed.get("slots"):
                        raw = bparsed
                        restored_from_backup = True
            except Exception:
                raw = None

        if raw is None:
            raw = _default_config()
        base = _default_config()

        raw_slots = {int(s.get("slot")): s for s in (raw.get("slots") or []) if isinstance(s, dict) and s.get("slot")}
        merged_slots = []
        for i in range(1, NUM_SLOTS + 1):
            dflt = base["slots"][i - 1]
            cur = raw_slots.get(i, {})
            rname = str(cur.get("room_name") or dflt["room_name"]).strip()[:60] or dflt["room_name"]
            raw_msg = str(cur.get("message") or "").strip()[:400]
            if not raw_msg or _LEGACY_DEFAULT_RE.match(raw_msg):
                msg = _default_message(rname)
            else:
                msg = raw_msg
            eid = str(cur.get("entity_id") or dflt["entity_id"]).strip()
            raw_audio = cur.get("audio_devices")
            audio_list = []
            if isinstance(raw_audio, list):
                seen_a = set()
                for a in raw_audio:
                    ae = str(a or "").strip()
                    if ae and ae not in seen_a:
                        seen_a.add(ae)
                        audio_list.append(ae)
            merged_slots.append({
                "slot": i,
                "room_name": rname,
                "message": msg,
                "entity_id": eid,
                "ha_id": str(cur.get("ha_id") or "").strip(),
                "enabled": bool(cur.get("enabled", True)),
                "audio_devices": audio_list,
            })

        raw_contacts = {int(c.get("slot")): c for c in (raw.get("contacts") or []) if isinstance(c, dict) and c.get("slot")}
        merged_contacts = []
        for i in range(1, NUM_SLOTS + 1):
            dflt = base["contacts"][i - 1]
            cur = raw_contacts.get(i, {})
            merged_contacts.append({
                "slot": i,
                "label": str(cur.get("label") or "").strip()[:48] or dflt["label"],
                "phone": str(cur.get("phone") or "").strip()[:24],
                "enabled": bool(cur.get("enabled", True)),
            })

        cfg = {
            "house_name": str(raw.get("house_name") or "").strip()[:80],
            "slots": merged_slots,
            "contacts": merged_contacts,
        }
        if not os.path.exists(PANIC_CONFIG_FILE) or restored_from_backup:
            try:
                save_panic_config(cfg)
            except Exception:
                pass
        return cfg


def save_panic_config(cfg):
    with _LOCK:
        _save_json_atomic(PANIC_CONFIG_FILE, cfg)
        if PANIC_BACKUP_CONFIG_FILE:
            try:
                _save_json_atomic(PANIC_BACKUP_CONFIG_FILE, cfg)
            except Exception:
                pass


def load_panic_state():
    with _LOCK:
        st = _load_json(PANIC_STATE_FILE, {"history": [], "slot_meta": {}})
        if not isinstance(st.get("history"), list):
            st["history"] = []
        if not isinstance(st.get("slot_meta"), dict):
            st["slot_meta"] = {}
        return st


def save_panic_state(st):
    with _LOCK:
        _save_json_atomic(PANIC_STATE_FILE, st)


def _ha_http(endpoint, method="GET", payload=None, timeout=5):
    token = os.environ.get("SUPERVISOR_TOKEN", "") or SUPERVISOR_TOKEN
    if not token:
        return False, {"error": "no_supervisor_token"}
    url = f"{SUPERVISOR_URL}/{endpoint.lstrip('/')}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            obj = json.loads(raw) if raw else {}
            if isinstance(obj, dict) and "data" in obj and endpoint.startswith("core/") is False:
                return True, obj.get("data")
            return True, obj
    except Exception as e:
        return False, {"error": str(e)}


def _ws_exchange(requests_list, timeout=6):
    """Executes one or more authenticated Home Assistant WebSocket API commands."""
    token = os.environ.get("SUPERVISOR_TOKEN", "") or SUPERVISOR_TOKEN
    if not token:
        return []
    import websocket
    ws = websocket.create_connection("ws://supervisor/core/websocket", timeout=timeout)
    try:
        hello = json.loads(ws.recv())
        if hello.get("type") != "auth_required":
            return []
        ws.send(json.dumps({"type": "auth", "access_token": token}))
        auth_ok = json.loads(ws.recv())
        if auth_ok.get("type") != "auth_ok":
            return []
        results = []
        for idx, req_obj in enumerate(requests_list, start=1):
            msg = dict(req_obj)
            msg["id"] = idx
            ws.send(json.dumps(msg))
            while True:
                resp = json.loads(ws.recv())
                if resp.get("id") == idx:
                    results.append(resp)
                    break
        return results
    finally:
        try:
            ws.close()
        except Exception:
            pass


def ensure_ha_panic_entities(log_fn=None):
    """
    Ensures all 10 separate panic toggle helpers exist in Home Assistant Core
    with predictable entity IDs (`input_boolean.gavasah_panic_slot_1..10`)
    and slot-specific display names (`Panic Alert - <Room/Label>`).
    """
    with _HA_SYNC_LOCK:
        return _ensure_ha_panic_entities_unlocked(log_fn=log_fn)


def _ensure_ha_panic_entities_unlocked(log_fn=None):
    cfg = load_panic_config()
    changed = False

    # Try native storage input_boolean helper collection over HA WebSocket API
    ws_ok = False
    try:
        res_list = _ws_exchange([{"type": "input_boolean/list"}])
        if res_list and res_list[0].get("success"):
            ws_ok = True
            existing = res_list[0].get("result") or []
            by_id = {str(it.get("id")): it for it in existing if it.get("id")}
            by_slug = {f"input_boolean.{str(it.get('id'))}": it for it in existing if it.get("id")}

            for slot in cfg["slots"]:
                eid = slot["entity_id"]
                desired_name = f"Panic Alert - {slot['room_name']}"
                ha_item = by_id.get(slot["ha_id"]) or by_slug.get(eid)

                if not ha_item:
                    # Create with slug name first so HA assigns deterministic entity_id
                    slug_name = eid.split(".", 1)[-1]
                    c_res = _ws_exchange([{
                        "type": "input_boolean/create",
                        "name": slug_name,
                        "icon": "mdi:alarm-light",
                    }])
                    if c_res and c_res[0].get("success"):
                        ha_item = c_res[0].get("result") or {}
                        slot["ha_id"] = str(ha_item.get("id") or slug_name)
                        slot["entity_id"] = f"input_boolean.{slot['ha_id']}"
                        changed = True

                if ha_item:
                    hid = str(ha_item.get("id") or slot["ha_id"])
                    if slot["ha_id"] != hid:
                        slot["ha_id"] = hid
                        changed = True
                    target_eid = f"input_boolean.{hid}"
                    if slot["entity_id"] != target_eid:
                        slot["entity_id"] = target_eid
                        changed = True
                    if ha_item.get("name") != desired_name or ha_item.get("icon") != "mdi:alarm-light":
                        _ws_exchange([{
                            "type": "input_boolean/update",
                            "input_boolean_id": hid,
                            "name": desired_name,
                            "icon": "mdi:alarm-light",
                        }])
    except Exception as e:
        if log_fn:
            log_fn(f"[Panic Alert] WebSocket input_boolean sync note: {e}")

    if changed:
        # Apply ONLY ha_id / entity_id sync atomically so concurrent user edits cannot be overwritten
        ha_map = {int(s["slot"]): (s["ha_id"], s["entity_id"]) for s in cfg["slots"]}
        with _LOCK:
            fresh_cfg = load_panic_config()
            for fs in fresh_cfg["slots"]:
                hid_pair = ha_map.get(int(fs["slot"]))
                if hid_pair:
                    fs["ha_id"], fs["entity_id"] = hid_pair
            save_panic_config(fresh_cfg)
            cfg = fresh_cfg

    # REST state fallback for test/core-without-helper setups so entity always shows cleanly
    if not ws_ok:
        ok_all, all_states = _ha_http("core/api/states")
        by_eid = {s.get("entity_id"): s for s in (all_states if ok_all and isinstance(all_states, list) else []) if isinstance(s, dict)}
        for slot in cfg["slots"]:
            eid = slot["entity_id"]
            cur = by_eid.get(eid)
            cur_st = (cur or {}).get("state", "off")
            desired_name = f"Panic Alert - {slot['room_name']}"
            if not cur or (cur.get("attributes") or {}).get("friendly_name") != desired_name:
                _ha_http(
                    f"core/api/states/{eid}",
                    method="POST",
                    payload={
                        "state": cur_st if cur_st in ("on", "off") else "off",
                        "attributes": {
                            "friendly_name": desired_name,
                            "icon": "mdi:alarm-light",
                            "editable": True,
                            "gavasah_panic_slot": slot["slot"],
                            "room_name": slot["room_name"],
                            "emergency_message": slot.get("message") or _default_message(slot["room_name"]),
                        },
                    },
                )
    return cfg


def _get_live_entity_map():
    ok, states = _ha_http("core/api/states")
    if not ok or not isinstance(states, list):
        return {}
    return {s.get("entity_id"): s for s in states if isinstance(s, dict) and s.get("entity_id")}


_AUDIBLE_SWITCH_RE = re.compile(r"(bell|chime|siren|buzzer|horn|strobe|alarm|ringer|sounder|speaker)", re.I)
_NON_AUDIBLE_NOISE_RE = re.compile(r"(child_lock|indicator|status_led|backlight|mute|schedule|auto_ip|_enable$|_enabled$)", re.I)
_AUDIO_SCRIPT_RE = re.compile(r"(panic|alarm|siren|chime|bell|announce|tts|alert|sound)", re.I)


def _inspect_ha_audio_capabilities(states_list=None, services_list=None):
    """Collects HA service & entity capabilities (TTS engines, Alexa notify, media players, sirens, bells)."""
    if states_list is None:
        ok_st, raw_st = _ha_http("core/api/states")
        states_list = raw_st if (ok_st and isinstance(raw_st, list)) else []
    if services_list is None:
        ok_sv, raw_sv = _ha_http("core/api/services")
        services_list = raw_sv if (ok_sv and isinstance(raw_sv, list)) else []

    tts_entities = []
    tts_speak = False
    tts_say_services = []
    notify_services = []
    has_alexa_notify = False
    alexa_slugs = set()

    for st in states_list:
        if not isinstance(st, dict):
            continue
        eid = str(st.get("entity_id") or "")
        if eid.startswith("tts.") and str(st.get("state") or "").lower() != "unavailable":
            tts_entities.append(eid)

    for dom_entry in services_list:
        if not isinstance(dom_entry, dict):
            continue
        dom = str(dom_entry.get("domain") or "").strip().lower()
        svcs = dom_entry.get("services") or {}
        if not isinstance(svcs, dict):
            continue
        if dom == "tts":
            if "speak" in svcs:
                tts_speak = True
            for sname in svcs.keys():
                if sname.endswith("_say"):
                    tts_say_services.append(sname)
        elif dom == "notify":
            for sname in svcs.keys():
                notify_services.append(sname)
                if sname == "alexa_media":
                    has_alexa_notify = True
                elif sname.startswith("alexa_media_"):
                    has_alexa_notify = True
                    alexa_slugs.add(sname[len("alexa_media_"):].lower())

    return {
        "states": states_list,
        "tts_entities": tts_entities,
        "tts_speak": tts_speak,
        "tts_say_services": tts_say_services,
        "notify_services": notify_services,
        "has_alexa_notify": has_alexa_notify,
        "alexa_slugs": alexa_slugs,
    }


def discover_audible_devices(states_list=None, services_list=None):
    """
    Lists all Home Assistant entities/services on the gateway that can play
    audible emergency notifications automatically (speakers/media_player, Alexa,
    sirens, smart bells/chimes, and alert scripts/notify targets).
    """
    caps = _inspect_ha_audio_capabilities(states_list=states_list, services_list=services_list)
    devices = []
    seen = set()
    mp_slugs = set()

    for st in caps["states"]:
        if not isinstance(st, dict):
            continue
        eid = str(st.get("entity_id") or "").strip()
        if not eid or "." not in eid or eid.startswith("input_boolean.gavasah_panic_slot_"):
            continue
        domain, obj_slug = eid.split(".", 1)
        attrs = st.get("attributes") or {}
        fname = str(attrs.get("friendly_name") or eid).strip()
        state_val = str(st.get("state") or "unknown").lower()

        kind = None
        method = None
        order = 9

        if domain == "media_player":
            mp_slugs.add(obj_slug.lower())
            is_alexa = (
                obj_slug.lower() in caps["alexa_slugs"]
                or "alexa" in eid.lower()
                or "echo" in eid.lower()
                or "alexa_media" in str(attrs).lower()
            )
            if is_alexa and caps["has_alexa_notify"]:
                kind = "Alexa Speaker"
                method = "alexa_tts"
                order = 1
            else:
                dclass = str(attrs.get("device_class") or "").lower()
                kind = "TV / Media" if dclass == "tv" else "Speaker / Media Player"
                method = "media_tts"
                order = 2
        elif domain == "siren":
            kind = "Siren / Alarm"
            method = "siren"
            order = 0
        elif domain in ("switch", "button"):
            combined = f"{eid} {fname}"
            if _AUDIBLE_SWITCH_RE.search(combined) and not _NON_AUDIBLE_NOISE_RE.search(combined):
                kind = "Bell / Chime" if re.search(r"(bell|chime|ringer)", combined, re.I) else "Alarm Switch"
                method = domain
                order = 3
        elif domain == "script":
            combined = f"{eid} {fname}"
            if _AUDIO_SCRIPT_RE.search(combined):
                kind = "Alert Script"
                method = "script"
                order = 4

        if kind and eid not in seen:
            seen.add(eid)
            devices.append({
                "entity_id": eid,
                "name": fname,
                "domain": domain,
                "kind": kind,
                "method": method,
                "state": state_val,
                "available": state_val not in ("unavailable", "unknown"),
                "_order": order,
            })

    # Include standalone audio notify services without an identical media_player
    for sname in caps["notify_services"]:
        sl = sname.lower()
        if sl.startswith("alexa_media_") or sl.startswith("tts_") or re.search(r"(speaker|announce|chime|siren)", sl):
            tail = sl[len("alexa_media_"):] if sl.startswith("alexa_media_") else sl
            if tail in mp_slugs:
                continue
            eid = f"notify.{sname}"
            if eid not in seen:
                seen.add(eid)
                pretty = sname.replace("alexa_media_", "Alexa: ").replace("_", " ").title()
                devices.append({
                    "entity_id": eid,
                    "name": pretty,
                    "domain": "notify",
                    "kind": "Alexa Announcement" if sl.startswith("alexa_media") else "Audio Notify",
                    "method": "notify",
                    "state": "ready",
                    "available": True,
                    "_order": 5,
                })

    devices.sort(key=lambda d: (d.get("_order", 9), (d.get("name") or "").lower()))
    for d in devices:
        d.pop("_order", None)
    return devices


def generate_calling_bell_wav():
    """Synthesizes and caches a clear 2-note calling bell ('Ding-Dong') PCM WAV (~1.95s)."""
    global _BELL_WAV_CACHE
    if _BELL_WAV_CACHE is not None:
        return _BELL_WAV_CACHE

    sample_rate = 22050
    dur_sec = 1.95
    num_samples = int(sample_rate * dur_sec)
    buf = io.BytesIO()
    frames = bytearray(num_samples * 2)

    for i in range(num_samples):
        t = i / sample_rate
        val = 0.0
        # First note ("Ding"): E5 (659.25 Hz) starting at t=0.0
        if t < 0.85:
            atk = min(1.0, t / 0.008)
            env1 = atk * math.exp(-4.5 * t)
            val += env1 * (
                0.70 * math.sin(2.0 * math.pi * 659.25 * t)
                + 0.22 * math.sin(2.0 * math.pi * 1318.5 * t)
                + 0.08 * math.sin(2.0 * math.pi * 1977.75 * t)
            )
        # Second note ("Dong"): C5 (523.25 Hz) starting at t=0.48s
        if t >= 0.48:
            t2 = t - 0.48
            atk2 = min(1.0, t2 / 0.008)
            env2 = atk2 * math.exp(-2.6 * t2)
            val += env2 * (
                0.75 * math.sin(2.0 * math.pi * 523.25 * t2)
                + 0.20 * math.sin(2.0 * math.pi * 1046.5 * t2)
                + 0.07 * math.sin(2.0 * math.pi * 1569.75 * t2)
            )
        pcm = max(-32767, min(32767, int(val * 26000)))
        struct.pack_into("<h", frames, i * 2, pcm)

    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(bytes(frames))

    _BELL_WAV_CACHE = buf.getvalue()
    return _BELL_WAV_CACHE


def _get_gateway_lan_ip():
    """Best-effort detection of the gateway's LAN IPv4 address for local media players."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("192.168.1.1", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
        finally:
            s.close()
    except Exception:
        pass
    return ""


def _resolve_bell_wav_url(opts=None):
    override = os.environ.get("PANIC_BELL_WAV_URL", "").strip()
    if override:
        return override
    lan_ip = _get_gateway_lan_ip()
    if lan_ip and not lan_ip.startswith("10.42."):
        return f"http://{lan_ip}:8099/api/panic/bell.wav"
    hub_host = str((opts or {}).get("hub_host") or "dealer.gavasah.com").strip()
    if "gavasah.com" in hub_host:
        return f"https://{hub_host}/api/panic/bell.wav"
    return "https://dealer.gavasah.com/api/panic/bell.wav"


def _interruptible_sleep(seconds, stop_ev=None):
    if stop_ev is not None:
        return stop_ev.wait(timeout=seconds)
    time.sleep(seconds)
    return False


def _dispatch_single_audible(eid, spoken_text, caps, device_meta=None, bell_url="", stop_ev=None):
    """Plays calling bell tone followed by spoken emergency message or alarm on one HA entity."""
    domain = eid.split(".", 1)[0].lower() if "." in eid else ""
    obj_slug = eid.split(".", 1)[1] if "." in eid else eid

    if domain == "siren":
        ok, res = _ha_http("core/api/services/siren/turn_on", method="POST", payload={"entity_id": eid}, timeout=6)
        return ok, ("Siren activated" if ok else str((res or {}).get("error") or "siren.turn_on failed"))

    if domain == "switch":
        ok, res = _ha_http("core/api/services/switch/turn_on", method="POST", payload={"entity_id": eid}, timeout=6)
        return ok, ("Switch chime activated" if ok else str((res or {}).get("error") or "switch.turn_on failed"))

    if domain == "button":
        ok, res = _ha_http("core/api/services/button/press", method="POST", payload={"entity_id": eid}, timeout=6)
        return ok, ("Bell/button pressed" if ok else str((res or {}).get("error") or "button.press failed"))

    if domain == "script":
        ok, res = _ha_http("core/api/services/script/turn_on", method="POST", payload={"entity_id": eid}, timeout=8)
        return ok, ("Alert script executed" if ok else str((res or {}).get("error") or "script.turn_on failed"))

    if domain == "notify":
        is_alexa = "alexa_media" in obj_slug.lower()
        payload = {"message": spoken_text, "data": {"type": "announce"}} if is_alexa else {"message": spoken_text}
        ok, res = _ha_http(f"core/api/services/notify/{obj_slug}", method="POST", payload=payload, timeout=8)
        if not ok and is_alexa:
            ok, res = _ha_http(f"core/api/services/notify/{obj_slug}", method="POST", payload={"message": spoken_text}, timeout=8)
        return ok, ("Audio notification sent" if ok else str((res or {}).get("error") or "notify failed"))

    if domain == "media_player":
        is_alexa = (
            (device_meta and device_meta.get("method") == "alexa_tts")
            or obj_slug.lower() in caps["alexa_slugs"]
            or "alexa" in eid.lower()
            or "echo" in eid.lower()
        )
        # 1. Alexa Media Player path: play Alexa doorbell chime first, then announce message
        if is_alexa and caps["has_alexa_notify"]:
            ok_bell, _ = _ha_http(
                "core/api/services/media_player/play_media",
                method="POST",
                payload={"entity_id": eid, "media_content_id": "amzn_sfx_doorbell_chime_01", "media_content_type": "sound"},
                timeout=6,
            )
            if ok_bell:
                if _interruptible_sleep(2.2, stop_ev):
                    return False, "Cancelled during calling bell"
            for atype in ("announce", "tts"):
                ok, res = _ha_http(
                    "core/api/services/notify/alexa_media",
                    method="POST",
                    payload={"message": spoken_text, "target": [eid], "data": {"type": atype}},
                    timeout=8,
                )
                if ok:
                    return True, f"Calling bell + Alexa {atype} announcement played"

        # Best-effort volume raise + calling bell tone before TTS playback
        _ha_http("core/api/services/media_player/volume_set", method="POST", payload={"entity_id": eid, "volume_level": 0.85}, timeout=3)
        if bell_url:
            ok_chime, _ = _ha_http(
                "core/api/services/media_player/play_media",
                method="POST",
                payload={"entity_id": eid, "media_content_id": bell_url, "media_content_type": "music"},
                timeout=6,
            )
            if ok_chime:
                if _interruptible_sleep(2.2, stop_ev):
                    return False, "Cancelled during calling bell"

        # 2. Modern Home Assistant TTS (tts.speak)
        if caps["tts_speak"] and caps["tts_entities"]:
            tts_eid = caps["tts_entities"][0]
            ok, res = _ha_http(
                "core/api/services/tts/speak",
                method="POST",
                payload={"entity_id": tts_eid, "media_player_entity_id": eid, "message": spoken_text, "cache": True},
                timeout=8,
            )
            if ok:
                return True, f"Calling bell + TTS spoken via {tts_eid}"

        # 3. Legacy HA TTS services (google_translate_say / cloud_say / etc.)
        preferred_says = sorted(
            caps["tts_say_services"],
            key=lambda s: (0 if "cloud" in s else (1 if "google" in s else 2), s),
        )
        for say_svc in preferred_says:
            ok, res = _ha_http(
                f"core/api/services/tts/{say_svc}",
                method="POST",
                payload={"entity_id": eid, "message": spoken_text},
                timeout=8,
            )
            if ok:
                return True, f"Calling bell + TTS spoken via tts.{say_svc}"

        # 4. Final fallback via Alexa notify even if entity name was renamed
        if caps["has_alexa_notify"]:
            ok, res = _ha_http(
                "core/api/services/notify/alexa_media",
                method="POST",
                payload={"message": spoken_text, "target": [eid], "data": {"type": "announce"}},
                timeout=8,
            )
            if ok:
                return True, "Calling bell + Alexa announcement played"

        return False, "No compatible TTS or Alexa service available in Home Assistant"

    return False, f"Unsupported audible domain: {domain}"


def trigger_audible_notifications(slot_obj, house_name, opts=None, stop_ev=None, log_fn=None):
    """Plays calling bell tone + emergency message across all selected devices for the triggered room."""
    raw_sel = slot_obj.get("audio_devices") or []
    selected = []
    seen = set()
    for a in raw_sel:
        ae = str(a or "").strip()
        if ae and ae not in seen:
            seen.add(ae)
            selected.append(ae)

    if not selected:
        return {"requested": 0, "played": 0, "results": []}

    room_name = slot_obj.get("room_name") or f"Room {slot_obj.get('slot')}"
    # Play exact text configured in "Emergency WhatsApp Message & Audible Devices" box after the calling bell
    spoken = str(slot_obj.get("message") or "").strip() or _default_message(room_name)
    bell_url = _resolve_bell_wav_url(opts)

    caps = _inspect_ha_audio_capabilities()
    discovered_map = {d["entity_id"]: d for d in discover_audible_devices(states_list=caps["states"], services_list=None)}

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(selected))) as pool:
        futs = {
            pool.submit(_dispatch_single_audible, eid, spoken, caps, discovered_map.get(eid), bell_url, stop_ev): eid
            for eid in selected
        }
        for fut in concurrent.futures.as_completed(futs):
            eid = futs[fut]
            try:
                ok, detail = fut.result()
            except Exception as ex:
                ok, detail = False, str(ex)
            results.append({"entity_id": eid, "ok": ok, "detail": detail})

    played = sum(1 for r in results if r["ok"])
    if log_fn:
        log_fn(f"[{'✓' if played else '!'}] [Panic Audio] Room '{room_name}': calling bell + message played on {played}/{len(selected)} device(s).")
    return {"requested": len(selected), "played": played, "results": results}


def _stop_audio_loop(slot_num):
    with _AUDIO_LOOP_LOCK:
        ev = _AUDIO_LOOP_STOPS.pop(int(slot_num), None)
        if ev is not None:
            ev.set()


def _is_slot_active_in_ha(eid):
    ok, st_obj = _ha_http(f"core/api/states/{eid}", timeout=4)
    if ok and isinstance(st_obj, dict) and st_obj.get("state") is not None:
        return str(st_obj.get("state")).lower() == "on"
    return _LAST_ENTITY_STATES.get(eid) == "on"


def _start_audio_repeat_loop(slot_num, opts, house_name, log_fn=None):
    """
    Runs immediate audible playback and repeats every AUDIO_LOOP_INTERVAL_SEC (30s)
    measured from the start of each loop until the slot's trigger entity turns OFF.
    Returns (first_cycle_event, first_cycle_result_box).
    """
    slot_num = int(slot_num)
    _stop_audio_loop(slot_num)
    stop_ev = threading.Event()
    with _AUDIO_LOOP_LOCK:
        _AUDIO_LOOP_STOPS[slot_num] = stop_ev

    first_done = threading.Event()
    first_box = {"res": {"requested": 0, "played": 0, "results": []}}

    def _runner():
        cycle = 0
        try:
            while not stop_ev.is_set():
                cycle_start = time.monotonic()
                cfg = load_panic_config()
                cur_slot = next((x for x in cfg["slots"] if x["slot"] == slot_num), None)
                if not cur_slot or not cur_slot.get("enabled", True) or not cur_slot.get("audio_devices"):
                    break
                eid = cur_slot["entity_id"]
                if cycle > 0 and not _is_slot_active_in_ha(eid):
                    break

                res = trigger_audible_notifications(cur_slot, house_name, opts=opts, stop_ev=stop_ev, log_fn=log_fn)
                if cycle == 0:
                    first_box["res"] = res
                    first_done.set()

                cycle += 1
                elapsed = time.monotonic() - cycle_start
                wait_sec = max(0.0, AUDIO_LOOP_INTERVAL_SEC - elapsed)
                if stop_ev.wait(timeout=wait_sec):
                    break
        finally:
            if not first_done.is_set():
                first_done.set()
            with _AUDIO_LOOP_LOCK:
                if _AUDIO_LOOP_STOPS.get(slot_num) is stop_ev:
                    _AUDIO_LOOP_STOPS.pop(slot_num, None)

    threading.Thread(target=_runner, daemon=True, name=f"PanicAudioLoop-{slot_num}").start()
    return first_done, first_box


def _silence_slot_sirens(slot_obj):
    """Silences any selected siren entities when a panic slot is turned OFF."""
    for eid in (slot_obj.get("audio_devices") or []):
        if str(eid).startswith("siren."):
            _ha_http("core/api/services/siren/turn_off", method="POST", payload={"entity_id": eid}, timeout=5)


def dispatch_panic_whatsapp(opts, slot_obj, trigger_source="ha_toggle", default_house_name="", log_fn=None):
    """
    Dispatches an emergency WhatsApp alert ONLY to the gateway's 10 emergency
    mobile number slots via Hub /api/panic_alert. Dealers, integrators, and
    manufacturer numbers are strictly excluded.
    """
    cfg = load_panic_config()
    house_name, _, _ = _resolve_house_name(cfg, opts, default_house_name=default_house_name)

    # Launch audible loop (Cycle 1 immediately, then every 60s from cycle start until turned OFF)
    audio_done_ev = None
    audio_box = None
    if slot_obj.get("audio_devices"):
        audio_done_ev, audio_box = _start_audio_repeat_loop(slot_obj["slot"], opts, house_name, log_fn=log_fn)

    raw_recipients = []
    seen = set()
    for c in cfg["contacts"]:
        if not c.get("enabled", True):
            continue
        norm = normalize_phone(c.get("phone"))
        if len(norm) >= 10 and norm not in seen:
            seen.add(norm)
            raw_recipients.append({"slot": c["slot"], "label": c.get("label", ""), "phone": norm})

    now_ts = int(time.time())
    room_name = slot_obj.get("room_name") or f"Room {slot_obj.get('slot')}"
    slot_num = int(slot_obj.get("slot") or 0)
    custom_message = str(slot_obj.get("message") or "").strip() or _default_message(room_name)

    def _collect_audio():
        if not audio_done_ev:
            return {"requested": 0, "played": 0, "results": []}
        audio_done_ev.wait(timeout=15)
        return (audio_box or {}).get("res") or {"requested": len(slot_obj.get("audio_devices") or []), "played": 0, "results": []}

    if not raw_recipients:
        audio_res = _collect_audio()
        if audio_res["requested"] > 0 and audio_res["played"] > 0:
            st_label = "sent"
            detail = f"Audible alerts played on {audio_res['played']}/{audio_res['requested']} device(s) (no WhatsApp numbers configured)."
        else:
            st_label = "no_contacts"
            detail = "Panic triggered, but no emergency mobile numbers are saved yet in the 10 contact slots."
            if audio_res["requested"] > 0:
                detail += f" Audio: {audio_res['played']}/{audio_res['requested']} played."
        rec = {
            "ts": now_ts,
            "slot": slot_num,
            "house_name": house_name,
            "room_name": room_name,
            "message": custom_message,
            "entity_id": slot_obj.get("entity_id", ""),
            "trigger_source": trigger_source,
            "recipients_count": 0,
            "sent_count": 0,
            "audio_requested": audio_res["requested"],
            "audio_played": audio_res["played"],
            "status": st_label,
            "detail": detail,
        }
        _record_panic_event(rec)
        if log_fn:
            log_fn(f"[!] [Panic Alert] {house_name} / Slot {slot_num} '{room_name}' -> {detail}")
        return rec

    client_id = str((opts or {}).get("client_id") or "").strip()
    auth_key = str((opts or {}).get("auth_key") or "").strip()
    hub_host = str((opts or {}).get("hub_host") or "dealer.gavasah.com").strip()

    payload = {
        "client_id": client_id,
        "auth_key": auth_key,
        "slot": slot_num,
        "house_name": house_name,
        "room_name": room_name,
        "message": custom_message,
        "entity_id": slot_obj.get("entity_id", ""),
        "trigger_source": trigger_source,
        "triggered_at": now_ts,
        "recipients": [r["phone"] for r in raw_recipients],
    }

    endpoints = [
        "https://dealer.gavasah.com/api/panic_alert",
        f"https://{hub_host}/api/panic_alert",
        f"http://{hub_host}:3000/api/panic_alert",
    ]
    ctx = ssl._create_unverified_context()
    body_bytes = json.dumps(payload).encode("utf-8")

    ok_hub = False
    hub_res = {}
    last_err = ""
    for ep in endpoints:
        req = urllib.request.Request(ep, data=body_bytes, headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=15) as resp:
                if resp.status in (200, 201):
                    hub_res = json.loads(resp.read().decode("utf-8") or "{}")
                    ok_hub = True
                    break
        except Exception as ex:
            last_err = str(ex)

    audio_res = _collect_audio()
    sent_cnt = int(hub_res.get("sent_count") or 0) if ok_hub else 0
    st_label = "sent" if ((ok_hub and sent_cnt > 0) or audio_res["played"] > 0) else "error"
    wa_detail = (
        f"WhatsApp sent to {sent_cnt}/{len(raw_recipients)} number(s)"
        if ok_hub and sent_cnt > 0
        else (hub_res.get("error") or last_err or "WhatsApp offline/failed")
    )
    if audio_res["requested"] > 0:
        detail = f"{wa_detail} | Audible alerts: {audio_res['played']}/{audio_res['requested']} device(s)"
    else:
        detail = wa_detail + "."

    rec = {
        "ts": now_ts,
        "slot": slot_num,
        "house_name": house_name,
        "room_name": room_name,
        "message": custom_message,
        "entity_id": slot_obj.get("entity_id", ""),
        "trigger_source": trigger_source,
        "recipients_count": len(raw_recipients),
        "sent_count": sent_cnt,
        "audio_requested": audio_res["requested"],
        "audio_played": audio_res["played"],
        "status": st_label,
        "detail": detail,
    }
    _record_panic_event(rec)
    if log_fn:
        log_fn(f"[{'✓' if st_label == 'sent' else '!'}] [Panic Alert] Room '{room_name}' (Slot {slot_num}) -> {detail}")
    return rec


def _record_panic_event(rec):
    st = load_panic_state()
    st["history"].insert(0, rec)
    del st["history"][30:]
    st["slot_meta"][str(rec["slot"])] = {
        "last_triggered_ts": rec["ts"],
        "last_status": rec["status"],
        "last_detail": rec["detail"],
    }
    save_panic_state(st)


def _handle_panic_transition(slot_obj, new_state, opts, source="ha_state_change", default_house_name="", log_fn=None):
    slot_num = int(slot_obj["slot"])
    eid = slot_obj["entity_id"]
    with _DEDUP_LOCK:
        prev = _LAST_ENTITY_STATES.get(eid)
        _LAST_ENTITY_STATES[eid] = new_state
        if new_state != "on":
            if new_state == "off":
                _stop_audio_loop(slot_num)
                _silence_slot_sirens(slot_obj)
            return None
        if not slot_obj.get("enabled", True):
            return None
        if prev == "on" and source != "addon_ui":
            return None
        now_m = time.monotonic()
        if (now_m - _LAST_TRIGGER_MONO.get(slot_num, 0)) < 5.0:
            return None
        _LAST_TRIGGER_MONO[slot_num] = now_m

    return dispatch_panic_whatsapp(opts, slot_obj, trigger_source=source, default_house_name=default_house_name, log_fn=log_fn)


def get_panic_status(opts=None, default_house_name=""):
    cfg = load_panic_config()
    st = load_panic_state()
    live_map = _get_live_entity_map()
    slot_meta = st.get("slot_meta") or {}
    house_name, dealer_house_name, house_overridden = _resolve_house_name(cfg, opts, default_house_name=default_house_name)

    enriched_slots = []
    active_count = 0
    for s in cfg["slots"]:
        eid = s["entity_id"]
        live_obj = live_map.get(eid) or {}
        live_state = str(live_obj.get("state") or _LAST_ENTITY_STATES.get(eid) or "off").lower()
        is_on = (live_state == "on")
        if is_on:
            active_count += 1
        meta = slot_meta.get(str(s["slot"])) or {}
        enriched_slots.append({
            **s,
            "state": "on" if is_on else "off",
            "last_triggered_ts": meta.get("last_triggered_ts", 0),
            "last_status": meta.get("last_status", ""),
            "last_detail": meta.get("last_detail", ""),
        })

    configured_contacts = sum(1 for c in cfg["contacts"] if c.get("enabled", True) and len(normalize_phone(c.get("phone"))) >= 10)
    avail_audio = discover_audible_devices(states_list=list(live_map.values()) if live_map else None)
    return {
        "house_name": house_name,
        "dealer_house_name": dealer_house_name,
        "house_name_overridden": house_overridden,
        "slots": enriched_slots,
        "contacts": cfg["contacts"],
        "available_audio_devices": avail_audio,
        "history": st.get("history", []),
        "active_count": active_count,
        "configured_contacts": configured_contacts,
        "isolation_policy": "private_emergency_only",
    }


def save_panic_settings(payload, opts=None, default_house_name="", log_fn=None):
    with _LOCK:
        cfg = load_panic_config()

        if "house_name" in payload:
            in_house = str(payload.get("house_name") or "").strip()[:80]
            dealer_def = str(default_house_name or "").strip()
            if not in_house or (dealer_def and in_house == dealer_def):
                cfg["house_name"] = ""
            else:
                cfg["house_name"] = in_house

        in_slots = payload.get("slots")
        if isinstance(in_slots, list):
            by_num = {int(s.get("slot")): s for s in in_slots if isinstance(s, dict) and s.get("slot")}
            for s in cfg["slots"]:
                upd = by_num.get(s["slot"])
                if upd:
                    old_rname = s["room_name"]
                    rname = str(upd.get("room_name") or "").strip()[:60]
                    room_changed = bool(rname and rname != old_rname)
                    if rname:
                        s["room_name"] = rname
                    if "message" in upd:
                        msg = str(upd.get("message") or "").strip()[:400]
                        if not msg or (room_changed and msg == _default_message(old_rname)):
                            s["message"] = _default_message(s["room_name"])
                        else:
                            s["message"] = msg
                    elif room_changed and (not s.get("message") or s.get("message") == _default_message(old_rname)):
                        s["message"] = _default_message(s["room_name"])
                    if "audio_devices" in upd and isinstance(upd["audio_devices"], list):
                        clean_audio = []
                        seen_a = set()
                        for ae in upd["audio_devices"]:
                            aes = str(ae or "").strip()[:120]
                            if aes and aes not in seen_a:
                                seen_a.add(aes)
                                clean_audio.append(aes)
                        s["audio_devices"] = clean_audio
                    if "enabled" in upd:
                        s["enabled"] = bool(upd["enabled"])

        in_contacts = payload.get("contacts")
        if isinstance(in_contacts, list):
            by_c = {int(c.get("slot")): c for c in in_contacts if isinstance(c, dict) and c.get("slot")}
            for c in cfg["contacts"]:
                upd = by_c.get(c["slot"])
                if upd:
                    if "label" in upd:
                        c["label"] = str(upd.get("label") or "").strip()[:48] or f"Emergency Contact {c['slot']}"
                    if "phone" in upd:
                        c["phone"] = str(upd.get("phone") or "").strip()[:24]
                    if "enabled" in upd:
                        c["enabled"] = bool(upd["enabled"])

        save_panic_config(cfg)
    try:
        ensure_ha_panic_entities(log_fn=log_fn)
    except Exception:
        pass
    return True, {"ok": True, **get_panic_status(opts=opts, default_house_name=default_house_name)}


def set_panic_slot_state(slot_num, turn_on, load_opts_fn=None, default_house_name="", log_fn=None):
    slot_num = int(slot_num)
    if slot_num < 1 or slot_num > NUM_SLOTS:
        return False, {"error": f"Invalid panic slot {slot_num}"}

    cfg = load_panic_config()
    slot_obj = next((s for s in cfg["slots"] if s["slot"] == slot_num), None)
    if not slot_obj:
        return False, {"error": "Slot not found"}

    eid = slot_obj["entity_id"]
    service = "turn_on" if turn_on else "turn_off"
    ok_svc, _ = _ha_http(f"core/api/services/input_boolean/{service}", method="POST", payload={"entity_id": eid})
    if not ok_svc:
        _ha_http(
            f"core/api/states/{eid}",
            method="POST",
            payload={
                "state": "on" if turn_on else "off",
                "attributes": {
                    "friendly_name": f"Panic Alert - {slot_obj['room_name']}",
                    "icon": "mdi:alarm-light",
                    "editable": True,
                    "gavasah_panic_slot": slot_obj["slot"],
                    "room_name": slot_obj["room_name"],
                },
            },
        )

    opts = load_opts_fn() if callable(load_opts_fn) else {}
    rec = _handle_panic_transition(
        slot_obj,
        "on" if turn_on else "off",
        opts,
        source="addon_ui",
        default_house_name=default_house_name,
        log_fn=log_fn,
    )
    status = get_panic_status(opts, default_house_name=default_house_name)
    return True, {"ok": True, "triggered": rec, **status}


def reset_all_panic_slots(load_opts_fn=None, default_house_name="", log_fn=None):
    cfg = load_panic_config()
    for s in cfg["slots"]:
        eid = s["entity_id"]
        ok_svc, _ = _ha_http("core/api/services/input_boolean/turn_off", method="POST", payload={"entity_id": eid})
        if not ok_svc:
            _ha_http(
                f"core/api/states/{eid}",
                method="POST",
                payload={
                    "state": "off",
                    "attributes": {
                        "friendly_name": f"Panic Alert - {s['room_name']}",
                        "icon": "mdi:alarm-light",
                        "editable": True,
                        "gavasah_panic_slot": s["slot"],
                        "room_name": s["room_name"],
                    },
                },
            )
        with _DEDUP_LOCK:
            _LAST_ENTITY_STATES[eid] = "off"
        _stop_audio_loop(s["slot"])
        _silence_slot_sirens(s)
    opts = load_opts_fn() if callable(load_opts_fn) else {}
    return True, {"ok": True, **get_panic_status(opts, default_house_name=default_house_name)}


def start_panic_loop(is_activated_fn, load_opts_fn, default_house_fn=None, log_fn=None):
    """
    Starts real-time HA WebSocket state_changed subscription + 2s REST fallback poller
    so any panic toggle switched ON in Home Assistant fires WhatsApp alerts within <1s.
    """
    global _STARTED
    if _STARTED:
        return
    _STARTED = True

    def _seed_states():
        cfg = ensure_ha_panic_entities(log_fn=log_fn)
        live = _get_live_entity_map()
        with _DEDUP_LOCK:
            for s in cfg["slots"]:
                eid = s["entity_id"]
                _LAST_ENTITY_STATES[eid] = str((live.get(eid) or {}).get("state") or "off").lower()

    def _poll_fallback_worker():
        # Wait briefly for HA Core to initialize
        time.sleep(2)
        try:
            _seed_states()
        except Exception:
            pass
        tick = 0
        while True:
            try:
                if is_activated_fn():
                    cfg = load_panic_config()
                    by_eid = {s["entity_id"]: s for s in cfg["slots"]}
                    live = _get_live_entity_map()
                    opts = load_opts_fn() if callable(load_opts_fn) else {}
                    for eid, s in by_eid.items():
                        cur = str((live.get(eid) or {}).get("state") or "").lower()
                        if cur in ("on", "off"):
                            prev = _LAST_ENTITY_STATES.get(eid)
                            if prev != cur:
                                d_house = default_house_fn() if callable(default_house_fn) else ""
                                _handle_panic_transition(s, cur, opts, source="ha_poll", default_house_name=d_house, log_fn=log_fn)
                    tick += 1
                    if tick % 30 == 0:
                        ensure_ha_panic_entities(log_fn=log_fn)
            except Exception:
                pass
            time.sleep(2)

    def _ws_listener_worker():
        time.sleep(3)
        while True:
            try:
                token = os.environ.get("SUPERVISOR_TOKEN", "") or SUPERVISOR_TOKEN
                if not token or not is_activated_fn():
                    time.sleep(5)
                    continue
                import websocket
                ws = websocket.create_connection("ws://supervisor/core/websocket", timeout=35)
                try:
                    hello = json.loads(ws.recv())
                    if hello.get("type") != "auth_required":
                        time.sleep(4)
                        continue
                    ws.send(json.dumps({"type": "auth", "access_token": token}))
                    auth_ok = json.loads(ws.recv())
                    if auth_ok.get("type") != "auth_ok":
                        time.sleep(5)
                        continue
                    ws.send(json.dumps({"id": 1, "type": "subscribe_events", "event_type": "state_changed"}))
                    while True:
                        raw = ws.recv()
                        if not raw:
                            break
                        msg = json.loads(raw)
                        if msg.get("type") != "event":
                            continue
                        ev = (msg.get("event") or {}).get("data") or {}
                        eid = ev.get("entity_id") or ""
                        if not eid:
                            continue
                        cfg = load_panic_config()
                        slot_obj = next((s for s in cfg["slots"] if s["entity_id"] == eid), None)
                        if not slot_obj:
                            continue
                        ns = str(((ev.get("new_state") or {}).get("state")) or "").lower()
                        os_st = str(((ev.get("old_state") or {}).get("state")) or "").lower()
                        if ns in ("on", "off") and ns != os_st:
                            opts = load_opts_fn() if callable(load_opts_fn) else {}
                            d_house = default_house_fn() if callable(default_house_fn) else ""
                            _handle_panic_transition(slot_obj, ns, opts, source="ha_dashboard", default_house_name=d_house, log_fn=log_fn)
                finally:
                    try:
                        ws.close()
                    except Exception:
                        pass
            except Exception:
                time.sleep(4)

    threading.Thread(target=_poll_fallback_worker, daemon=True, name="GavasahPanicPoller").start()
    threading.Thread(target=_ws_listener_worker, daemon=True, name="GavasahPanicWS").start()
