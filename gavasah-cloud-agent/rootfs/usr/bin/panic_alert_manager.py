#!/usr/bin/env python3
"""
GAVASAH Cloud Agent - Panic Alert System Manager.
Manages 10 editable Home Assistant panic toggle entities (one per room)
and 10 isolated emergency mobile notification slots.
Alerts triggered here dispatch ONLY to the 10 gateway-configured numbers
and never notify dealers, integrators, or manufacturer contacts.
"""
import datetime
import json
import os
import re
import ssl
import threading
import time
import urllib.request

PANIC_CONFIG_FILE = os.environ.get("PANIC_CONFIG_FILE", "/data/panic_alert_config.json")
PANIC_STATE_FILE = os.environ.get("PANIC_STATE_FILE", "/data/panic_alert_state.json")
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
    tmp = f"{path}.tmp.{os.getpid()}"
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
        raw = _load_json(PANIC_CONFIG_FILE, _default_config())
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
            merged_slots.append({
                "slot": i,
                "room_name": rname,
                "message": msg,
                "entity_id": eid,
                "ha_id": str(cur.get("ha_id") or "").strip(),
                "enabled": bool(cur.get("enabled", True)),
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
        if not os.path.exists(PANIC_CONFIG_FILE):
            try:
                _save_json_atomic(PANIC_CONFIG_FILE, cfg)
            except Exception:
                pass
        return cfg


def save_panic_config(cfg):
    with _LOCK:
        _save_json_atomic(PANIC_CONFIG_FILE, cfg)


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
        save_panic_config(cfg)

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


def dispatch_panic_whatsapp(opts, slot_obj, trigger_source="ha_toggle", default_house_name="", log_fn=None):
    """
    Dispatches an emergency WhatsApp alert ONLY to the gateway's 10 emergency
    mobile number slots via Hub /api/panic_alert. Dealers, integrators, and
    manufacturer numbers are strictly excluded.
    """
    cfg = load_panic_config()
    house_name, _, _ = _resolve_house_name(cfg, opts, default_house_name=default_house_name)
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

    if not raw_recipients:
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
            "status": "no_contacts",
            "detail": "Panic triggered, but no emergency mobile numbers are saved yet in the 10 contact slots.",
        }
        _record_panic_event(rec)
        if log_fn:
            log_fn(f"[!] [Panic Alert] {house_name} / Slot {slot_num} '{room_name}' triggered, but 0 emergency mobile numbers configured.")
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

    sent_cnt = int(hub_res.get("sent_count") or 0) if ok_hub else 0
    st_label = "sent" if (ok_hub and sent_cnt > 0) else "error"
    detail = (
        f"WhatsApp emergency alert sent to {sent_cnt}/{len(raw_recipients)} configured mobile number(s)."
        if ok_hub and sent_cnt > 0
        else (hub_res.get("error") or last_err or "WhatsApp gateway offline or failed to send")
    )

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
    return {
        "house_name": house_name,
        "dealer_house_name": dealer_house_name,
        "house_name_overridden": house_overridden,
        "slots": enriched_slots,
        "contacts": cfg["contacts"],
        "history": st.get("history", []),
        "active_count": active_count,
        "configured_contacts": configured_contacts,
        "isolation_policy": "private_emergency_only",
    }


def save_panic_settings(payload, opts=None, default_house_name="", log_fn=None):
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
