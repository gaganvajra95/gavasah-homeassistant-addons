#!/usr/bin/env bash
set -e

echo "=========================================================="
echo "    GAVASAH CLOUD AGENT - MULTI-TENANT HA & KNX HUB      "
echo "=========================================================="

OPTIONS_PATH="/data/options.json"

if [ ! -f "$OPTIONS_PATH" ]; then
    echo "[!] Error: $OPTIONS_PATH not found!"
    exit 1
fi

HUB_HOST=$(jq -r '.hub_host // "122.175.49.35"' "$OPTIONS_PATH")
HUB_PORT=$(jq -r '.hub_ssh_port // 2222' "$OPTIONS_PATH")
CLIENT_ID=$(jq -r '.client_id // "client01"' "$OPTIONS_PATH")
DASH_PORT=$(jq -r '.remote_dashboard_port // 10001' "$OPTIONS_PATH")
SSH_PORT=$(jq -r '.remote_ssh_port // 22001' "$OPTIONS_PATH")
KNX_IP=$(jq -r '.knx_gateway_ip // empty' "$OPTIONS_PATH")
KNX_PORT=$(jq -r '.knx_gateway_port // 3671' "$OPTIONS_PATH")

echo "[+] Client Site ID:         $CLIENT_ID"
echo "[+] Central Hub Target:     $HUB_HOST:$HUB_PORT"
echo "[+] Remote Dashboard Port:  $DASH_PORT -> 127.0.0.1:8123"
echo "[+] Remote Admin SSH Port:  $SSH_PORT -> 127.0.0.1:22"

# 1. Setup Persistent SSH Keys
mkdir -p /data/ssh ~/.ssh
chmod 700 /data/ssh ~/.ssh

if [ ! -f /data/ssh/id_ed25519 ]; then
    echo "[+] Generating new Ed25519 SSH client identity for $CLIENT_ID..."
    ssh-keygen -t ed25519 -f /data/ssh/id_ed25519 -N "" -C "$CLIENT_ID@gavasah"
fi

if [ -f /data/ssh/id_ed25519 ]; then
    chmod 600 /data/ssh/id_ed25519
    chmod 644 /data/ssh/id_ed25519.pub 2>/dev/null || true
fi

cp -f /data/ssh/id_ed25519 ~/.ssh/id_ed25519
cp -f /data/ssh/id_ed25519.pub ~/.ssh/id_ed25519.pub
chmod 600 ~/.ssh/id_ed25519
chmod 644 ~/.ssh/id_ed25519.pub 2>/dev/null || true

echo "----------------------------------------------------------"
echo "CLIENT PUBLIC KEY (Authorize on Gavasah Hub if needed):"
cat /data/ssh/id_ed25519.pub
echo "----------------------------------------------------------"

# 2. Disable Strict Host Key Checking for outbound tunnel
cat <<EOF > ~/.ssh/config
Host *
    Port $HUB_PORT
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null
    ConnectTimeout 5
    ServerAliveInterval 15
    ServerAliveCountMax 3
    IdentityFile ~/.ssh/id_ed25519
EOF

# 2b. Synchronously Pre-register client SSH identity with Gavasah Hub
echo "[+] Registering SSH public key with Gavasah Hub at $HUB_HOST..."
python3 -c "
import urllib.request, json, os, ssl
ctx = ssl._create_unverified_context()
try:
    opts = json.load(open('$OPTIONS_PATH'))
    hub = opts.get('hub_host', '$HUB_HOST')
    cid = opts.get('client_id', '$CLIENT_ID')
    sec = opts.get('auth_key', '')
    pub = open('/data/ssh/id_ed25519.pub').read().strip() if os.path.exists('/data/ssh/id_ed25519.pub') else ''
    if cid and pub:
        payload = json.dumps({'client_id': cid, 'auth_key': sec, 'ssh_public_key': pub}).encode()
        endpoints = [
            f'https://{hub}/api/heartbeat',
            f'http://{hub}:3000/api/heartbeat',
            f'http://{hub}/api/heartbeat',
            'https://dealer.gavasah.com/api/heartbeat',
            'http://122.175.49.35:3000/api/heartbeat'
        ]
        for ep in endpoints:
            try:
                req = urllib.request.Request(ep, data=payload, headers={'Content-Type': 'application/json'})
                with urllib.request.urlopen(req, context=ctx, timeout=4) as r:
                    if r.status in [200, 201]:
                        print('[✓] SSH Public key successfully authorized on Central Hub!')
                        break
            except Exception:
                pass
except Exception:
    pass
"

# 2c. Auto-provision Home Assistant External URL on storage before launch
echo "[+] Verifying Home Assistant External Network URL for $CLIENT_ID.gavasah.com..."
python3 -c "
import json, os
try:
    opts = json.load(open('$OPTIONS_PATH'))
    if opts.get('auto_update_external_url', True):
        cid = opts.get('client_id', '$CLIENT_ID').strip()
        if cid:
            target = f'https://{cid}.gavasah.com'
            for spath in ['/homeassistant/.storage/core.config', '/config/.storage/core.config']:
                if os.path.exists(spath):
                    try:
                        with open(spath, 'r', encoding='utf-8') as f:
                            cfg = json.load(f)
                        if cfg.get('data', {}).get('external_url') != target:
                            cfg.setdefault('data', {})['external_url'] = target
                            tmp = f'{spath}.tmp'
                            with open(tmp, 'w', encoding='utf-8') as f:
                                json.dump(cfg, f, indent=4)
                            os.replace(tmp, spath)
                            print(f'[✓] Pre-configured Home Assistant External URL to {target} in {spath}')
                    except (PermissionError, OSError):
                        pass
                    except Exception:
                        pass
except Exception:
    pass
"

# 2d. Autonomous IP-Ban Purge & Reverse Proxy Self-Healing
echo "[+] Verifying Home Assistant IP ban list and reverse proxy trusted headers..."
python3 - << 'EOF'
import os
config_paths = ['/homeassistant', '/config']
for base in config_paths:
    # 1. Purge loopback/tunnel IPs from ip_bans.yaml
    ban_file = os.path.join(base, 'ip_bans.yaml')
    if os.path.exists(ban_file):
        try:
            with open(ban_file, 'r', encoding='utf-8') as f:
                content = f.read()
            if '127.0.0.1' in content or '::1' in content or '10.42.0.' in content:
                lines = content.splitlines()
                cleaned = []
                skip = False
                for line in lines:
                    is_loopback = (
                        ('127.0.0.1' in line or '::1' in line or '10.42.0.' in line) and
                        (':' in line and not line.startswith(' ') and not line.startswith('\t'))
                    )
                    if is_loopback:
                        skip = True
                        continue
                    elif skip and (line.startswith(' ') or line.startswith('\t')):
                        continue
                    else:
                        skip = False
                        cleaned.append(line)
                with open(ban_file, 'w', encoding='utf-8') as f:
                    f.write('\n'.join(cleaned) + '\n')
                print(f'[✓] Autonomous Self-Heal: Purged loopback/tunnel ban entries from {ban_file}')
        except Exception as e:
            print(f'[!] Notice: Could not clean {ban_file}: {e}')

    # 2. Ensure ip_ban_enabled: false & trusted_proxies in configuration.yaml
    cfg_file = os.path.join(base, 'configuration.yaml')
    if os.path.exists(cfg_file):
        try:
            with open(cfg_file, 'r', encoding='utf-8') as f:
                cfg_content = f.read()
            if 'use_x_forwarded_for' not in cfg_content or 'trusted_proxies' not in cfg_content or 'ip_ban_enabled' not in cfg_content:
                proxy_snippet = '''

# GAVASAH Cloud Autonomous Fleet Ingress Reverse Proxy Configuration
http:
  ip_ban_enabled: false
  use_x_forwarded_for: true
  trusted_proxies:
    - 127.0.0.1
    - ::1
    - 10.42.0.0/24
    - 192.168.0.0/16
    - 172.16.0.0/12
'''
                with open(cfg_file, 'a', encoding='utf-8') as f:
                    f.write(proxy_snippet)
                print(f'[✓] Autonomous Self-Heal: Appended ip_ban_enabled & trusted_proxies configuration to {cfg_file}')
        except Exception as e:
            print(f'[!] Notice: Could not update {cfg_file}: {e}')
EOF

# 3. Start Telemetry Engine in background
echo "[+] Starting Gavasah Telemetry & Slot Watchdog..."
python3 /usr/bin/heartbeat.py &
HEARTBEAT_PID=$!

# 3b. Setup & Launch Zero-Touch WireGuard Mesh Tunnel for Remote KNX / ETS Programming
echo "[+] Initializing WireGuard Mesh Tunnel for Client $CLIENT_ID..."
python3 - << 'EOF'
import urllib.request, json, os, subprocess, ssl, time

ctx = ssl._create_unverified_context()
options_path = '/data/options.json'
try:
    with open(options_path, 'r', encoding='utf-8') as f:
        opts = json.load(f)
except Exception:
    opts = {}

cid = opts.get('client_id', '')
sec = opts.get('auth_key', '')
hub = opts.get('hub_host', '122.175.49.35')

if cid:
    endpoints = [
        f"https://{hub}/api/wireguard_config?client_id={cid}&auth_secret={sec}",
        f"http://{hub}:3000/api/wireguard_config?client_id={cid}&auth_secret={sec}",
        f"https://dealer.gavasah.com/api/wireguard_config?client_id={cid}&auth_secret={sec}",
        f"http://122.175.49.35:3000/api/wireguard_config?client_id={cid}&auth_secret={sec}"
    ]
    wg_conf_content = None
    for ep in endpoints:
        try:
            req = urllib.request.Request(ep)
            with urllib.request.urlopen(req, context=ctx, timeout=6) as resp:
                if resp.status == 200:
                    data = resp.read().decode('utf-8')
                    if '[Interface]' in data and '[Peer]' in data:
                        wg_conf_content = data
                        print(f"[✓] Retrieved WireGuard mesh configuration from {ep}")
                        break
        except Exception:
            continue

    if wg_conf_content:
        os.makedirs('/etc/wireguard', exist_ok=True)
        conf_path = '/etc/wireguard/wg0.conf'
        with open(conf_path, 'w', encoding='utf-8') as f:
            f.write(wg_conf_content.strip() + '\n')
        os.chmod(conf_path, 0o600)

        # Ensure tun device node exists
        if not os.path.exists('/dev/net/tun'):
            try:
                os.makedirs('/dev/net', exist_ok=True)
                subprocess.run(['mknod', '/dev/net/tun', 'c', '10', '200'], capture_output=True)
                os.chmod('/dev/net/tun', 0o666)
            except Exception:
                pass

        # Try to load kernel module if available
        subprocess.run(['modprobe', 'wireguard'], capture_output=True)

        # Clean existing wg0 interface if present
        subprocess.run(['wg-quick', 'down', 'wg0'], capture_output=True)
        subprocess.run(['ip', 'link', 'delete', 'dev', 'wg0'], capture_output=True)

        # Bring up WireGuard: Try wg-quick first, fallback to direct ip link + wg setconf
        res = subprocess.run(['wg-quick', 'up', 'wg0'], capture_output=True, text=True)
        if res.returncode == 0:
            print("[✓] WireGuard mesh interface (wg0) successfully activated via wg-quick!")
        else:
            print(f"[!] wg-quick notice: {res.stderr.strip()}; activating via direct ip link + wg setconf...")
            wg_ip = '10.42.0.2/16'
            for line in wg_conf_content.splitlines():
                if line.strip().startswith('Address'):
                    wg_ip = line.split('=', 1)[1].strip()
            
            subprocess.run(['ip', 'link', 'add', 'dev', 'wg0', 'type', 'wireguard'], capture_output=True)
            subprocess.run(['wg', 'setconf', 'wg0', conf_path], capture_output=True)
            subprocess.run(['ip', 'addr', 'add', wg_ip, 'dev', 'wg0'], capture_output=True)
            subprocess.run(['ip', 'link', 'set', 'up', 'dev', 'wg0'], capture_output=True)
            subprocess.run(['ip', 'route', 'add', '10.42.0.0/16', 'dev', 'wg0'], capture_output=True)
            print("[✓] WireGuard mesh interface (wg0) direct activation complete!")

        # Verify
        show_res = subprocess.run(['wg', 'show', 'wg0'], capture_output=True, text=True)
        if show_res.returncode == 0:
            subprocess.run(['modprobe', 'xt_NETMAP'], capture_output=True)
            subprocess.run(['sysctl', '-w', 'net.ipv4.ip_forward=1'], capture_output=True)

            # Configure 1:1 NAT (10.99.<slot>.0/24 <-> physical LAN) + MASQUERADE for remote desktop tools
            virt_subnet = ""
            wg_ip_only = "10.42.0.2"
            for line in wg_conf_content.splitlines():
                ls = line.strip()
                if ls.startswith('# VirtualSubnet:'):
                    virt_subnet = ls.split(':', 1)[1].strip()
                elif ls.startswith('Address'):
                    wg_ip_only = ls.split('=', 1)[1].strip().split('/')[0]

            lan_if = ""
            lan_subnet = ""
            lan_ip = ""
            try:
                rt = subprocess.run(['ip', '-o', '-f', 'inet', 'route', 'show', 'default'], capture_output=True, text=True)
                for rline in (rt.stdout or '').splitlines():
                    parts = rline.split()
                    if 'dev' in parts:
                        cand_if = parts[parts.index('dev') + 1]
                        if cand_if != 'wg0':
                            lan_if = cand_if
                            break
                if lan_if:
                    ia = subprocess.run(['ip', '-o', '-f', 'inet', 'addr', 'show', 'dev', lan_if], capture_output=True, text=True)
                    import ipaddress
                    for aline in (ia.stdout or '').splitlines():
                        for tok in aline.split():
                            if '/' in tok and not tok.startswith('127.'):
                                iface_net = ipaddress.ip_interface(tok)
                                lan_ip = str(iface_net.ip)
                                lan_subnet = str(iface_net.network)
                                break
                        if lan_subnet:
                            break
            except Exception as nat_ex:
                print(f"[!] LAN detection notice: {nat_ex}")

            if lan_if and lan_subnet:
                with open('/data/lan_nat_env.json', 'w', encoding='utf-8') as nf:
                    json.dump({'wg_ip': wg_ip_only, 'lan_if': lan_if, 'lan_ip': lan_ip, 'lan_subnet': lan_subnet, 'virtual_subnet': virt_subnet, 'auth_key': sec}, nf)
                subprocess.run(['iptables', '-t', 'nat', '-N', 'GAVASAH_LAN_PREROUTE'], capture_output=True)
                subprocess.run(['iptables', '-t', 'nat', '-F', 'GAVASAH_LAN_PREROUTE'], capture_output=True)
                subprocess.run(['iptables', '-t', 'nat', '-N', 'GAVASAH_LAN_POSTROUTE'], capture_output=True)
                subprocess.run(['iptables', '-t', 'nat', '-F', 'GAVASAH_LAN_POSTROUTE'], capture_output=True)
                if subprocess.run(['iptables', '-t', 'nat', '-C', 'PREROUTING', '-j', 'GAVASAH_LAN_PREROUTE'], capture_output=True).returncode != 0:
                    subprocess.run(['iptables', '-t', 'nat', '-I', 'PREROUTING', '1', '-j', 'GAVASAH_LAN_PREROUTE'], capture_output=True)
                if subprocess.run(['iptables', '-t', 'nat', '-C', 'POSTROUTING', '-j', 'GAVASAH_LAN_POSTROUTE'], capture_output=True).returncode != 0:
                    subprocess.run(['iptables', '-t', 'nat', '-I', 'POSTROUTING', '1', '-j', 'GAVASAH_LAN_POSTROUTE'], capture_output=True)
                if virt_subnet:
                    nm = subprocess.run(['iptables', '-t', 'nat', '-A', 'GAVASAH_LAN_PREROUTE', '-i', 'wg0', '-d', virt_subnet, '-j', 'NETMAP', '--to', lan_subnet], capture_output=True, text=True)
                    if nm.returncode == 0:
                        print(f"[✓] 1:1 NAT mapped {virt_subnet} <-> {lan_subnet} ({lan_if})")
                    else:
                        print(f"[!] 1:1 NETMAP unavailable on kernel: {nm.stderr.strip()}")
                subprocess.run(['iptables', '-t', 'nat', '-A', 'GAVASAH_LAN_POSTROUTE', '-s', '10.42.0.0/16', '-o', lan_if, '-j', 'MASQUERADE'], capture_output=True)
                if subprocess.run(['iptables', '-t', 'filter', '-C', 'FORWARD', '-i', 'wg0', '-o', lan_if, '-j', 'ACCEPT'], capture_output=True).returncode != 0:
                    subprocess.run(['iptables', '-t', 'filter', '-I', 'FORWARD', '1', '-i', 'wg0', '-o', lan_if, '-j', 'ACCEPT'], capture_output=True)
                if subprocess.run(['iptables', '-t', 'filter', '-C', 'FORWARD', '-i', lan_if, '-o', 'wg0', '-m', 'state', '--state', 'RELATED,ESTABLISHED', '-j', 'ACCEPT'], capture_output=True).returncode != 0:
                    subprocess.run(['iptables', '-t', 'filter', '-I', 'FORWARD', '1', '-i', lan_if, '-o', 'wg0', '-m', 'state', '--state', 'RELATED,ESTABLISHED', '-j', 'ACCEPT'], capture_output=True)

            print("[✓] WireGuard Mesh Tunnel Active:\n" + show_res.stdout.strip())
        else:
            print("[!] WireGuard interface verification failed")
    else:
        print("[!] Warning: Could not retrieve WireGuard configuration from Central Hub")
EOF

# 4. Optional KNX UDP & TCP forwarders for remote ETS programming (supports dedicated LAN KNX devices)
if [ -z "$KNX_IP" ] || [ "$KNX_IP" = "null" ] || [ "$KNX_IP" = "none" ] || [ "$KNX_IP" = "empty" ]; then
    DETECTED_KNX=$(python3 -c "
import json, os
for path in ['/homeassistant/.storage/core.config_entries', '/config/.storage/core.config_entries']:
    if os.path.exists(path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                d = json.load(f)
            for e in d.get('data', {}).get('entries', []):
                if e.get('domain') == 'knx':
                    edata = e.get('data', {})
                    eopts = e.get('options', {})
                    host = edata.get('host') or edata.get('gateway_ip') or eopts.get('host') or eopts.get('gateway_ip')
                    port = edata.get('port') or edata.get('gateway_port') or eopts.get('port') or eopts.get('gateway_port') or 3671
                    if host and str(host).strip() not in ['', '127.0.0.1', 'localhost', '0.0.0.0', 'None']:
                        print(f'{str(host).strip()}:{int(port)}')
                        break
        except Exception:
            pass
" 2>/dev/null)
    if [ -n "$DETECTED_KNX" ]; then
        KNX_IP=$(echo "$DETECTED_KNX" | cut -d':' -f1)
        KNX_PORT=$(echo "$DETECTED_KNX" | cut -d':' -f2)
        echo "[+] Auto-discovered external KNX IP gateway from Home Assistant config: $KNX_IP:$KNX_PORT"
    fi
fi

KNX_PORT="${KNX_PORT:-3671}"
if python3 -c "import json,sys; d=json.load(open('/data/activation_state.json')); sys.exit(0 if d.get('activated') else 1)" 2>/dev/null && [ -n "$KNX_IP" ] && [ "$KNX_IP" != "127.0.0.1" ] && [ "$KNX_IP" != "localhost" ] && [ "$KNX_IP" != "null" ] && [ "$KNX_IP" != "none" ] && [ "$KNX_IP" != "—" ] && [ "$KNX_IP" != "0.0.0.0" ]; then
    echo "[+] Starting KNXnet/IP UDP Bridge to LAN device $KNX_IP:$KNX_PORT..."
    socat UDP-LISTEN:3671,fork,reuseaddr UDP:$KNX_IP:$KNX_PORT &
    socat TCP-LISTEN:3671,fork UDP:$KNX_IP:$KNX_PORT &
elif [ "$KNX_IP" = "127.0.0.1" ] || [ -z "$KNX_IP" ] || [ "$KNX_IP" = "null" ] || [ "$KNX_IP" = "none" ]; then
    echo "[+] Onboard NCN5120 knxd service handles local port 3671 directly."
fi

# 5. Detect Local Home Assistant Port (80 vs 8123)
LOCAL_HA_PORT=8123
if nc -z 127.0.0.1 80 2>/dev/null || (exec 3<>/dev/tcp/127.0.0.1/80) 2>/dev/null; then
    LOCAL_HA_PORT=80
elif nc -z 127.0.0.1 8123 2>/dev/null || (exec 3<>/dev/tcp/127.0.0.1/8123) 2>/dev/null; then
    LOCAL_HA_PORT=8123
fi
echo "[+] Forwarding Ingress to Local Home Assistant Core on port $LOCAL_HA_PORT..."

# 6. Launch Activation-Gated AutoSSH Reverse Tunnel
echo "[+] Launching Activation-Gated AutoSSH Ingress Tunnel to $HUB_HOST:$HUB_PORT..."
export AUTOSSH_GATETIME=0
export AUTOSSH_POLL=30

is_device_activated() {
    python3 -c "import json,sys; d=json.load(open('/data/activation_state.json')); sys.exit(0 if d.get('activated') else 1)" 2>/dev/null
}

sleep 2
TUNNEL_PID=""
RELAY_PID=""
while true; do
    if is_device_activated; then
        if [ -z "$RELAY_PID" ] || ! kill -0 "$RELAY_PID" 2>/dev/null; then
            if [ -f /data/lan_nat_env.json ]; then
                R_WG=$(jq -r '.wg_ip // empty' /data/lan_nat_env.json 2>/dev/null)
                R_LAN=$(jq -r '.lan_ip // "0.0.0.0"' /data/lan_nat_env.json 2>/dev/null)
                R_KEY=$(jq -r '.auth_key // empty' /data/lan_nat_env.json 2>/dev/null)
                if [ -n "$R_WG" ] && [ -n "$R_KEY" ]; then
                    python3 /usr/bin/lan_relay.py --wg-ip "$R_WG" --lan-ip "$R_LAN" --auth-key "$R_KEY" &
                    RELAY_PID=$!
                fi
            fi
        fi
        if [ -z "$TUNNEL_PID" ] || ! kill -0 "$TUNNEL_PID" 2>/dev/null; then
            autossh -M 0 -N \
                -o "ConnectTimeout=5" \
                -o "ServerAliveInterval=15" \
                -o "ServerAliveCountMax=3" \
                -o "ExitOnForwardFailure=yes" \
                -p "$HUB_PORT" \
                -R "127.0.0.1:${DASH_PORT}:127.0.0.1:${LOCAL_HA_PORT}" \
                -R "127.0.0.1:${SSH_PORT}:127.0.0.1:22" \
                "$CLIENT_ID@$HUB_HOST" &
            TUNNEL_PID=$!
            echo "[✓] AutoSSH tunnel started (PID $TUNNEL_PID)."
        fi
    else
        if [ -n "$RELAY_PID" ] && kill -0 "$RELAY_PID" 2>/dev/null; then
            kill "$RELAY_PID" 2>/dev/null || true
            RELAY_PID=""
        fi
        if [ -n "$TUNNEL_PID" ] && kill -0 "$TUNNEL_PID" 2>/dev/null; then
            echo "[!] Activate the device first — stopping AutoSSH reverse tunnel."
            kill -9 "$TUNNEL_PID" 2>/dev/null || true
            TUNNEL_PID=""
        fi
    fi
    sleep 10
done
