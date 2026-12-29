#!/usr/bin/env python3
"""
GAVASAH Autonomous Dynamic Ingress Dispatcher
Routes wildcard subdomain HTTP/WebSocket connections to client reverse tunnels.
Provides high-security access suspension enforcement and branded contact prompt.
"""
import asyncio
import sqlite3
import time
import os
import html
import re
import json

DB_PATH = '/srv/gavasah-cloud/fleet.db'

SUSPENSION_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Remote Access Disabled | GAVASAH Cloud Security</title>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            background: #060913;
            color: #f1f5f9;
            font-family: 'Plus Jakarta Sans', system-ui, -apple-system, sans-serif;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 24px;
        }}
        .suspension-card {{
            background: radial-gradient(circle at top right, rgba(239, 68, 68, 0.12), transparent 50%),
                        linear-gradient(180deg, #0e172a 0%, #090e1b 100%);
            border: 1px solid rgba(239, 68, 68, 0.35);
            border-radius: 20px;
            max-width: 520px;
            width: 100%;
            padding: 44px 36px;
            text-align: center;
            box-shadow: 0 25px 60px -15px rgba(0, 0, 0, 0.7), 0 0 35px rgba(239, 68, 68, 0.15);
        }}
        .icon-halo {{
            width: 76px;
            height: 76px;
            margin: 0 auto 22px;
            border-radius: 50%;
            background: rgba(239, 68, 68, 0.15);
            border: 2px solid rgba(239, 68, 68, 0.4);
            display: flex;
            align-items: center;
            justify-content: center;
            box-shadow: 0 0 30px rgba(239, 68, 68, 0.25);
        }}
        .icon-halo svg {{
            width: 38px;
            height: 38px;
            stroke: #ef4444;
        }}
        .badge-status {{
            display: inline-block;
            background: rgba(239, 68, 68, 0.2);
            color: #f87171;
            border: 1px solid rgba(239, 68, 68, 0.4);
            font-size: 11px;
            font-weight: 800;
            letter-spacing: 1.2px;
            padding: 6px 14px;
            border-radius: 9999px;
            text-transform: uppercase;
            margin-bottom: 16px;
        }}
        h1 {{
            font-size: 23px;
            font-weight: 800;
            color: #ffffff;
            margin-bottom: 12px;
            letter-spacing: -0.5px;
        }}
        .gateway-tag {{
            font-size: 13px;
            color: #94a3b8;
            margin-bottom: 20px;
            font-family: monospace;
            background: rgba(15, 23, 42, 0.6);
            display: inline-block;
            padding: 4px 10px;
            border-radius: 6px;
            border: 1px solid rgba(255, 255, 255, 0.08);
        }}
        p {{
            font-size: 14px;
            line-height: 1.6;
            color: #94a3b8;
            margin-bottom: 24px;
        }}
        .contact-box {{
            background: rgba(15, 23, 42, 0.85);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 14px;
            padding: 18px 20px;
            margin-bottom: 26px;
            text-align: left;
        }}
        .contact-title {{
            font-size: 11px;
            font-weight: 700;
            color: #cbd5e1;
            text-transform: uppercase;
            letter-spacing: 0.8px;
            margin-bottom: 8px;
            display: flex;
            align-items: center;
            gap: 8px;
        }}
        .contact-instruction {{
            font-size: 13.5px;
            color: #e2e8f0;
            line-height: 1.55;
        }}
        .footer-note {{
            font-size: 12px;
            color: #64748b;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 6px;
        }}
    </style>
</head>
<body>
    <div class="suspension-card">
        <div class="icon-halo">
            <svg viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
                <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
            </svg>
        </div>
        <div class="badge-status">Remote Access Disabled</div>
        <h1>Remote Access Suspended</h1>
        <div class="gateway-tag">{client_display}</div>
        <p>
            Remote client access to this Home Assistant gateway has been disabled by the system administrator.
        </p>
        <div class="contact-box">
            <div class="contact-title">
                <span>📞 Next Steps</span>
            </div>
            <div class="contact-instruction">
                Please contact your <strong>Authorized Dealer ({dealer_name})</strong> or <strong>Manufacturer</strong> to restore remote access.
            </div>
        </div>
        <div class="footer-note">
            <span>🛡️</span> GAVASAH Cloud Security Platform
        </div>
    </div>
</body>
</html>"""

OFFLINE_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Target Gateway Offline | GAVASAH Cloud</title>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
    <style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            background: #060913;
            color: #f1f5f9;
            font-family: 'Plus Jakarta Sans', system-ui, -apple-system, sans-serif;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 24px;
            overflow-x: hidden;
            position: relative;
        }}
        body::before {{
            content: '';
            position: absolute;
            width: 600px;
            height: 600px;
            border-radius: 50%;
            background: radial-gradient(circle, rgba(245, 158, 11, 0.12) 0%, rgba(217, 119, 6, 0.03) 45%, transparent 70%);
            top: 50%;
            left: 50%;
            transform: translate(-50%, -50%);
            pointer-events: none;
            z-index: 0;
        }}
        .offline-card {{
            position: relative;
            z-index: 1;
            background: radial-gradient(circle at top right, rgba(245, 158, 11, 0.12), transparent 50%),
                        linear-gradient(180deg, #0e172a 0%, #090e1b 100%);
            border: 1px solid rgba(245, 158, 11, 0.35);
            border-radius: 20px;
            max-width: 520px;
            width: 100%;
            padding: 44px 36px;
            text-align: center;
            box-shadow: 0 25px 60px -15px rgba(0, 0, 0, 0.7), 0 0 35px rgba(245, 158, 11, 0.15);
            backdrop-filter: blur(20px);
            -webkit-backdrop-filter: blur(20px);
        }}
        .icon-halo {{
            width: 76px;
            height: 76px;
            margin: 0 auto 22px;
            border-radius: 50%;
            background: rgba(245, 158, 11, 0.15);
            border: 2px solid rgba(245, 158, 11, 0.4);
            display: flex;
            align-items: center;
            justify-content: center;
            box-shadow: 0 0 30px rgba(245, 158, 11, 0.25);
            animation: pulse-ring 2.8s infinite ease-in-out;
        }}
        @keyframes pulse-ring {{
            0%, 100% {{ transform: scale(1); box-shadow: 0 0 30px rgba(245, 158, 11, 0.25); }}
            50% {{ transform: scale(1.05); box-shadow: 0 0 45px rgba(245, 158, 11, 0.45); }}
        }}
        .icon-halo svg {{
            width: 38px;
            height: 38px;
            stroke: #f59e0b;
        }}
        .badge-status {{
            display: inline-flex;
            align-items: center;
            gap: 7px;
            background: rgba(245, 158, 11, 0.2);
            color: #fbbf24;
            border: 1px solid rgba(245, 158, 11, 0.4);
            font-size: 11px;
            font-weight: 800;
            letter-spacing: 1.2px;
            padding: 6px 14px;
            border-radius: 9999px;
            text-transform: uppercase;
            margin-bottom: 16px;
        }}
        .badge-status::before {{
            content: '';
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background: #f59e0b;
            box-shadow: 0 0 8px #f59e0b;
            animation: blink 1.4s infinite;
        }}
        @keyframes blink {{
            0%, 100% {{ opacity: 1; }}
            50% {{ opacity: 0.3; }}
        }}
        h1 {{
            font-size: 23px;
            font-weight: 800;
            color: #ffffff;
            margin-bottom: 12px;
            letter-spacing: -0.5px;
        }}
        .gateway-tag {{
            font-size: 13px;
            color: #94a3b8;
            margin-bottom: 20px;
            font-family: 'JetBrains Mono', monospace;
            background: rgba(15, 23, 42, 0.6);
            display: inline-block;
            padding: 4px 12px;
            border-radius: 6px;
            border: 1px solid rgba(255, 255, 255, 0.08);
        }}
        p {{
            font-size: 14px;
            line-height: 1.6;
            color: #94a3b8;
            margin-bottom: 24px;
        }}
        .contact-box {{
            background: rgba(15, 23, 42, 0.85);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 14px;
            padding: 18px 20px;
            margin-bottom: 24px;
            text-align: left;
        }}
        .contact-title {{
            font-size: 11px;
            font-weight: 700;
            color: #cbd5e1;
            text-transform: uppercase;
            letter-spacing: 0.8px;
            margin-bottom: 10px;
            display: flex;
            align-items: center;
            gap: 8px;
        }}
        .contact-instruction {{
            font-size: 13.5px;
            color: #cbd5e1;
            line-height: 1.6;
        }}
        .steps-list {{
            list-style: none;
            padding: 0;
            margin: 0;
        }}
        .steps-list li {{
            position: relative;
            padding-left: 20px;
            margin-bottom: 8px;
            font-size: 13px;
            color: #cbd5e1;
            line-height: 1.5;
        }}
        .steps-list li:last-child {{
            margin-bottom: 0;
        }}
        .steps-list li::before {{
            content: '•';
            position: absolute;
            left: 6px;
            color: #f59e0b;
            font-weight: bold;
            font-size: 16px;
            top: -2px;
        }}
        .btn-group {{
            display: flex;
            flex-direction: column;
            gap: 10px;
            margin-bottom: 24px;
        }}
        .btn-primary-action {{
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
            background: linear-gradient(135deg, #d97706 0%, #f59e0b 100%);
            color: #ffffff;
            border: none;
            padding: 12px 20px;
            border-radius: 12px;
            font-size: 13.5px;
            font-weight: 700;
            cursor: pointer;
            text-decoration: none;
            transition: all 0.2s ease;
            box-shadow: 0 4px 14px rgba(217, 119, 6, 0.35);
        }}
        .btn-primary-action:hover {{
            transform: translateY(-1px);
            box-shadow: 0 6px 20px rgba(245, 158, 11, 0.5);
        }}
        .btn-secondary-action {{
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
            background: rgba(15, 23, 42, 0.7);
            color: #94a3b8;
            border: 1px solid rgba(255, 255, 255, 0.1);
            padding: 10px 18px;
            border-radius: 12px;
            font-size: 12.5px;
            font-weight: 600;
            cursor: pointer;
            text-decoration: none;
            transition: all 0.2s ease;
        }}
        .btn-secondary-action:hover {{
            color: #e2e8f0;
            background: rgba(30, 41, 59, 0.85);
            border-color: rgba(245, 158, 11, 0.4);
        }}
        .copy-feedback {{
            font-size: 11.5px;
            color: #10b981;
            margin-top: 8px;
            display: none;
        }}
        .footer-note {{
            font-size: 12px;
            color: #64748b;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 6px;
        }}
    </style>
</head>
<body>
    <div class="offline-card">
        <div class="icon-halo">
            <svg viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <rect x="2" y="2" width="20" height="8" rx="2" ry="2"></rect>
                <rect x="2" y="14" width="20" height="8" rx="2" ry="2"></rect>
                <line x1="6" y1="6" x2="6.01" y2="6"></line>
                <line x1="6" y1="18" x2="6.01" y2="18"></line>
                <line x1="18" y1="6" x2="18.01" y2="6"></line>
                <line x1="18" y1="18" x2="18.01" y2="18"></line>
                <line x1="1" y1="1" x2="23" y2="23"></line>
            </svg>
        </div>
        <div class="badge-status">Gateway Offline</div>
        <h1>Target Gateway Offline</h1>
        <div class="gateway-tag">{client_display}</div>
        <p>The Home Assistant instance is currently unreachable or the secure reverse tunnel is reconnecting.</p>
        <div class="contact-box">
            <div class="contact-title">
                <span>⚡ Troubleshooting Steps</span>
            </div>
            <div class="contact-instruction">
                <ul class="steps-list">
                    <li>Ensure your <strong>Gavasah Gateway</strong> hardware is powered on and connected to local internet.</li>
                    <li>If the gateway recently rebooted, please allow 30–60 seconds for the AutoSSH encrypted tunnel to reconnect.</li>
                    <li>Contact your <strong>Authorized Dealer ({dealer_name})</strong> or <strong>Manufacturer</strong> if connectivity is not restored.</li>
                </ul>
            </div>
        </div>
        <div class="btn-group">
            <button type="button" class="btn-primary-action" onclick="window.location.reload()">
                <span>🔄 Retry Connection Now</span>
            </button>
            <button type="button" class="btn-secondary-action" onclick="copyDiagnostics()">
                <span>📋 Copy Diagnostics for Support</span>
            </button>
        </div>
        <div id="copy-msg" class="copy-feedback">✓ Diagnostic telemetry copied to clipboard</div>
        <div class="footer-note">
            <span>🛡️</span> GAVASAH Cloud Security Platform
        </div>
    </div>
    <script>
        function copyDiagnostics() {{
            var diag = "Gateway: " + "{client_display}" + "\\n" +
                       "Dealer: " + "{dealer_name}" + "\\n" +
                       "Host: " + window.location.host + "\\n" +
                       "Timestamp: " + new Date().toISOString() + "\\n" +
                       "User-Agent: " + navigator.userAgent;
            navigator.clipboard.writeText(diag).then(function() {{
                var el = document.getElementById('copy-msg');
                if (el) {{
                    el.style.display = 'block';
                    setTimeout(function() {{ el.style.display = 'none'; }}, 3000);
                }}
            }}).catch(function() {{
                alert("Diagnostics:\\n" + diag);
            }});
        }}
    </script>
</body>
</html>"""

IP_BAN_HEALING_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Autonomous Self-Healing Active | GAVASAH Cloud</title>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            background: #060913;
            color: #f1f5f9;
            font-family: 'Plus Jakarta Sans', system-ui, -apple-system, sans-serif;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 24px;
            overflow-x: hidden;
            position: relative;
        }
        body::before {
            content: '';
            position: absolute;
            width: 600px;
            height: 600px;
            border-radius: 50%;
            background: radial-gradient(circle, rgba(6, 182, 212, 0.12) 0%, rgba(16, 185, 129, 0.04) 40%, transparent 70%);
            top: 50%;
            left: 50%;
            transform: translate(-50%, -50%);
            pointer-events: none;
            z-index: 0;
        }
        .card {
            position: relative;
            z-index: 1;
            background: radial-gradient(circle at 85% 15%, rgba(6, 182, 212, 0.14), transparent 50%),
                        linear-gradient(180deg, rgba(15, 23, 42, 0.92) 0%, rgba(8, 14, 28, 0.96) 100%);
            border: 1px solid rgba(56, 189, 248, 0.28);
            border-radius: 24px;
            max-width: 540px;
            width: 100%;
            padding: 42px 36px 36px;
            text-align: center;
            box-shadow: 0 30px 70px -15px rgba(0, 0, 0, 0.8), 0 0 50px rgba(6, 182, 212, 0.12);
            backdrop-filter: blur(24px);
            -webkit-backdrop-filter: blur(24px);
        }
        .icon-wrap {
            position: relative;
            width: 76px;
            height: 76px;
            margin: 0 auto 20px;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .icon-halo {
            width: 76px;
            height: 76px;
            border-radius: 50%;
            background: radial-gradient(circle, rgba(6, 182, 212, 0.25) 0%, rgba(16, 185, 129, 0.1) 70%);
            border: 1.5px solid rgba(56, 189, 248, 0.45);
            display: flex;
            align-items: center;
            justify-content: center;
            box-shadow: 0 0 35px rgba(6, 182, 212, 0.35);
            animation: pulse-ring 2.8s infinite ease-in-out;
        }
        @keyframes pulse-ring {
            0%, 100% { transform: scale(1); box-shadow: 0 0 35px rgba(6, 182, 212, 0.35); }
            50% { transform: scale(1.06); box-shadow: 0 0 50px rgba(16, 185, 129, 0.5); }
        }
        .icon-halo svg { width: 36px; height: 36px; stroke: #38bdf8; }
        .badge-status {
            display: inline-flex;
            align-items: center;
            gap: 7px;
            background: rgba(6, 182, 212, 0.12);
            color: #38bdf8;
            border: 1px solid rgba(56, 189, 248, 0.35);
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 1px;
            padding: 5px 14px;
            border-radius: 9999px;
            text-transform: uppercase;
            margin-bottom: 14px;
        }
        .badge-status::before {
            content: '';
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background: #10b981;
            box-shadow: 0 0 8px #10b981;
            animation: blink 1.4s infinite;
        }
        @keyframes blink {
            0%, 100% { opacity: 1; }
            50% { opacity: 0.3; }
        }
        h1 {
            font-size: 22px;
            font-weight: 800;
            color: #ffffff;
            margin-bottom: 8px;
            letter-spacing: -0.3px;
        }
        .sub-desc {
            font-size: 13.5px;
            line-height: 1.55;
            color: #94a3b8;
            margin-bottom: 20px;
        }
        .gateway-pill {
            display: inline-flex;
            align-items: center;
            gap: 8px;
            background: rgba(15, 23, 42, 0.8);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 10px;
            padding: 6px 14px;
            font-family: 'JetBrains Mono', monospace;
            font-size: 12.5px;
            color: #e2e8f0;
            margin-bottom: 22px;
        }
        .gateway-pill strong { color: #38bdf8; font-weight: 600; }
        
        /* Timeline Steps */
        .timeline-box {
            background: rgba(11, 19, 41, 0.7);
            border: 1px solid rgba(255, 255, 255, 0.07);
            border-radius: 14px;
            padding: 16px 18px;
            text-align: left;
            margin-bottom: 24px;
        }
        .timeline-item {
            display: flex;
            align-items: flex-start;
            gap: 12px;
            font-size: 12.5px;
            padding: 7px 0;
            color: #cbd5e1;
        }
        .timeline-item:not(:last-child) {
            border-bottom: 1px solid rgba(255, 255, 255, 0.04);
        }
        .timeline-dot {
            width: 18px;
            height: 18px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 10px;
            flex-shrink: 0;
            margin-top: 1px;
        }
        .dot-done { background: rgba(16, 185, 129, 0.2); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.4); }
        .dot-active { background: rgba(6, 182, 212, 0.25); color: #38bdf8; border: 1px solid rgba(6, 182, 212, 0.6); animation: pulse-dot 1.2s infinite; }
        .dot-pend { background: rgba(100, 116, 139, 0.2); color: #64748b; border: 1px solid rgba(100, 116, 139, 0.3); }
        @keyframes pulse-dot { 0%, 100% { opacity: 1; } 50% { opacity: 0.5; } }
        
        /* Circular Timer */
        .timer-container {
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 16px;
            margin-bottom: 24px;
        }
        .timer-svg {
            transform: rotate(-90deg);
        }
        .timer-bg {
            fill: none;
            stroke: rgba(255, 255, 255, 0.08);
            stroke-width: 4;
        }
        .timer-fill {
            fill: none;
            stroke: url(#timerGrad);
            stroke-width: 4;
            stroke-linecap: round;
            stroke-dasharray: 226;
            stroke-dashoffset: 0;
            transition: stroke-dashoffset 0.95s linear;
        }
        .timer-info {
            text-align: left;
        }
        .timer-val {
            font-size: 20px;
            font-weight: 800;
            color: #ffffff;
            font-family: 'JetBrains Mono', monospace;
        }
        .timer-sub {
            font-size: 11.5px;
            color: #64748b;
            margin-top: 2px;
        }

        /* Action Buttons */
        .btn-group {
            display: flex;
            flex-direction: column;
            gap: 10px;
        }
        .btn-primary-action {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
            background: linear-gradient(135deg, #0284c7 0%, #06b6d4 100%);
            color: #ffffff;
            border: none;
            padding: 12px 20px;
            border-radius: 12px;
            font-size: 13.5px;
            font-weight: 700;
            cursor: pointer;
            text-decoration: none;
            transition: all 0.2s ease;
            box-shadow: 0 4px 14px rgba(2, 132, 199, 0.35);
        }
        .btn-primary-action:hover {
            transform: translateY(-1px);
            box-shadow: 0 6px 20px rgba(6, 182, 212, 0.5);
        }
        .btn-secondary-action {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
            background: rgba(15, 23, 42, 0.7);
            color: #94a3b8;
            border: 1px solid rgba(255, 255, 255, 0.1);
            padding: 10px 18px;
            border-radius: 12px;
            font-size: 12.5px;
            font-weight: 600;
            cursor: pointer;
            text-decoration: none;
            transition: all 0.2s ease;
        }
        .btn-secondary-action:hover {
            color: #e2e8f0;
            background: rgba(30, 41, 59, 0.85);
            border-color: rgba(56, 189, 248, 0.3);
        }
        .copy-feedback {
            font-size: 11.5px;
            color: #10b981;
            margin-top: 8px;
            display: none;
        }
    </style>
</head>
<body>
    <div class="card">
        <div class="icon-wrap">
            <div class="icon-halo">
                <svg viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
                    <path d="m9 12 2 2 4-4"></path>
                </svg>
            </div>
        </div>
        <div class="badge-status">Loopback Protection Active</div>
        <h1>Gavasah Gateway Recovery</h1>
        <div class="sub-desc">
            Home Assistant Core restricted tunnel loopback traffic (HTTP 403). GAVASAH Cloud has autonomously dispatched unban directives and trusted reverse proxy provisioning.
        </div>

        <div class="gateway-pill">
            <span>Gateway:</span>
            <strong>{client_display}</strong>
        </div>

        <div class="timeline-box">
            <div class="timeline-item">
                <span class="timeline-dot dot-done">✓</span>
                <div>
                    <div style="font-weight: 600; color: #f8fafc;">Autonomous Unban Dispatched</div>
                    <div style="color: #64748b; font-size: 11.5px;">Flushing loopback ban from ip_bans.yaml</div>
                </div>
            </div>
            <div class="timeline-item">
                <span class="timeline-dot dot-active">⚡</span>
                <div>
                    <div style="font-weight: 600; color: #38bdf8;">Reverse Proxy Headers Sync</div>
                    <div style="color: #64748b; font-size: 11.5px;">Validating trusted_proxies & disabling loopback ban rule</div>
                </div>
            </div>
            <div class="timeline-item">
                <span class="timeline-dot dot-pend">⋯</span>
                <div>
                    <div style="font-weight: 600; color: #94a3b8;">Automatic Ingress Reconnection</div>
                    <div style="color: #64748b; font-size: 11.5px;">Reloading session into Home Assistant Core GUI</div>
                </div>
            </div>
        </div>

        <div class="timer-container">
            <svg class="timer-svg" width="76" height="76" viewBox="0 0 76 76">
                <defs>
                    <linearGradient id="timerGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                        <stop offset="0%" stop-color="#06b6d4" />
                        <stop offset="100%" stop-color="#10b981" />
                    </linearGradient>
                </defs>
                <circle class="timer-bg" cx="38" cy="38" r="34" />
                <circle class="timer-fill" id="timer-circle" cx="38" cy="38" r="34" />
            </svg>
            <div class="timer-info">
                <div class="timer-val"><span id="countdown">15</span>s</div>
                <div class="timer-sub">Auto-reconnecting to GUI...</div>
            </div>
        </div>

        <div class="btn-group">
            <button type="button" class="btn-primary-action" onclick="reconnectNow()">
                <span>⚡ Reconnect to Gateway Now</span>
            </button>
            <button type="button" class="btn-secondary-action" onclick="bypassDirect()">
                <span>👁️ Direct Upstream Pass-Through (Bypass Filter)</span>
            </button>
            <button type="button" class="btn-secondary-action" onclick="copyDiagnostics()">
                <span>📋 Copy Diagnostics for Support</span>
            </button>
        </div>
        <div id="copy-msg" class="copy-feedback">✓ Diagnostic telemetry copied to clipboard</div>
    </div>

    <script>
        var total = 15;
        var left = total;
        var circle = document.getElementById('timer-circle');
        var cd = document.getElementById('countdown');
        var maxOffset = 213.6; // 2 * PI * 34

        var timer = setInterval(function() {
            left -= 1;
            if (left <= 0) {
                clearInterval(timer);
                if (cd) cd.innerText = '0';
                if (circle) circle.style.strokeDashoffset = maxOffset;
                window.location.reload();
            } else {
                if (cd) cd.innerText = left;
                if (circle) {
                    var progress = (total - left) / total;
                    circle.style.strokeDashoffset = progress * maxOffset;
                }
            }
        }, 1000);

        function reconnectNow() {
            window.location.reload();
        }

        function bypassDirect() {
            document.cookie = 'gavasah_bypass_ban=1; path=/; max-age=3600';
            var currentUrl = new URL(window.location.href);
            currentUrl.searchParams.set('bypass_ban_interceptor', '1');
            window.location.href = currentUrl.toString();
        }

        function copyDiagnostics() {
            var diag = "GAVASAH GATEWAY DIAGNOSTICS\\n" +
                       "Gateway: {client_display} ({client_id})\\n" +
                       "Domain: {client_domain}\\n" +
                       "Event: Loopback Reverse Tunnel Ingress Restriction (HTTP 403)\\n" +
                       "Timestamp: " + new Date().toISOString() + "\\n" +
                       "User-Agent: " + navigator.userAgent;
            navigator.clipboard.writeText(diag).then(function() {
                var el = document.getElementById('copy-msg');
                if (el) {
                    el.style.display = 'block';
                    setTimeout(function() { el.style.display = 'none'; }, 3000);
                }
            }).catch(function() {
                alert("Diagnostics:\\n" + diag);
            });
        }
    </script>
</body>
</html>"""

_CLIENT_CACHE = {}
_CACHE_TTL = 3.0  # 3-second in-memory lookup cache to eliminate SQLite churn

def get_client_info(slug):
    """Fetches real-time client status directly from SQLite WAL database with 3s TTL caching."""
    slug_aliases = {
        'vaju-vja-house': 'vajju-vja-house',
        'vaju': 'vajju-vja-house',
        'vajju': 'vajju-vja-house'
    }
    slug = slug_aliases.get(slug, slug)
    now = time.time()
    cached = _CLIENT_CACHE.get(slug)
    if cached and (now - cached[0] < _CACHE_TTL):
        return cached[1]

    # Periodic cache cleanup to prevent memory growth
    if len(_CLIENT_CACHE) > 1000:
        for k in list(_CLIENT_CACHE.keys()):
            if now - _CLIENT_CACHE[k][0] > 10.0:
                _CLIENT_CACHE.pop(k, None)

    try:
        conn = sqlite3.connect(DB_PATH, timeout=5.0)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute(
            "SELECT c.client_id, c.name, c.dealer_id, c.dealer_name, c.dashboard_port, c.remote_enabled, "
            "c.network_json, c.wg_ip, "
            "d.status AS dealer_status "
            "FROM clients c "
            "LEFT JOIN dealers d ON c.dealer_id = d.id "
            "WHERE c.client_id = ? OR c.domain = ?",
            (slug, f"{slug}.gavasah.com")
        )
        row = cur.fetchone()

        if not row:
            clean_slug = re.sub(r'^(mr|mrs|ms|dr)-', '', slug.lower())
            cur.execute(
                "SELECT c.client_id, c.name, c.dealer_id, c.dealer_name, c.dashboard_port, c.remote_enabled, c.domain, "
                "c.network_json, c.wg_ip, "
                "d.status AS dealer_status "
                "FROM clients c "
                "LEFT JOIN dealers d ON c.dealer_id = d.id"
            )
            for r in cur.fetchall():
                cid = (r['client_id'] or '').lower()
                clean_cid = re.sub(r'^(mr|mrs|ms|dr)-', '', cid)
                if (clean_slug == clean_cid or 
                    clean_cid.startswith(clean_slug) or 
                    clean_slug.startswith(clean_cid)):
                    row = r
                    break
                name_slug = re.sub(r'[^a-z0-9]+', '-', (r['name'] or '').lower()).strip('-')
                clean_name = re.sub(r'^(mr|mrs|ms|dr)-', '', name_slug)
                if (clean_slug == clean_name or 
                    clean_name.startswith(clean_slug) or 
                    clean_slug.startswith(clean_name)):
                    row = r
                    break

        conn.close()

        if not row:
            res = {'status': 'NOT_FOUND', 'slug': slug}
            _CLIENT_CACHE[slug] = (now, res)
            return res

        # 1. Enforce Dealer Account Suspension (§3.C.1)
        dealer_status = (row['dealer_status'] or 'active').lower() if row['dealer_id'] != 'owner_master' else 'active'
        if dealer_status != 'active':
            res = {
                'status': 'SUSPENDED',
                'client_id': row['client_id'],
                'name': row['name'] or row['client_id'],
                'dealer_name': row['dealer_name'] or 'Authorized Dealer',
                'port': None
            }
            _CLIENT_CACHE[slug] = (now, res)
            return res

        # 2. Enforce Site Remote Toggle Suspension
        is_enabled = bool(row['remote_enabled'])
        if not is_enabled:
            res = {
                'status': 'SUSPENDED',
                'client_id': row['client_id'],
                'name': row['name'] or row['client_id'],
                'dealer_name': row['dealer_name'] or 'Authorized Dealer',
                'port': None
            }
            _CLIENT_CACHE[slug] = (now, res)
            return res

        port = int(row['dashboard_port']) if row['dashboard_port'] else None
        local_ip = None
        try:
            net_d = json.loads(row['network_json'] or '{}')
            local_ip = (net_d.get('local_ipv4') or net_d.get('ip') or '').strip()
            if local_ip in ['127.0.0.1', 'localhost', '0.0.0.0', '']:
                local_ip = None
        except Exception:
            pass
        wg_ip = (row['wg_ip'] or '').strip() if 'wg_ip' in row.keys() and row['wg_ip'] else None

        res = {
            'status': 'ACTIVE',
            'client_id': row['client_id'],
            'name': row['name'] or row['client_id'],
            'dealer_name': row['dealer_name'] or 'Authorized Dealer',
            'port': port,
            'local_ip': local_ip,
            'wg_ip': wg_ip
        }
        _CLIENT_CACHE[slug] = (now, res)
        if row['client_id'] and row['client_id'] != slug:
            _CLIENT_CACHE[row['client_id']] = (now, res)
        return res
    except Exception as e:
        print(f"[!] Dispatcher DB lookup error for {slug}: {e}", flush=True)
        return {'status': 'ERROR', 'error': str(e), 'slug': slug}

def queue_client_command(client_id, cmd_dict):
    """Queues an autonomous recovery command for the client to execute on its next pulse."""
    try:
        conn = sqlite3.connect(DB_PATH, timeout=5.0)
        conn.execute(
            "UPDATE clients SET pending_command = ? WHERE (client_id = ? OR domain LIKE ?) AND (pending_command IS NULL OR pending_command = '')",
            (json.dumps(cmd_dict), client_id, f"{client_id}%")
        )
        conn.commit()
        conn.close()
        print(f"[*] Autonomous Self-Healer queued '{cmd_dict.get('action')}' for client '{client_id}'", flush=True)
    except Exception as e:
        print(f"[!] Dispatcher error queuing command for {client_id}: {e}", flush=True)

def build_http_response(status_code, status_text, body_html):
    crlf = b"\r\n"
    body_bytes = body_html.encode('utf-8')
    headers = [
        f"HTTP/1.1 {status_code} {status_text}".encode('ascii'),
        b"Content-Type: text/html; charset=utf-8",
        f"Content-Length: {len(body_bytes)}".encode('ascii'),
        b"Connection: close",
        b"Cache-Control: no-store, no-cache, must-revalidate, max-age=0, post-check=0, pre-check=0",
        b"Pragma: no-cache",
        b"Expires: 0"
    ]
    
    header_block = crlf.join(headers) + crlf + crlf
    return header_block + body_bytes

import ssl
import sys

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE

try:
    sys.stdout.reconfigure(line_buffering=True)
except Exception:
    pass

# Short-lived idempotency cache strictly scoped by (slug, authorization_code)
_AUTH_TOKEN_CACHE = {}   # (slug, code) -> (timestamp, response_bytes)
_IN_FLIGHT_AUTH = {}     # (slug, code) -> asyncio.Event()

# Dynamic (host, port) -> bool SSL/TLS cache (learned from real handshakes/responses)
PORT_SSL_CACHE = {"127.0.0.1:10011": True}


def strip_untrusted_forwarded_headers(raw_data):
    """Strips X-Forwarded-For so Home Assistant Core does not reject with 400 when trusted_proxies omits loopback."""
    try:
        sep = b"\r\n\r\n"
        if sep not in raw_data:
            return raw_data
        hdr_part, body_part = raw_data.split(sep, 1)
        lines = hdr_part.split(b"\r\n")
        clean_lines = [l for l in lines if not l.lower().startswith(b"x-forwarded-for:")]
        return b"\r\n".join(clean_lines) + sep + body_part
    except Exception:
        return raw_data


def _parse_headers(header_block_bytes):
    """Parse HTTP start line + headers list and lowercase lookup dict."""
    lines = header_block_bytes.split(b"\r\n")
    start_line = lines[0].decode("latin1", errors="replace") if lines else ""
    headers = []
    hdr_map = {}
    for line in lines[1:]:
        if b":" not in line:
            continue
        k_b, v_b = line.split(b":", 1)
        k = k_b.decode("latin1", errors="replace").strip()
        v = v_b.decode("latin1", errors="replace").strip()
        headers.append((k, v))
        kl = k.lower()
        if kl in hdr_map:
            hdr_map[kl] = f"{hdr_map[kl]}, {v}"
        else:
            hdr_map[kl] = v
    return start_line, headers, hdr_map


async def _read_until(reader, buf, marker, max_bytes=65536, timeout=30.0):
    while True:
        idx = buf.find(marker)
        if idx != -1:
            return idx
        if len(buf) >= max_bytes:
            raise ValueError("Header size limit exceeded")
        chunk = await asyncio.wait_for(reader.read(8192), timeout=timeout)
        if not chunk:
            return -1
        buf.extend(chunk)


async def _read_exact(reader, buf, n, timeout=30.0):
    while len(buf) < n:
        chunk = await asyncio.wait_for(reader.read(max(4096, min(65536, n - len(buf)))), timeout=timeout)
        if not chunk:
            raise EOFError("Unexpected EOF reading exact body length")
        buf.extend(chunk)
    out = bytes(buf[:n])
    del buf[:n]
    return out


async def _read_chunked_body_decoded(reader, buf, max_bytes=16 * 1024 * 1024, timeout=30.0):
    """Read an HTTP/1.1 chunked request body and return decoded payload bytes."""
    out = bytearray()
    while True:
        idx = await _read_until(reader, buf, b"\r\n", max_bytes=65536, timeout=timeout)
        if idx == -1:
            raise EOFError("Unexpected EOF in chunked request size line")
        size_line = bytes(buf[:idx]).split(b";", 1)[0].strip()
        del buf[: idx + 2]
        chunk_size = int(size_line, 16)
        if chunk_size == 0:
            # Consume trailing headers ending with empty line
            while True:
                t_idx = await _read_until(reader, buf, b"\r\n", max_bytes=16384, timeout=timeout)
                if t_idx == -1:
                    break
                line = bytes(buf[:t_idx])
                del buf[: t_idx + 2]
                if line == b"":
                    break
            return bytes(out)
        if len(out) + chunk_size > max_bytes:
            raise ValueError("Chunked request body too large")
        chunk_data = await _read_exact(reader, buf, chunk_size, timeout=timeout)
        out.extend(chunk_data)
        crlf = await _read_exact(reader, buf, 2, timeout=timeout)
        if crlf != b"\r\n":
            raise ValueError("Invalid chunk terminator")


async def read_http_request(reader, buf, timeout=60.0):
    """
    Read one complete HTTP/1.1 request from a persistent downstream/Caddy connection.
    Returns dict or None on clean EOF.
    """
    idx = await _read_until(reader, buf, b"\r\n\r\n", max_bytes=32768, timeout=timeout)
    if idx == -1:
        return None
    hdr_raw = bytes(buf[:idx])
    del buf[: idx + 4]
    start_line, headers, hdr_map = _parse_headers(hdr_raw)
    parts = start_line.split(" ", 2)
    method = parts[0].upper() if parts else ""
    target = parts[1] if len(parts) > 1 else "/"
    version = parts[2] if len(parts) > 2 else "HTTP/1.1"

    te = hdr_map.get("transfer-encoding", "").lower()
    body = b""
    if "chunked" in te:
        body = await _read_chunked_body_decoded(reader, buf, timeout=timeout)
    elif "content-length" in hdr_map:
        cl = int(hdr_map["content-length"].split(",")[0].strip() or "0")
        if cl > 0:
            body = await _read_exact(reader, buf, cl, timeout=timeout)

    return {
        "start_line": start_line,
        "method": method,
        "target": target,
        "version": version,
        "headers": headers,
        "hdr_map": hdr_map,
        "body": body,
    }


def serialize_upstream_request(req, force_close=True):
    """Build HTTP/1.1 request bytes for upstream HA without X-Forwarded-For and safely framed."""
    is_ws = req["hdr_map"].get("upgrade", "").lower() == "websocket"
    out_lines = [req["start_line"].encode("latin1", errors="replace")]
    has_cl = False
    for k, v in req["headers"]:
        kl = k.lower()
        if kl == "x-forwarded-for":
            continue
        if kl == "connection" and force_close and not is_ws:
            continue
        if kl == "transfer-encoding" and "chunked" in v.lower():
            continue
        if kl == "content-length":
            if req["body"] or int(v.split(",")[0].strip() or "0") == len(req["body"]):
                has_cl = True
                out_lines.append(f"{k}: {len(req['body'])}".encode("latin1"))
            continue
        out_lines.append(f"{k}: {v}".encode("latin1", errors="replace"))
    if req["body"] and not has_cl:
        out_lines.append(f"Content-Length: {len(req['body'])}".encode("ascii"))
    if force_close and not is_ws:
        out_lines.append(b"Connection: close")
    return b"\r\n".join(out_lines) + b"\r\n\r\n" + req["body"]


def extract_slug_from_host(host_header):
    host_str = (host_header or "").strip()
    if ":" in host_str:
        host_str = host_str.split(":", 1)[0]
    if not host_str:
        return None
    if host_str.endswith(".gavasah.com"):
        return host_str[: -len(".gavasah.com")]
    return host_str


async def read_full_http_response(initial_chunk, up_reader, timeout=10.0):
    buf = bytearray(initial_chunk or b"")
    while b"\r\n\r\n" not in buf:
        try:
            chunk = await asyncio.wait_for(up_reader.read(4096), timeout=timeout)
            if not chunk:
                break
            buf.extend(chunk)
        except Exception:
            break

    if b"\r\n\r\n" not in buf:
        return bytes(buf)

    hdr, body = bytes(buf).split(b"\r\n\r\n", 1)
    _, _, hdr_map = _parse_headers(hdr)
    if "chunked" in hdr_map.get("transfer-encoding", "").lower():
        while not (body.endswith(b"\r\n0\r\n\r\n") or body.startswith(b"0\r\n\r\n")):
            try:
                chunk = await asyncio.wait_for(up_reader.read(65536), timeout=timeout)
                if not chunk:
                    break
                buf.extend(chunk)
                body = bytes(buf).split(b"\r\n\r\n", 1)[1]
            except Exception:
                break
        return bytes(buf)

    m = re.search(rb"content-length:\s*(\d+)", hdr, re.IGNORECASE)
    if m:
        cl = int(m.group(1))
        needed = cl - len(body)
        while needed > 0:
            try:
                chunk = await asyncio.wait_for(up_reader.read(min(needed, 65536)), timeout=timeout)
                if not chunk:
                    break
                buf.extend(chunk)
                needed -= len(chunk)
            except Exception:
                break
        return bytes(buf)

    # Read until upstream EOF (Connection: close fallback)
    while True:
        try:
            chunk = await asyncio.wait_for(up_reader.read(65536), timeout=timeout)
            if not chunk:
                break
            buf.extend(chunk)
        except Exception:
            break
    return bytes(buf)


def get_auth_code_from_request(raw_data):
    """Extracts authorization_code from POST /auth/token request body (multipart, urlencoded, or JSON)."""
    try:
        if b"/auth/token" not in raw_data:
            return None
        body = raw_data.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in raw_data else raw_data
        # Never dedupe refresh_token requests as authorization codes
        if b"grant_type=refresh_token" in body or b'"refresh_token"' in body:
            return None

        m = re.search(rb"(?:^|[&?])code=([a-zA-Z0-9_-]+)", body)
        if m:
            return m.group(1).decode("ascii", errors="ignore")

        m_json = re.search(rb'"code"\s*:\s*"([a-zA-Z0-9_-]+)"', body)
        if m_json:
            return m_json.group(1).decode("ascii", errors="ignore")

        idx = body.find(b'name="code"')
        if idx == -1:
            idx = body.find(b"name='code'")
        if idx != -1:
            part = body[idx + 11 : idx + 120]
            for sep in [b"\r\n\r\n", b"\n\n"]:
                if sep in part:
                    val = part.split(sep, 1)[1].split(b"\r", 1)[0].split(b"\n", 1)[0].strip()
                    return val.decode("ascii", errors="ignore")
    except Exception:
        pass
    return None


def _looks_like_http_response(chunk):
    return bool(chunk and chunk.startswith(b"HTTP/"))


async def _try_plain(host, port, clean_initial_data, probe_timeout=2.5):
    up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=None), timeout=2.5)
    if clean_initial_data:
        up_writer.write(clean_initial_data)
        await up_writer.drain()
        first_chunk = await asyncio.wait_for(up_reader.read(65536), timeout=probe_timeout)
        if first_chunk == b"" or first_chunk[:1] == b"\x15":
            up_writer.close()
            try:
                await up_writer.wait_closed()
            except Exception:
                pass
            raise ConnectionResetError("Upstream closed or returned TLS alert on plain TCP")
        return up_reader, up_writer, first_chunk
    return up_reader, up_writer, None


async def _try_ssl(host, port, clean_initial_data):
    ssl_reader, ssl_writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=SSL_CTX),
        timeout=3.5,
    )
    if clean_initial_data:
        ssl_writer.write(clean_initial_data)
        await ssl_writer.drain()
    return ssl_reader, ssl_writer, None


async def _connect_single_target(host, port, clean_initial_data):
    """Attempt connection to (host, port) with safe dynamic HTTP/TLS detection."""
    cache_key = f"{host}:{port}"
    cached_ssl = PORT_SSL_CACHE.get(cache_key)

    if cached_ssl is True:
        try:
            return await _try_ssl(host, port, clean_initial_data)
        except ssl.SSLError:
            PORT_SSL_CACHE.pop(cache_key, None)
        except Exception:
            pass

    if cached_ssl is False:
        try:
            up_reader, up_writer, chunk = await _try_plain(host, port, clean_initial_data, probe_timeout=8.0)
            return up_reader, up_writer, chunk
        except (ConnectionResetError, ssl.SSLError):
            PORT_SSL_CACHE.pop(cache_key, None)
        except asyncio.TimeoutError:
            PORT_SSL_CACHE.pop(cache_key, None)
        except Exception:
            return None, None, None

    # Unknown protocol on (host, port): probe SSL first ONLY on empty/TLS-alert/timeout from plain HTTP
    try:
        up_reader, up_writer, first_chunk = await _try_plain(host, port, clean_initial_data, probe_timeout=2.5)
        if _looks_like_http_response(first_chunk):
            PORT_SSL_CACHE[cache_key] = False
        return up_reader, up_writer, first_chunk
    except (ConnectionResetError, asyncio.TimeoutError, Exception):
        try:
            ssl_reader, ssl_writer, _ = await _try_ssl(host, port, clean_initial_data)
            PORT_SSL_CACHE[cache_key] = True
            return ssl_reader, ssl_writer, None
        except Exception:
            return None, None, None


async def connect_upstream(client_info, clean_initial_data):
    """
    Connects to target gateway using resilient multi-path resolution:
    1. Loopback reverse tunnel (127.0.0.1:target_port)
    2. Direct local LAN IP (local_ip:8123) if reachable on host network
    3. WireGuard overlay IP (wg_ip:8123) if configured
    """
    target_port = client_info.get("port")
    local_ip = client_info.get("local_ip")
    wg_ip = client_info.get("wg_ip")

    candidates = []
    if target_port:
        candidates.append(("127.0.0.1", target_port))
    if local_ip:
        candidates.append((local_ip, 8123))
    if wg_ip:
        candidates.append((wg_ip, 8123))

    for host, port in candidates:
        r, w, chunk = await _connect_single_target(host, port, clean_initial_data)
        if r and w:
            return r, w, chunk

    return None, None, None


def _build_fixed_body_response(status_line_bytes, header_lines_bytes, body_bytes, keep_alive=True):
    """Rewrite response headers to safe exact Content-Length framing so keep-alive stays synchronized."""
    filtered = []
    for line in header_lines_bytes:
        kl = line.split(b":", 1)[0].strip().lower()
        if kl in (b"content-length", b"transfer-encoding", b"connection"):
            continue
        filtered.append(line)
    filtered.append(f"Content-Length: {len(body_bytes)}".encode("ascii"))
    filtered.append(b"Connection: keep-alive" if keep_alive else b"Connection: close")
    return status_line_bytes + b"\r\n" + b"\r\n".join(filtered) + b"\r\n\r\n" + body_bytes


def _rewrite_response_connection_header(header_bytes, keep_alive=True):
    lines = header_bytes.split(b"\r\n")
    out = [lines[0]]
    for line in lines[1:]:
        kl = line.split(b":", 1)[0].strip().lower()
        if kl == b"connection":
            continue
        out.append(line)
    out.append(b"Connection: keep-alive" if keep_alive else b"Connection: close")
    return b"\r\n".join(out) + b"\r\n\r\n"


def _parse_status_code(header_bytes):
    first = header_bytes.split(b"\r\n", 1)[0]
    parts = first.split(b" ", 2)
    try:
        return int(parts[1]) if len(parts) > 1 else 200
    except Exception:
        return 200


async def _stream_chunked_response(up_reader, up_buf, writer, timeout=15.0):
    """Read upstream HTTP/1.1 chunked body cleanly to terminator 0\\r\\n...\\r\\n and forward exact wire chunks."""
    while True:
        idx = await _read_until(up_reader, up_buf, b"\r\n", max_bytes=65536, timeout=timeout)
        if idx == -1:
            raise EOFError("Upstream closed mid-chunked response")
        raw_line = bytes(up_buf[: idx + 2])
        del up_buf[: idx + 2]
        writer.write(raw_line)
        size_hex = raw_line[:-2].split(b";", 1)[0].strip()
        chunk_size = int(size_hex, 16)
        if chunk_size == 0:
            while True:
                t_idx = await _read_until(up_reader, up_buf, b"\r\n", max_bytes=16384, timeout=timeout)
                if t_idx == -1:
                    writer.write(b"\r\n")
                    await writer.drain()
                    return
                t_line = bytes(up_buf[: t_idx + 2])
                del up_buf[: t_idx + 2]
                writer.write(t_line)
                if t_line == b"\r\n":
                    await writer.drain()
                    return
        need = chunk_size + 2
        while need > 0:
            if not up_buf:
                c = await asyncio.wait_for(up_reader.read(min(need, 65536)), timeout=timeout)
                if not c:
                    raise EOFError("Upstream closed mid-chunk data")
                up_buf.extend(c)
            take = min(need, len(up_buf))
            writer.write(bytes(up_buf[:take]))
            del up_buf[:take]
            need -= take
        await writer.drain()


async def _stream_content_length_response(up_reader, up_buf, writer, total_len, timeout=15.0):
    rem = total_len
    if up_buf and rem > 0:
        take = min(rem, len(up_buf))
        writer.write(bytes(up_buf[:take]))
        del up_buf[:take]
        rem -= take
        await writer.drain()
    while rem > 0:
        chunk = await asyncio.wait_for(up_reader.read(min(rem, 65536)), timeout=timeout)
        if not chunk:
            raise EOFError("Upstream closed before Content-Length completed")
        writer.write(chunk)
        await writer.drain()
        rem -= len(chunk)


async def _heal_stale_login_flow(client_info, slug, req_body_bytes):
    data_dict = json.loads(req_body_bytes.decode("utf-8", errors="ignore"))
    u_user = data_dict.get("username")
    u_pass = data_dict.get("password")
    u_client_id = data_dict.get("client_id") or f"https://{slug}.gavasah.com/"
    if not (u_user and u_pass):
        return None

    host_hdr = f"{slug}.gavasah.com"
    flow_init_body = json.dumps({
        "client_id": u_client_id,
        "handler": ["homeassistant", None],
        "redirect_uri": f"https://{slug}.gavasah.com/?auth_callback=1",
    }).encode("utf-8")
    flow_init_req = (
        f"POST /auth/login_flow HTTP/1.1\r\n"
        f"Host: {host_hdr}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(flow_init_body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + flow_init_body

    up_r1, up_w1, p1 = await connect_upstream(client_info, flow_init_req)
    if not up_r1 or not up_w1:
        return None
    try:
        flow_resp = await read_full_http_response(p1, up_r1, timeout=6.0)
    finally:
        try:
            up_w1.close()
            await up_w1.wait_closed()
        except Exception:
            pass

    if b"\r\n\r\n" not in flow_resp:
        return None
    f_dict = json.loads(flow_resp.split(b"\r\n\r\n", 1)[1].decode("utf-8", errors="ignore"))
    new_flow_id = f_dict.get("flow_id")
    if not new_flow_id:
        return None

    cred_body = json.dumps({
        "client_id": u_client_id,
        "username": u_user,
        "password": u_pass,
    }).encode("utf-8")
    cred_req = (
        f"POST /auth/login_flow/{new_flow_id} HTTP/1.1\r\n"
        f"Host: {host_hdr}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(cred_body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + cred_body

    up_r2, up_w2, p2 = await connect_upstream(client_info, cred_req)
    if not up_r2 or not up_w2:
        return None
    try:
        healed_resp = await read_full_http_response(p2, up_r2, timeout=8.0)
    finally:
        try:
            up_w2.close()
            await up_w2.wait_closed()
        except Exception:
            pass

    if healed_resp:
        print(f"[LOGIN_FLOW_HEALED] slug={slug} flow_id={new_flow_id}", flush=True)
    return healed_resp


def _send_ban_healing_page(client_info, slug, writer):
    cid = client_info.get("client_id") or slug
    queue_client_command(cid, {"action": "unban_and_fix", "restart_core": True, "reason": "ingress_403_detected"})
    client_display = html.escape(client_info.get("name") or slug)
    client_domain = html.escape(client_info.get("domain") or (slug + ".gavasah.com"))
    resp_html = (
        IP_BAN_HEALING_HTML_TEMPLATE
        .replace("{client_display}", client_display)
        .replace("{client_domain}", client_domain)
        .replace("{client_id}", html.escape(cid))
    )
    writer.write(build_http_response(200, "OK", resp_html))


async def _handle_websocket_upgrade(req, req_raw, client_buf, client_info, slug, is_bypass, reader, writer):
    up_reader, up_writer, primed = await connect_upstream(client_info, req_raw)
    if not up_reader or not up_writer:
        client_display = html.escape(client_info.get("name") or slug)
        dealer_name = html.escape(client_info.get("dealer_name") or "Authorized Dealer")
        writer.write(build_http_response(503, "Service Unavailable", OFFLINE_HTML_TEMPLATE.format(client_display=client_display, dealer_name=dealer_name)))
        await writer.drain()
        return

    try:
        up_buf = bytearray(primed or b"")
        idx = await _read_until(up_reader, up_buf, b"\r\n\r\n", max_bytes=32768, timeout=10.0)
        if idx == -1:
            return
        hdr_bytes = bytes(up_buf[:idx])
        status_code = _parse_status_code(hdr_bytes)
        if not is_bypass and status_code == 403 and (b"403 Forbidden" in hdr_bytes or b"403: Forbidden" in hdr_bytes or b"403 " in hdr_bytes):
            _send_ban_healing_page(client_info, slug, writer)
            await writer.drain()
            return

        # Write full response buffer received so far (101 Switching Protocols + any initial frames)
        writer.write(bytes(up_buf))
        up_buf.clear()
        await writer.drain()

        if client_buf:
            up_writer.write(bytes(client_buf))
            client_buf.clear()
            await up_writer.drain()

        async def _pipe_raw(src, dst):
            try:
                while True:
                    buf = await src.read(65536)
                    if not buf:
                        break
                    dst.write(buf)
                    await dst.drain()
            except Exception:
                pass
            finally:
                try:
                    dst.close()
                except Exception:
                    pass

        await asyncio.gather(_pipe_raw(reader, up_writer), _pipe_raw(up_reader, writer))
    finally:
        try:
            up_writer.close()
        except Exception:
            pass


async def _handle_single_http_request(req, reader, writer, client_buf):
    """
    Dispatch ONE HTTP request strictly by its own Host header.
    Returns True if the downstream keep-alive loop may continue cleanly, False to close.
    """
    target = req["target"]
    if target.startswith("/api/debug-auth-cache"):
        dbg = {"auth_tokens": [f"{s}:{c[:6]}" for s, c in _AUTH_TOKEN_CACHE.keys()]}
        d_body = json.dumps(dbg).encode("utf-8")
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
            + str(len(d_body)).encode()
            + b"\r\nConnection: close\r\n\r\n"
            + d_body
        )
        await writer.drain()
        return False

    slug = extract_slug_from_host(req["hdr_map"].get("host"))
    if not slug:
        return False

    client_info = get_client_info(slug)
    status = client_info.get("status")
    client_display = html.escape(client_info.get("name") or slug)
    dealer_name = html.escape(client_info.get("dealer_name") or "Authorized Dealer")

    if status == "SUSPENDED":
        writer.write(build_http_response(200, "OK", SUSPENSION_HTML_TEMPLATE.format(client_display=client_display, dealer_name=dealer_name)))
        await writer.drain()
        return False

    if status in ["NOT_FOUND", "ERROR"]:
        resp_html = f"""<!DOCTYPE html><html><body style="background:#060913;color:#fff;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;"><div style="text-align:center;max-width:480px;padding:30px;"><h2 style="color:#ef4444;">Gateway Not Found</h2><p style="color:#94a3b8;line-height:1.6;">Gateway <code>{html.escape(slug)}</code> is not registered on GAVASAH Cloud.<br><br>Please contact your Authorized Dealer or Manufacturer.</p></div></body></html>"""
        writer.write(build_http_response(404, "Not Found", resp_html))
        await writer.drain()
        return False

    if not client_info.get("port") and not client_info.get("local_ip") and not client_info.get("wg_ip"):
        writer.write(build_http_response(502, "Bad Gateway", OFFLINE_HTML_TEMPLATE.format(client_display=client_display, dealer_name=dealer_name)))
        await writer.drain()
        return False

    want_close = req["hdr_map"].get("connection", "").lower() == "close" or req["version"] == "HTTP/1.0"
    keep_alive_down = not want_close
    req_raw = serialize_upstream_request(req, force_close=True)

    is_bypass = (
        "bypass_ban_interceptor=1" in target
        or "gavasah_bypass_ban=1" in req["hdr_map"].get("cookie", "")
        or "x-gavasah-bypass-ban" in req["hdr_map"]
    )

    if req["hdr_map"].get("upgrade", "").lower() == "websocket":
        await _handle_websocket_upgrade(req, req_raw, client_buf, client_info, slug, is_bypass, reader, writer)
        return False

    # Short-TTL idempotent dedupe ONLY when (slug, auth_code) matches an authorization_code POST
    is_token_request = req["method"] == "POST" and target.startswith("/auth/token")
    auth_code = get_auth_code_from_request(req_raw) if is_token_request else None
    cache_key = (slug, auth_code) if auth_code else None
    in_flight_evt = None

    if cache_key:
        now_a = time.time()
        # Evict expired token entries
        for k_old in [k for k, v in _AUTH_TOKEN_CACHE.items() if now_a - v[0] > 30.0]:
            _AUTH_TOKEN_CACHE.pop(k_old, None)

        cached_tok = _AUTH_TOKEN_CACHE.get(cache_key)
        if cached_tok and (now_a - cached_tok[0] < 30.0):
            hdr_part, body_part = cached_tok[1].split(b"\r\n\r\n", 1)
            lines = hdr_part.split(b"\r\n")
            writer.write(_build_fixed_body_response(lines[0], lines[1:], body_part, keep_alive=keep_alive_down))
            await writer.drain()
            print(f"[AUTH_CACHE_HIT] slug={slug} code={auth_code[:10]}", flush=True)
            return keep_alive_down

        if cache_key in _IN_FLIGHT_AUTH:
            evt = _IN_FLIGHT_AUTH[cache_key]
            try:
                await asyncio.wait_for(evt.wait(), timeout=4.0)
            except Exception:
                pass
            cached_tok = _AUTH_TOKEN_CACHE.get(cache_key)
            if cached_tok:
                hdr_part, body_part = cached_tok[1].split(b"\r\n\r\n", 1)
                lines = hdr_part.split(b"\r\n")
                writer.write(_build_fixed_body_response(lines[0], lines[1:], body_part, keep_alive=keep_alive_down))
                await writer.drain()
                print(f"[AUTH_IN_FLIGHT_RESOLVED] slug={slug} code={auth_code[:10]}", flush=True)
                return keep_alive_down

        in_flight_evt = asyncio.Event()
        _IN_FLIGHT_AUTH[cache_key] = in_flight_evt

    up_reader = None
    up_writer = None
    try:
        up_reader, up_writer, primed = await connect_upstream(client_info, req_raw)
        if not up_reader or not up_writer:
            writer.write(build_http_response(503, "Service Unavailable", OFFLINE_HTML_TEMPLATE.format(client_display=client_display, dealer_name=dealer_name)))
            await writer.drain()
            return False

        up_buf = bytearray(primed or b"")
        resp_timeout = 12.0 if target.startswith("/auth/") else 15.0
        idx = await _read_until(up_reader, up_buf, b"\r\n\r\n", max_bytes=65536, timeout=resp_timeout)
        if idx == -1:
            writer.write(build_http_response(502, "Bad Gateway", OFFLINE_HTML_TEMPLATE.format(client_display=client_display, dealer_name=dealer_name)))
            await writer.drain()
            return False

        hdr_bytes = bytes(up_buf[:idx])
        del up_buf[: idx + 4]
        _, _, up_hdr_map = _parse_headers(hdr_bytes)
        status_code = _parse_status_code(hdr_bytes)

        # Read full small response for 403 ban detection, stale login flow healing, or /auth/token
        is_stale_flow_cand = req["method"] == "POST" and target.startswith("/auth/login_flow/") and status_code == 404
        is_small_inspect = status_code == 403 or is_stale_flow_cand or target.startswith("/auth/")

        if is_small_inspect:
            te = up_hdr_map.get("transfer-encoding", "").lower()
            body = b""
            if req["method"] == "HEAD" or status_code in (204, 304) or 100 <= status_code < 200:
                body = b""
            elif "chunked" in te:
                body = await _read_chunked_body_decoded(up_reader, up_buf, timeout=resp_timeout)
            elif "content-length" in up_hdr_map:
                cl = int(up_hdr_map["content-length"].split(",")[0].strip() or "0")
                if cl > 0:
                    body = await _read_exact(up_reader, up_buf, cl, timeout=resp_timeout)
            else:
                while True:
                    c = await asyncio.wait_for(up_reader.read(65536), timeout=resp_timeout)
                    if not c:
                        body = bytes(up_buf)
                        up_buf.clear()
                        break
                    up_buf.extend(c)

            if not is_bypass and status_code == 403 and (b"403: Forbidden" in body or b"403 Forbidden" in body or b"403 Forbidden" in hdr_bytes):
                _send_ban_healing_page(client_info, slug, writer)
                await writer.drain()
                return False

            if is_stale_flow_cand and (b"Invalid flow specified" in body or b"Invalid flow" in body):
                try:
                    healed = await _heal_stale_login_flow(client_info, slug, req["body"])
                    if healed and b"\r\n\r\n" in healed:
                        h_hdr, h_body = healed.split(b"\r\n\r\n", 1)
                        h_lines = h_hdr.split(b"\r\n")
                        writer.write(_build_fixed_body_response(h_lines[0], h_lines[1:], h_body, keep_alive=keep_alive_down))
                        await writer.drain()
                        return keep_alive_down
                except Exception as ex:
                    print(f"[!] Login flow recovery exception for {slug}: {ex}", flush=True)

            hdr_lines = hdr_bytes.split(b"\r\n")
            resp_wire = _build_fixed_body_response(hdr_lines[0], hdr_lines[1:], body, keep_alive=keep_alive_down)

            if cache_key and status_code == 200 and b'"access_token"' in body:
                _AUTH_TOKEN_CACHE[cache_key] = (time.time(), resp_wire)
                print(f"[AUTH_TOKEN_SUCCESS] slug={slug} code={auth_code[:10]}", flush=True)
            elif is_token_request and status_code == 200 and b'"access_token"' in body:
                print(f"[AUTH_TOKEN_SUCCESS] slug={slug} code=refresh", flush=True)

            writer.write(resp_wire)
            await writer.drain()
            return keep_alive_down

        # Streaming pass-through for assets, API calls, etc. with exact HTTP/1.1 framing
        te = up_hdr_map.get("transfer-encoding", "").lower()
        is_bodyless = req["method"] == "HEAD" or status_code in (204, 304) or 100 <= status_code < 200

        if is_bodyless:
            writer.write(_rewrite_response_connection_header(hdr_bytes, keep_alive=keep_alive_down))
            await writer.drain()
            return keep_alive_down

        if "chunked" in te:
            writer.write(_rewrite_response_connection_header(hdr_bytes, keep_alive=keep_alive_down))
            await writer.drain()
            await _stream_chunked_response(up_reader, up_buf, writer, timeout=resp_timeout)
            return keep_alive_down

        if "content-length" in up_hdr_map:
            cl = int(up_hdr_map["content-length"].split(",")[0].strip() or "0")
            writer.write(_rewrite_response_connection_header(hdr_bytes, keep_alive=keep_alive_down))
            await writer.drain()
            await _stream_content_length_response(up_reader, up_buf, writer, cl, timeout=resp_timeout)
            return keep_alive_down

        # Unknown length: stream until upstream EOF with Connection: close
        writer.write(_rewrite_response_connection_header(hdr_bytes, keep_alive=False))
        if up_buf:
            writer.write(bytes(up_buf))
            up_buf.clear()
        await writer.drain()
        while True:
            chunk = await asyncio.wait_for(up_reader.read(65536), timeout=resp_timeout)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
        return False

    finally:
        if in_flight_evt:
            in_flight_evt.set()
            _IN_FLIGHT_AUTH.pop(cache_key, None)
        if up_writer:
            try:
                up_writer.close()
                await up_writer.wait_closed()
            except Exception:
                pass


async def handle_connection(reader, writer):
    client_buf = bytearray()
    try:
        while True:
            try:
                req = await read_http_request(reader, client_buf, timeout=65.0)
            except asyncio.TimeoutError:
                break
            if not req:
                break
            keep_open = await _handle_single_http_request(req, reader, writer, client_buf)
            if not keep_open:
                break
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def main():
    server = await asyncio.start_server(handle_connection, "0.0.0.0", 10000)
    print("[*] GAVASAH Autonomous Dynamic Ingress Dispatcher active on port 10000...", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
