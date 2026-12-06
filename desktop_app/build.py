"""Cross-platform PyInstaller & bundle packager for Gavasah Cloud Command Center."""
import io
import os
import subprocess
import sys
import tarfile
import zipfile
from PIL import Image, ImageDraw

HERE = os.path.dirname(os.path.abspath(__file__))
DIST_DIR = os.path.join(HERE, "dist")
BUILD_DIR = os.path.join(HERE, "build")
PORTABLE_FILES = ("app.py", "vpn_manager.py", "multicast_relay.py", "lan_bridge.py", "requirements.txt", "icon.png", "README.md")

MAC_COMMAND_SH = """#!/bin/bash
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"
if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 is required. Install with: brew install python"
  exit 1
fi
if [ ! -d ".venv" ]; then
  echo "[*] Creating virtual environment for Gavasah Command Center..."
  python3 -m venv .venv
  .venv/bin/python -m pip install --upgrade pip -q
  .venv/bin/pip install -r requirements.txt -q
fi
if ! command -v wg-quick >/dev/null 2>&1; then
  echo "[!] Notice: install WireGuard tools for Remote LAN VPN: brew install wireguard-tools"
fi
exec .venv/bin/python app.py
"""

LINUX_RUN_SH = """#!/usr/bin/env bash
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"
if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 is required (sudo apt install python3 python3-venv)."
  exit 1
fi
if [ ! -d ".venv" ]; then
  echo "[*] Creating virtual environment for Gavasah Command Center..."
  python3 -m venv --system-site-packages .venv
  .venv/bin/python -m pip install --upgrade pip -q
  .venv/bin/pip install -r requirements.txt PyGObject -q || .venv/bin/pip install -r requirements.txt -q
fi
exec .venv/bin/python app.py
"""


def build_portable_bundles(out_dir=DIST_DIR):
    """Build ready-to-launch macOS (.zip) and Linux (.tar.gz) packages from desktop_app source."""
    os.makedirs(out_dir, exist_ok=True)
    ensure_icons()
    mac_zip = os.path.join(out_dir, "GavasahCommandCenter-macOS.zip")
    linux_tgz = os.path.join(out_dir, "GavasahCommandCenter-Linux.tar.gz")

    root_folder = "GavasahCommandCenter"
    with zipfile.ZipFile(mac_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname in PORTABLE_FILES:
            zf.write(os.path.join(HERE, fname), f"{root_folder}/{fname}")
        zi = zipfile.ZipInfo(f"{root_folder}/Gavasah Desktop.command")
        zi.external_attr = 0o755 << 16
        zf.writestr(zi, MAC_COMMAND_SH.encode("utf-8"))

    with tarfile.open(linux_tgz, "w:gz") as tf:
        for fname in PORTABLE_FILES:
            tf.add(os.path.join(HERE, fname), arcname=f"{root_folder}/{fname}")
        data = LINUX_RUN_SH.encode("utf-8")
        ti = tarfile.TarInfo(name=f"{root_folder}/run-gavasah-desktop.sh")
        ti.size = len(data)
        ti.mode = 0o755
        tf.addfile(ti, io.BytesIO(data))

    return mac_zip, linux_tgz


def ensure_vendor_wireguard():
    """Bundle standalone WireGuard runtime binaries directly inside desktop_app/vendor/<platform>/."""
    if sys.platform == "win32":
        vdir = os.path.join(HERE, "vendor", "win64")
        wg_exe = os.path.join(vdir, "wireguard.exe")
        wg_cli = os.path.join(vdir, "wg.exe")
        if os.path.isfile(wg_exe) and os.path.isfile(wg_cli):
            return vdir
        os.makedirs(vdir, exist_ok=True)
        import tempfile, urllib.request, shutil
        with tempfile.TemporaryDirectory() as tmp:
            # Normalize clean Windows temp path without spaces so msiexec /a extracts cleanly
            msi_path = os.path.join(tmp, "wg.msi")
            ext_dir = os.path.join(tmp, "ext")
            idx_html = urllib.request.urlopen("https://download.wireguard.com/windows-client/", timeout=20).read().decode("utf-8", "ignore")
            import re
            vers = sorted(set(re.findall(r"wireguard-amd64-[\d.]+\.msi", idx_html)))
            msi_name = vers[-1] if vers else "wireguard-amd64-1.1.1.msi"
            print(f"[+] Downloading official WireGuard Windows runtime ({msi_name}) to bundle...", flush=True)
            urllib.request.urlretrieve(f"https://download.wireguard.com/windows-client/{msi_name}", msi_path)
            subprocess.run(["msiexec", "/a", msi_path, "/qn", f"TARGETDIR={ext_dir}"], check=True)
            for fname in ("wireguard.exe", "wg.exe"):
                src_f = os.path.join(ext_dir, "WireGuard", fname)
                if os.path.isfile(src_f):
                    shutil.copy2(src_f, os.path.join(vdir, fname))
        assert os.path.isfile(wg_exe), "Failed to bundle wireguard.exe into vendor/win64"
        return vdir

    if sys.platform == "darwin":
        vdir = os.path.join(HERE, "vendor", "macos")
        os.makedirs(vdir, exist_ok=True)
        import shutil
        for bname in ("wg", "wireguard-go"):
            for prefix in ("/opt/homebrew/bin", "/usr/local/bin"):
                cand = os.path.join(prefix, bname)
                if os.path.isfile(cand):
                    shutil.copy2(cand, os.path.join(vdir, bname))
                    os.chmod(os.path.join(vdir, bname), 0o755)
                    break
        return vdir

    vdir = os.path.join(HERE, "vendor", "linux")
    os.makedirs(vdir, exist_ok=True)
    import shutil
    for bname in ("wg", "wireguard-go"):
        cand = shutil.which(bname)
        if cand and os.path.isfile(cand):
            shutil.copy2(cand, os.path.join(vdir, bname))
            os.chmod(os.path.join(vdir, bname), 0o755)
    return vdir


def ensure_icons():
    png_path = os.path.join(HERE, "icon.png")
    ico_path = os.path.join(HERE, "icon.ico")
    if not os.path.exists(png_path):
        img = Image.new("RGBA", (256, 256), (7, 11, 20, 255))
        draw = ImageDraw.Draw(img)
        draw.rounded_rectangle([14, 14, 242, 242], radius=48, fill=(15, 23, 42, 255), outline=(0, 240, 255, 255), width=8)
        draw.arc([58, 58, 198, 198], start=35, end=325, fill=(0, 240, 255, 255), width=22)
        draw.rectangle([130, 118, 196, 138], fill=(16, 185, 129, 255))
        img.save(png_path)
    if sys.platform == "win32" and not os.path.exists(ico_path):
        Image.open(png_path).save(ico_path, sizes=[(256, 256), (128, 128), (64, 64), (32, 32)])
    return png_path, ico_path


APP_PUBLISHER = "GAVASAH Soft Tech Private Limited"
APP_PRODUCT = "Gavasah Command Center"
APP_DESCRIPTION = "Gavasah Cloud Hub & Remote LAN VPN Command Center"
APP_VERSION_TUPLE = (1, 0, 0, 0)


def write_win_version_file(out_path=None):
    """Write PyInstaller Windows PE VSVersionInfo resource so CompanyName and ProductName are embedded."""
    target = out_path or os.path.join(BUILD_DIR, "version_info.txt")
    os.makedirs(os.path.dirname(target), exist_ok=True)
    v_str = ".".join(str(x) for x in APP_VERSION_TUPLE)
    content = (
        "VSVersionInfo(\n"
        f"  ffi=FixedFileInfo(filevers={APP_VERSION_TUPLE}, prodvers={APP_VERSION_TUPLE}, "
        "mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),\n"
        "  kids=[\n"
        "    StringFileInfo([\n"
        "      StringTable(\n"
        "        '040904B0',\n"
        "        [\n"
        f"          StringStruct('CompanyName', {APP_PUBLISHER!r}),\n"
        f"          StringStruct('FileDescription', {APP_DESCRIPTION!r}),\n"
        f"          StringStruct('FileVersion', {v_str!r}),\n"
        "          StringStruct('InternalName', 'GavasahCommandCenter'),\n"
        f"          StringStruct('LegalCopyright', 'Copyright (c) 2026 {APP_PUBLISHER}'),\n"
        "          StringStruct('OriginalFilename', 'GavasahCommandCenter.exe'),\n"
        f"          StringStruct('ProductName', {APP_PRODUCT!r}),\n"
        f"          StringStruct('ProductVersion', {v_str!r}),\n"
        "        ]\n"
        "      )\n"
        "    ]),\n"
        "    VarFileInfo([VarStruct('Translation', [1033, 1200])])\n"
        "  ]\n"
        ")\n"
    )
    with open(target, "w", encoding="utf-8") as f:
        f.write(content)
    return target


def _find_signtool():
    import glob, shutil
    st = shutil.which("signtool.exe") or shutil.which("signtool")
    if st:
        return st
    for pat in (
        r"C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe",
        r"C:\Program Files (x86)\Windows Kits\10\App Certification Kit\signtool.exe",
    ):
        hits = sorted(glob.glob(pat), reverse=True)
        if hits:
            return hits[0]
    return None


def sign_windows_binary(exe_path, require=False):
    """Apply Authenticode signature when a trusted PFX certificate is configured via env vars."""
    import base64, tempfile
    pfx_path = os.environ.get("WINDOWS_CSC_PFX_PATH", "").strip()
    pfx_b64 = os.environ.get("WINDOWS_CSC_PFX_BASE64", "").strip()
    pfx_pass = os.environ.get("WINDOWS_CSC_PASSWORD", "")
    ts_url = os.environ.get("WINDOWS_CSC_TIMESTAMP", "http://timestamp.digicert.com")
    tmp_pfx = None

    try:
        if not pfx_path and pfx_b64:
            fd, tmp_pfx = tempfile.mkstemp(suffix=".pfx")
            os.close(fd)
            with open(tmp_pfx, "wb") as f:
                f.write(base64.b64decode(pfx_b64))
            pfx_path = tmp_pfx

        if not pfx_path or not os.path.isfile(pfx_path):
            msg = "[!] No Authenticode PFX configured (WINDOWS_CSC_PFX_PATH / WINDOWS_CSC_PFX_BASE64); PE VersionInfo embedded, digital signature skipped."
            if require:
                raise RuntimeError(msg)
            print(msg, flush=True)
            return False

        signtool = _find_signtool()
        if signtool:
            cmd = [signtool, "sign", "/fd", "SHA256", "/f", pfx_path, "/tr", ts_url, "/td", "SHA256", "/d", APP_PRODUCT]
            if pfx_pass:
                cmd.extend(["/p", pfx_pass])
            cmd.append(exe_path)
            subprocess.run(cmd, check=True)
        else:
            ps_script = (
                f"$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2('{pfx_path}', '{pfx_pass}'); "
                f"$res = Set-AuthenticodeSignature -FilePath '{exe_path}' -Certificate $cert -HashAlgorithm SHA256 -TimestampServer '{ts_url}'; "
                "if ($res.Status -ne 'Valid' -and $res.Status -ne 'UnknownError') { throw $res.StatusMessage }"
            )
            subprocess.run(["powershell", "-NoProfile", "-Command", ps_script], check=True)
        print(f"[OK] Authenticode-signed {exe_path}", flush=True)
        return True
    finally:
        if tmp_pfx and os.path.isfile(tmp_pfx):
            os.remove(tmp_pfx)


def main():
    png_path, ico_path = ensure_icons()
    app_entry = os.path.join(HERE, "app.py")
    sep = ";" if sys.platform == "win32" else ":"

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--windowed",
        "--name",
        "GavasahCommandCenter",
        "--distpath",
        DIST_DIR,
        "--workpath",
        BUILD_DIR,
        "--specpath",
        HERE,
        "--paths",
        HERE,
        "--hidden-import",
        "vpn_manager",
        "--hidden-import",
        "multicast_relay",
        "--hidden-import",
        "lan_bridge",
        "--add-data",
        f"{png_path}{sep}.",
    ]
    if "--bundles-only" not in sys.argv:
        vdir = ensure_vendor_wireguard()
        subplat = "win64" if sys.platform == "win32" else ("macos" if sys.platform == "darwin" else "linux")
        for bname in os.listdir(vdir):
            bpath = os.path.join(vdir, bname)
            if os.path.isfile(bpath):
                cmd.extend(["--add-binary", f"{bpath}{sep}vendor/{subplat}"])
    if sys.platform == "win32":
        ver_file = write_win_version_file()
        cmd.extend(["--onefile", "--icon", ico_path, "--version-file", ver_file])
    elif sys.platform == "darwin":
        cmd.extend(["--icon", png_path])
    else:
        cmd.extend(["--onefile", "--icon", png_path])

    cmd.append(app_entry)
    if "--bundles-only" in sys.argv:
        mac_z, lin_t = build_portable_bundles(DIST_DIR)
        print(f"[OK] Built portable bundles inside {DIST_DIR}: {os.path.basename(mac_z)}, {os.path.basename(lin_t)}")
    else:
        print("Running:", " ".join(cmd), flush=True)
        subprocess.run(cmd, check=True)
        if sys.platform == "win32":
            exe_out = os.path.join(DIST_DIR, "GavasahCommandCenter.exe")
            sign_windows_binary(exe_out, require="--require-sign" in sys.argv)
        print(f"[OK] Built self-contained desktop binary inside {DIST_DIR}")


if __name__ == "__main__":
    main()
