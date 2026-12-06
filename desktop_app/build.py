"""Cross-platform PyInstaller packager for Gavasah Cloud Command Center."""
import os
import subprocess
import sys
from PIL import Image, ImageDraw

HERE = os.path.dirname(os.path.abspath(__file__))
DIST_DIR = os.path.join(HERE, "dist")
BUILD_DIR = os.path.join(HERE, "build")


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
    if sys.platform == "win32":
        cmd.extend(["--onefile", "--icon", ico_path])
    elif sys.platform == "darwin":
        cmd.extend(["--icon", png_path])
    else:
        cmd.extend(["--onefile", "--icon", png_path])

    cmd.append(app_entry)
    print("Running:", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True)
    print(f"[OK] Built desktop bundle inside {DIST_DIR}")


if __name__ == "__main__":
    main()
