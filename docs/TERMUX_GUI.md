# Termux graphical interface (Termux:X11)

CodyEgy's Kivy front end (main.py) is shared with the Android APK. It can also
be displayed by Termux:X11 and uses the same codyegy.core engine and reports
as the CLI and Linux desktop app.

## Important distinction

Termux:X11 is an X server, not a Python GUI toolkit. Installing it alone does
not install Kivy. The recommended route is Debian proot with Debian's packaged
Kivy runtime. A native-Termux Python environment can also be used if importing
Kivy succeeds there.

## 1. Install the Termux:X11 Android app

Install the companion Android application from the official
[Termux:X11 nightly releases](https://github.com/termux/termux-x11/releases/tag/nightly).
Both the Android app and Termux package are required. See the
[upstream setup guide](https://github.com/termux/termux-x11#setup-instructions).

## 2. Install the Termux-side X11 server

In Termux:

```bash
pkg update && pkg upgrade -y
pkg install x11-repo termux-x11-nightly proot-distro git -y
termux-x11 :1 &
```

Open the Termux:X11 Android app, then return to Termux.

## 3. Recommended: Debian proot with Kivy

Install and enter Debian:

```bash
proot-distro install debian
proot-distro login --shared-tmp debian
```

Inside Debian:

```bash
apt update
apt install -y python3 python3-kivy python3-pil python3-venv git
git clone https://github.com/codersilnt-tech/CodeyEgy-Ultimate.git
cd CodeyEgy-Ultimate
export DISPLAY=:1
python3 -c 'import kivy; print("Kivy", kivy.__version__)'
python3 main.py
```

If Debian's repository does not provide python3-kivy for the installed
architecture/release, check package availability before attempting a pip build.

## 4. Launch script

When Kivy is installed in the active Python environment and DISPLAY=:1 is
set, launch from the repository root:

```bash
bash scripts/termux-x11-gui.sh
```

The script checks the display and Kivy import before starting the existing
Kivy application. It does not silently install packages or change the device.

## Troubleshooting

- **Black screen:** try 'termux-x11 :1 -legacy-drawing' and reopen the app.
- **Cannot connect to display:** confirm the Termux:X11 app is open and run
  'export DISPLAY=:1' in the same environment that starts CodyEgy.
- **Kivy import error:** install Kivy in the same Python environment used to
  run main.py; the Termux:X11 package is not Kivy.
- **Background slowdown:** Android may throttle apps that are not visible.
  The upstream Termux:X11 project documents a shared-UID APK option for
  compatible GitHub-signed Termux installations.

This is a Linux-style GUI displayed on Android, not a native Android Activity.
Use the separately built APK for a native Android app experience.
