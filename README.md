# CodyEgy Ultimate 5.0

<p align="center">

![coder4silnt glowing wolf](assets/coder4silnt-wolf.svg)

**CODER4SILNT • SECURITY ASSESSMENT • PUBLIC-SOURCE OSINT**

A local-first security assessment workspace for **Termux, Linux, and Debian**.

</p>

CodyEgy combines a polished terminal interface, a native Linux desktop GUI, and an optional Kivy GUI through Termux:X11 with Debian. All interfaces share the assessment engine and save reports locally.

> **Authorized use only:** assess systems you own or are explicitly authorized to test. Built-in checks are bounded and non-destructive. Public OSINT search links are leads, not verified identities.

## Features

- Safe web reconnaissance and bounded authorized surface assessment.
- Public-source OSINT, local image intelligence, and domain/IP metadata.
- Local JSON, standalone HTML, and branded PDF reports.
- Assessment history comparison: `codyegy compare baseline.json current.json --output comparison.json`.
- **Offline Android APK static analysis:** manifest permissions, exported components, application flags, package/version metadata, signing certificate fingerprints when available, and SHA-256.
- Terminal UI for Termux/Linux/Debian, native Linux desktop GUI, and Kivy GUI through Termux:X11/Debian.

## Android APK analyzer

Install the optional parser only on the machine that will inspect APKs:

~~~bash
python -m pip install -e ".[android]"
codyegy apk ./application.apk
~~~

The analyzer reads APKs locally and never uploads or executes them. It reports manifest and signing metadata, including permissions, exported activities/services/receivers/providers, debuggable/backup/cleartext settings, and certificate fingerprints when the parser exposes them.

This is static triage, not a complete mobile security assessment. Compiled resource policy, DEX behavior, native code, runtime traffic, and dynamic behavior are not fully analyzed. Review findings in application context; an exported component is not automatically a vulnerability. The Android/Kivy APK build does **not** bundle Androguard, so adding this feature does not increase the installed app size or Android dependencies.

## Quick start — Termux

~~~bash
pkg update && pkg upgrade -y
pkg install python git -y
git clone https://github.com/codersilnt-tech/CodeyEgy-Ultimate.git
cd CodeyEgy-Ultimate
python -m pip install -e .
codyegy
~~~

## Linux terminal

~~~bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git
git clone https://github.com/codersilnt-tech/CodeyEgy-Ultimate.git
cd CodeyEgy-Ultimate
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
codyegy
~~~

## Linux desktop GUI

~~~bash
python -m pip install -e ".[desktop,osint]"
python gui.py
~~~

## Termux graphical interface

Termux:X11 provides the display server; the Kivy application runs inside Debian proot. See [docs/TERMUX_GUI.md](docs/TERMUX_GUI.md).

## Direct commands

~~~bash
codyegy --help
codyegy methodology
codyegy apk ./application.apk
codyegy compare reports/old.json reports/new.json --output reports/comparison.json
codyegy scan https://your-authorized-domain.example --authorized
~~~

The `--authorized` flag is an explicit confirmation gate, not a substitute for permission. Only assess systems and data you own or are authorized to review.

## Tests

~~~bash
python -m unittest discover -s tests -v
~~~

The Android parser is optional and does not affect the default Termux, Linux, or Android application dependency sets.
