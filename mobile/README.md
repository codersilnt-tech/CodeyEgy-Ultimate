# Android build

The Android interface is the Kivy entry point at the repository root (`main.py`).
It imports the same `codyegy.core` module used by the Termux/Linux CLI and desktop GUI.

## Build locally (Linux)

Install Java 17, Android build dependencies, then:

```bash
python -m pip install --upgrade buildozer "Cython==0.29.36"
cd mobile
buildozer android debug
```

The first build downloads Android SDK/NDK components and can take considerable time.
The debug APK is written under `mobile/bin/`.

## Build on GitHub

The `Android APK` workflow runs on pushes to `feature/android-apk-foundation`
that touch the Android app, shared core, or build configuration. It can also be
started manually from the Actions tab using **Run workflow**. Download the
`codyegy-android-debug` artifact from a successful run.

This is an initial debug-build foundation, not a signed production release.
Test the APK on a real Android device before publishing. Website assessment
requires explicit authorization and is limited to passive HTTP/TLS configuration
observations; OSINT produces public search links and does not verify identity.
