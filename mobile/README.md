# Android build

The Kivy Android interface is the repository-root `main.py`. It shares the
`codyegy.core` engine with the Termux/Linux CLI and PySide6 desktop GUI.

## Build locally (Linux)

Install Java 17 and the Android build dependencies, then run:

```bash
python -m pip install --upgrade buildozer "Cython==0.29.36"
cd mobile
ac_cv_func_getgrgid=no ac_cv_func_getgrgid_r=no buildozer android debug
```

The environment flags disable CPython's optional `grp` extension for the
Android build. Android's bionic libc does not provide the full
`getgrent/setgrent/endgrent` API used by that extension, and CodyEgy does not
depend on it. The first build downloads Android SDK/NDK components and can
take considerable time. The ARM64 debug APK is written under `mobile/bin/`.

## Build on GitHub

The **Android APK** workflow runs on pushes to `main`,
`feature/android-apk-foundation`, and `feature/coder4silnt-wolf-ui` when the
Android app, shared core, or build configuration changes. It can also be
started manually from the Actions tab. Download `codyegy-android-debug` from
a successful run.

This is a debug build, not a signed production release. Test it on a real
Android device before publishing. Website assessment requires explicit
authorization and performs passive HTTP/TLS configuration observations.
OSINT provides public search leads and does not verify identity.
