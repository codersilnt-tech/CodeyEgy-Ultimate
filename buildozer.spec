[app]
title = CodyEgy Ultimate
package.name = codyegy
package.domain = org.coder4silnt
source.dir = .
source.include_exts = py,svg,png,jpg,jpeg,json,txt,md
source.exclude_dirs = .git,.github,.venv,venv,build,dist,tests,docs,reports
version = 5.0.0
requirements = python3,kivy,rich,phonenumbers,pillow
orientation = portrait
fullscreen = 0
android.permissions = INTERNET
android.sdk_path = /usr/local/lib/android/sdk
android.skip_update = True
android.api = 35
android.minapi = 24
android.archs = arm64-v8a, armeabi-v7a
android.accept_sdk_license = True
android.debug_artifact = apk
p4a.bootstrap = sdl2
p4a.branch = v2024.01.21
log_level = 2

[buildozer]
log_level = 2
warn_on_root = 1
