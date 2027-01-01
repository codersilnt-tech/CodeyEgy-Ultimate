[app]
title = CodyEgy Ultimate
package.name = codyegy
package.domain = tech.codersilnt
source.dir = ..
source.include_exts = py,kv,json,md,svg
source.exclude_dirs = .git,.venv,venv,tests,reports,__pycache__,.buildozer,bin,dist,build,.pytest_cache,.mypy_cache
version = 4.2.0
requirements = python3==3.12.9,hostpython3==3.12.9,kivy,pillow,phonenumbers
orientation = portrait
fullscreen = 1
android.permissions = INTERNET
android.api = 35
android.minapi = 23
android.archs = arm64-v8a
android.accept_sdk_license = True

[buildozer]
log_level = 2
warn_on_root = 1
p4a.branch = master
