#!/usr/bin/env python3
"""CodyEgy Kivy GUI for Termux:X11 and Debian; uses the shared assessment core."""
from __future__ import annotations

import importlib.util
import json
import threading
from pathlib import Path

from kivy.app import App
from kivy.clock import Clock
from kivy.core.window import Window
from kivy.graphics import Color, Rectangle
from kivy.metrics import dp
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.checkbox import CheckBox
from kivy.uix.label import Label
from kivy.uix.popup import Popup
from kivy.uix.scrollview import ScrollView
from kivy.uix.spinner import Spinner
from kivy.uix.textinput import TextInput

from codyegy.core import osint_lookup, save_report
from codyegy.gui_engine import run_authorized_web_assessment
from codyegy.intelligence import image_intelligence, image_search_sources, domain_intelligence, ip_intelligence

class CodyEgyApp(App):
    def build(self):
        self.title = "CodyEgy Ultimate 5.0 | Termux:X11 • coder4silnt"
        Window.clearcolor = (0.025, 0.045, 0.075, 1)
        self.report_dir = Path(self.user_data_dir) / "reports"
        self.root_box = BoxLayout(orientation="vertical", padding=dp(16), spacing=dp(10))
        with self.root_box.canvas.before:
            Color(0.025, 0.045, 0.075, 1)
            self._background = Rectangle(pos=self.root_box.pos, size=self.root_box.size)
        self.root_box.bind(pos=self._sync_background, size=self._sync_background)
        brand = Label(
            text="[b]🐺  CODER4SILNT[/b]\n[b]CodyEgy Ultimate 5.0[/b]\n[size=13sp]SECURITY ASSESSMENT  •  PUBLIC OSINT[/size]",
            markup=True, size_hint_y=None, height=dp(108), font_size="20sp",
            color=(0.28, 0.84, 1, 1), halign="center", valign="middle",
        )
        brand.bind(size=lambda widget, value: setattr(widget, "text_size", value))
        self.root_box.add_widget(brand)
        modes = ("Website assessment", "Public OSINT")
        if importlib.util.find_spec("androguard") is not None:
            modes += ("Android APK analysis",)
        self.mode = Spinner(text="Website assessment", values=modes,
                            size_hint_y=None, height=dp(48), background_normal="",
                            background_color=(0.07, 0.16, 0.25, 1), color=(0.9, 0.96, 1, 1))
        self.mode.bind(text=self._mode_changed)
        self.root_box.add_widget(self.mode)
        self.query = TextInput(hint_text="https://your-authorized-domain.example",
                               multiline=False, size_hint_y=None, height=dp(48),
                               background_normal="", background_active="",
                               background_color=(0.055, 0.105, 0.17, 1),
                               foreground_color=(0.92, 0.96, 1, 1),
                               cursor_color=(0.28, 0.84, 1, 1), padding=(dp(12), dp(12)))
        self.root_box.add_widget(self.query)
        self.kind = Spinner(text="username", values=("username", "email", "phone", "image", "image-search", "domain", "ip"),
                            size_hint_y=None, height=dp(44), background_normal="",
                            background_color=(0.07, 0.16, 0.25, 1), color=(0.9, 0.96, 1, 1))
        self.root_box.add_widget(self.kind)
        self.auth_row = BoxLayout(size_hint_y=None, height=dp(42), spacing=dp(8))
        self.auth = CheckBox(size_hint=(None, 1), width=dp(44))
        self.auth_row.add_widget(self.auth)
        self.auth_row.add_widget(Label(text="I own this site or have written permission to assess it.",
                                       halign="left", valign="middle"))
        self.root_box.add_widget(self.auth_row)
        action_row = BoxLayout(size_hint_y=None, height=dp(50), spacing=dp(8))
        self.run_button = Button(text="Run assessment", background_normal="",
                                 background_color=(0.02, 0.48, 0.68, 1),
                                 color=(1, 1, 1, 1), bold=True)
        self.run_button.bind(on_release=self.run_task)
        self.reports_button = Button(text="Saved reports", background_normal="",
                                     background_color=(0.12, 0.22, 0.34, 1),
                                     color=(0.86, 0.93, 1, 1), bold=True)
        self.reports_button.bind(on_release=self.show_reports)
        action_row.add_widget(self.run_button)
        action_row.add_widget(self.reports_button)
        self.root_box.add_widget(action_row)
        self.status = Label(text="● READY", size_hint_y=None, height=dp(32),
                            color=(0.35, 0.86, 0.68, 1), bold=True)
        self.root_box.add_widget(self.status)
        self.output = TextInput(readonly=True, multiline=True, hint_text="Results will appear here.",
                                background_normal="", background_active="",
                                background_color=(0.045, 0.085, 0.14, 1),
                                foreground_color=(0.82, 0.9, 0.98, 1),
                                cursor_color=(0.28, 0.84, 1, 1), padding=(dp(12), dp(12)))
        self.root_box.add_widget(self.output)
        self._mode_changed(self.mode, self.mode.text)
        return self.root_box

    def _sync_background(self, widget, _value):
        self._background.pos = widget.pos
        self._background.size = widget.size

    def _mode_changed(self, _spinner, value):
        website = value == "Website assessment"
        apk_mode = value == "Android APK analysis"
        self.query.hint_text = ("https://your-authorized-domain.example" if website
                                else "Path to a local .apk file" if apk_mode
                                else "Username/email/phone, image path, domain or IP address")
        self.kind.height = dp(0) if website or apk_mode else dp(44)
        self.kind.disabled = website or apk_mode
        self.auth_row.height = dp(42) if website else dp(0)
        self.auth_row.disabled = not website
        self.auth.disabled = not website

    def run_task(self, _button):
        value = self.query.text.strip()
        if not value:
            self.status.text = "Enter a target or OSINT query first."
            return
        website = self.mode.text == "Website assessment"
        apk_mode = self.mode.text == "Android APK analysis"
        if website and not self.auth.active:
            self.status.text = "Authorization confirmation is required."
            return
        self.run_button.disabled = True
        self.status.text = "Working…"
        kind = self.kind.text
        self.report_dir.mkdir(parents=True, exist_ok=True)
        worker = threading.Thread(target=self._worker, args=(website, apk_mode, value, kind), daemon=True)
        worker.start()

    def _worker(self, website, apk_mode, value, kind):
        try:
            if website:
                data = run_authorized_web_assessment(value, self.report_dir, authorized=True)
            elif apk_mode:
                from codyegy.apk_analyzer import analyze_apk
                data = analyze_apk(value)
            elif kind == "image":
                data = image_intelligence(value)
            elif kind == "image-search":
                data = image_search_sources(value)
            elif kind == "domain":
                data = domain_intelligence(value)
            elif kind == "ip":
                data = ip_intelligence(value)
            else:
                data = osint_lookup(kind, value)
            report_path = save_report(data, str(self.report_dir))
            lines = [f"Report saved: {report_path}", ""]
            if "findings" in data:
                lines.append(f"Target: {data.get('target', value)}")
                execution = data.get("execution", {})
                summary = data.get("summary", {})
                quality = data.get("finding_quality", {})
                lines.append(f"Modules completed: {execution.get('modules_completed', 0)}/{execution.get('modules_attempted', 0)}")
                lines.append(f"Modules failed: {len(execution.get('modules_failed', []))}")
                lines.append(f"Severity counts: {summary.get('severity_counts', {})}")
                lines.append(f"Duplicates collapsed: {quality.get('duplicates_collapsed', 0)}")
                lines.append("FINDINGS")
                for item in data.get("findings", []):
                    lines.append(f"[{item['severity']}] [{item.get('status', 'unclassified')}] {item['title']}")
                    lines.append(item["description"])
                    if item.get("source_modules"):
                        lines.append("Sources: " + ", ".join(item["source_modules"]))
                    lines.append("Recommendation: " + item["recommendation"])
            else:
                lines.append("Public-source intelligence")
                if "sources" not in data:
                    lines.append(json.dumps(data, indent=2, ensure_ascii=False))
                for item in data.get("sources", []):
                    lines.append(f"{item['name']}: {item['url']}")
                for check in data.get("provider_checks", []):
                    lines.append(f"Provider check: {check.get('provider')} — {check.get('status')}")
                    if check.get("profile_url"):
                        lines.append("Profile: " + check["profile_url"])
                    if check.get("breach_count") is not None:
                        lines.append(f"Breaches reported: {check['breach_count']}")
                    if check.get("note"):
                        lines.append("Note: " + check["note"])
                    if check.get("detail"):
                        lines.append("Detail: " + check["detail"])
                    for breach in check.get("breaches", [])[:10]:
                        lines.append(f"• {breach.get('name', 'Unknown breach')} ({breach.get('breach_date', 'date unavailable')})")
                if data.get("phone_metadata"):
                    meta = data["phone_metadata"]
                    lines.append("Phone numbering metadata:")
                    for key in ("valid", "possible", "region", "country_code", "international_format", "note", "status"):
                        if key in meta:
                            lines.append(f"{key}: {meta[key]}")
                for item in data.get("limitations", []):
                    lines.append("Note: " + item)
            result = "\n".join(lines)
            Clock.schedule_once(lambda _dt: self._finish(result), 0)
        except Exception as exc:
            message = "Error: " + str(exc)
            Clock.schedule_once(lambda _dt, result=message: self._finish(result), 0)

    def show_reports(self, _button):
        self.report_dir.mkdir(parents=True, exist_ok=True)
        files = sorted(self.report_dir.glob("*.json"),
                       key=lambda path: path.stat().st_mtime, reverse=True)
        content = BoxLayout(orientation="vertical", padding=dp(10), spacing=dp(8))
        scroll = ScrollView()
        listing = BoxLayout(orientation="vertical", spacing=dp(6), size_hint_y=None)
        listing.bind(minimum_height=listing.setter("height"))
        if not files:
            listing.add_widget(Label(text="No saved reports yet.", size_hint_y=None, height=dp(42)))
        for path in files[:100]:
            item = Button(text=path.name, size_hint_y=None, height=dp(44))
            item.bind(on_release=lambda _item, selected=path:
                      self.open_saved_report(selected))
            listing.add_widget(item)
        scroll.add_widget(listing)
        content.add_widget(scroll)
        close = Button(text="Close", size_hint_y=None, height=dp(44))
        content.add_widget(close)
        popup = Popup(title="CodyEgy • Saved reports", content=content,
                      size_hint=(0.92, 0.82), auto_dismiss=True)
        close.bind(on_release=popup.dismiss)
        popup.open()

    def open_saved_report(self, path):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            self.output.text = json.dumps(data, indent=2, ensure_ascii=False)
            self.status.text = "Report loaded: " + path.name
        except (OSError, json.JSONDecodeError) as exc:
            self.status.text = "Could not open report: " + str(exc)

    def _finish(self, result):
        self.output.text = result
        self.status.text = "Completed"
        self.run_button.disabled = False


if __name__ == "__main__":
    CodyEgyApp().run()
