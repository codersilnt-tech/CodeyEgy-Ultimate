#!/usr/bin/env python3
"""CodyEgy Android UI. Uses the shared codyegy core; no exploit functionality."""
from __future__ import annotations

import threading
from pathlib import Path

from kivy.app import App
from kivy.clock import Clock
from kivy.metrics import dp
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.checkbox import CheckBox
from kivy.uix.label import Label
from kivy.uix.spinner import Spinner
from kivy.uix.textinput import TextInput

from codyegy.core import assess_website, osint_lookup, save_report

class CodyEgyApp(App):
    def build(self):
        self.title = "CodyEgy Ultimate 4.0 | coder4silnt"
        self.root_box = BoxLayout(orientation="vertical", padding=dp(14), spacing=dp(10))
        self.root_box.add_widget(Label(text="[b]🐺  CODER4SILNT[/b]\n[b]CodyEgy Ultimate 4.0[/b]\nSecurity Assessment • Public OSINT",
                                       markup=True, size_hint_y=None, height=dp(96),
                                       color=(0.25, 0.82, 1, 1)))
        self.mode = Spinner(text="Website assessment", values=("Website assessment", "Public OSINT"),
                            size_hint_y=None, height=dp(48))
        self.mode.bind(text=self._mode_changed)
        self.root_box.add_widget(self.mode)
        self.query = TextInput(hint_text="https://your-authorized-domain.example",
                               multiline=False, size_hint_y=None, height=dp(48))
        self.root_box.add_widget(self.query)
        self.kind = Spinner(text="username", values=("username", "email", "phone"),
                            size_hint_y=None, height=dp(44))
        self.root_box.add_widget(self.kind)
        self.auth_row = BoxLayout(size_hint_y=None, height=dp(42), spacing=dp(8))
        self.auth = CheckBox(size_hint=(None, 1), width=dp(44))
        self.auth_row.add_widget(self.auth)
        self.auth_row.add_widget(Label(text="I own this site or have written permission to assess it.",
                                       halign="left", valign="middle"))
        self.root_box.add_widget(self.auth_row)
        self.run_button = Button(text="Run assessment", size_hint_y=None, height=dp(50))
        self.run_button.bind(on_release=self.run_task)
        self.root_box.add_widget(self.run_button)
        self.status = Label(text="Ready", size_hint_y=None, height=dp(32))
        self.root_box.add_widget(self.status)
        self.output = TextInput(readonly=True, multiline=True, hint_text="Results will appear here.")
        self.root_box.add_widget(self.output)
        self._mode_changed(self.mode, self.mode.text)
        return self.root_box

    def _mode_changed(self, _spinner, value):
        website = value == "Website assessment"
        self.query.hint_text = ("https://your-authorized-domain.example" if website
                                else "Enter username, email or international phone number")
        self.kind.height = dp(0) if website else dp(44)
        self.kind.disabled = website
        self.auth_row.height = dp(42) if website else dp(0)
        self.auth_row.disabled = not website
        self.auth.disabled = not website

    def run_task(self, _button):
        value = self.query.text.strip()
        if not value:
            self.status.text = "Enter a target or OSINT query first."
            return
        website = self.mode.text == "Website assessment"
        if website and not self.auth.active:
            self.status.text = "Authorization confirmation is required."
            return
        self.run_button.disabled = True
        self.status.text = "Working…"
        kind = self.kind.text
        self.report_dir = Path(self.user_data_dir) / "reports"
        worker = threading.Thread(target=self._worker, args=(website, value, kind), daemon=True)
        worker.start()

    def _worker(self, website, value, kind):
        try:
            if website:
                data = assess_website(value, authorized=True)
            else:
                data = osint_lookup(kind, value)
            report_path = save_report(data, str(self.report_dir))
            lines = [f"Report saved: {report_path}", ""]
            if "findings" in data:
                lines.append(f"Target: {data.get('target', value)}")
                lines.append("FINDINGS")
                for item in data.get("findings", []):
                    lines.append(f"[{item['severity']}] {item['title']}")
                    lines.append(item["description"])
                    lines.append("Recommendation: " + item["recommendation"])
            else:
                lines.append("Public-source OSINT search helpers")
                for item in data.get("sources", []):
                    lines.append(f"{item['name']}: {item['url']}")
                for item in data.get("limitations", []):
                    lines.append("Note: " + item)
            result = "\n".join(lines)
            Clock.schedule_once(lambda _dt: self._finish(result), 0)
        except Exception as exc:
            message = "Error: " + str(exc)
            Clock.schedule_once(lambda _dt, result=message: self._finish(result), 0)

    def _finish(self, result):
        self.output.text = result
        self.status.text = "Completed"
        self.run_button.disabled = False


if __name__ == "__main__":
    CodyEgyApp().run()
