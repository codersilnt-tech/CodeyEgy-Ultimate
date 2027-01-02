#!/usr/bin/env python3
"""CodyEgy Ultimate 5.0 desktop GUI (Linux; PySide6)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from PySide6.QtCore import QObject, QThread, Signal, Qt, QUrl
from PySide6.QtGui import QDesktopServices, QFont
from PySide6.QtSvgWidgets import QSvgWidget
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QFileDialog, QFrame, QGridLayout,
    QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow,
    QMessageBox, QPushButton, QTabWidget, QTableWidget, QTableWidgetItem,
    QTextEdit, QVBoxLayout, QWidget, QHeaderView
)

from codyegy.core import assess_website, osint_lookup, save_report
from codyegy.intelligence import image_intelligence, image_search_sources, domain_intelligence, ip_intelligence

APP_DIR = Path(__file__).resolve().parent
REPORT_DIR = APP_DIR / "reports"
SEVERITY_COLORS = {
    "CRITICAL": "#ff4d6d", "HIGH": "#ff8c42", "MEDIUM": "#f6c85f",
    "LOW": "#56cfe1", "INFO": "#9aa9bb",
}

STYLE = """
QMainWindow, QWidget { background:#0b1220; color:#e7eef8; font-family:'Inter','Noto Sans',sans-serif; }
QFrame#Sidebar { background:#101b2d; border:1px solid #1e3550; border-radius:14px; }
QLabel#Brand { color:#54d6ff; font-size:25px; font-weight:800; }
QLabel#Subtle { color:#8ea5bf; }
QLabel#Section { color:#f2f7ff; font-size:18px; font-weight:700; }
QLineEdit, QTextEdit, QComboBox, QListWidget, QTableWidget { background:#111f32; color:#e7eef8; border:1px solid #29425e; border-radius:8px; padding:8px; selection-background-color:#126a91; }
QLineEdit:focus, QTextEdit:focus, QComboBox:focus { border:1px solid #36bde9; }
QPushButton { background:#087fae; color:white; border:0; border-radius:8px; padding:10px 15px; font-weight:700; }
QPushButton:hover { background:#109acb; }
QPushButton:disabled { background:#34465a; color:#91a0b1; }
QPushButton#Secondary { background:#1a2b40; border:1px solid #31516e; }
QPushButton#Secondary:hover { background:#243d58; }
QTabWidget::pane { border:1px solid #203b56; border-radius:10px; top:-1px; }
QTabBar::tab { background:#132238; color:#9fb3c9; padding:11px 18px; margin-right:4px; border-top-left-radius:7px; border-top-right-radius:7px; }
QTabBar::tab:selected { background:#087fae; color:white; }
QHeaderView::section { background:#1a2b40; color:#cfe2f3; padding:8px; border:0; }
QTableWidget { gridline-color:#233b54; }
QCheckBox { color:#cbd9e8; spacing:8px; }
"""

class Task(QObject):
    finished = Signal(object)
    failed = Signal(str)
    def __init__(self, fn):
        super().__init__(); self.fn = fn
    def run(self):
        try: self.finished.emit(self.fn())
        except Exception as exc: self.failed.emit(str(exc))

class CodyEgyWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CodyEgy Ultimate 5.0 | coder4silnt")
        self.resize(1120, 760)
        self.setMinimumSize(780, 560)
        self._thread = None
        self._task = None
        self.setStyleSheet(STYLE)
        self.build_ui()
        self.refresh_reports()

    def build_ui(self):
        central = QWidget(); self.setCentralWidget(central)
        outer = QHBoxLayout(central); outer.setContentsMargins(18,18,18,18); outer.setSpacing(16)

        sidebar = QFrame(); sidebar.setObjectName("Sidebar"); sidebar.setFixedWidth(220)
        sv = QVBoxLayout(sidebar); sv.setContentsMargins(16,18,16,16)
        logo = QSvgWidget(str(APP_DIR / "assets" / "coder4silnt-wolf.svg")); logo.setFixedSize(174, 174); sv.addWidget(logo, alignment=Qt.AlignHCenter)
        brand = QLabel("CODYEGY"); brand.setObjectName("Brand"); brand.setAlignment(Qt.AlignCenter); sv.addWidget(brand)
        signature = QLabel("coder4silnt"); signature.setStyleSheet("color:#ff536b;font-size:13px;font-weight:800;"); signature.setAlignment(Qt.AlignCenter); sv.addWidget(signature)
        sub = QLabel("SECURITY & INTELLIGENCE"); sub.setObjectName("Subtle"); sub.setWordWrap(True); sv.addWidget(sub)
        sv.addSpacing(22)
        for txt in ("◈  Website assessment", "◎  Public OSINT", "▤  Reports"):
            lab = QLabel(txt); lab.setStyleSheet("padding:10px 4px;color:#b9cce0;font-weight:600;"); sv.addWidget(lab)
        sv.addStretch()
        note = QLabel("BOUNDED AUTHORIZED REVIEW\n25 TCP ports • HTTP/TLS • SSH banner\nNo exploitation or credential testing."); note.setObjectName("Subtle"); note.setWordWrap(True); sv.addWidget(note)
        outer.addWidget(sidebar)

        main = QVBoxLayout(); main.setSpacing(12); outer.addLayout(main, 1)
        top = QHBoxLayout(); heading = QVBoxLayout()
        h = QLabel("Security workspace"); h.setStyleSheet("font-size:24px;font-weight:800;color:#f4f8ff;")
        caption = QLabel("Run authorized checks and organize public-source research."); caption.setObjectName("Subtle")
        heading.addWidget(h); heading.addWidget(caption); top.addLayout(heading); top.addStretch()
        self.status = QLabel("● READY"); self.status.setStyleSheet("color:#63d6a3;font-weight:800;padding:8px;"); top.addWidget(self.status)
        main.addLayout(top)

        self.tabs = QTabWidget(); main.addWidget(self.tabs, 1)
        self.build_scan_tab(); self.build_osint_tab(); self.build_apk_tab(); self.build_reports_tab()
        foot = QLabel("CodyEgy Ultimate 5.0 • coder4silnt • Local reports • Use only systems and data you are authorized to assess")
        foot.setObjectName("Subtle"); foot.setAlignment(Qt.AlignCenter); main.addWidget(foot)

    def build_scan_tab(self):
        tab = QWidget(); lay = QVBoxLayout(tab); lay.setContentsMargins(16,16,16,16); lay.setSpacing(12)
        lay.addWidget(QLabel("Authorized network surface assessment", objectName="Section"))
        lay.addWidget(QLabel("DNS/IPs, passive subdomain candidates, 25 common TCP ports, HTTP headers/cookies, TLS and SSH banner review. No exploitation or authenticated testing."))
        self.url = QLineEdit(); self.url.setPlaceholderText("https://your-authorized-domain.example"); lay.addWidget(self.url)
        self.auth = QCheckBox("I own this website or have explicit written authorization to assess it."); lay.addWidget(self.auth)
        row = QHBoxLayout(); self.scan_btn = QPushButton("Run authorized assessment"); self.scan_btn.clicked.connect(self.run_scan); row.addWidget(self.scan_btn)
        self.scan_clear = QPushButton("Clear results"); self.scan_clear.setObjectName("Secondary"); self.scan_clear.clicked.connect(lambda: self.scan_output.clear()); row.addWidget(self.scan_clear); row.addStretch(); lay.addLayout(row)
        self.scan_output = QTextEdit(); self.scan_output.setReadOnly(True); self.scan_output.setPlaceholderText("Assessment results will appear here..."); lay.addWidget(self.scan_output, 1)
        self.tabs.addTab(tab, "Website assessment")

    def build_osint_tab(self):
        tab = QWidget(); lay = QVBoxLayout(tab); lay.setContentsMargins(16,16,16,16); lay.setSpacing(12)
        lay.addWidget(QLabel("Public-source OSINT", objectName="Section"))
        lay.addWidget(QLabel("Generate search links for information that is publicly indexed. Results are not automatically verified."))
        row = QHBoxLayout(); self.kind = QComboBox(); self.kind.addItems(["username", "email", "phone", "image", "image-search", "domain", "ip"]); self.query = QLineEdit(); self.query.setPlaceholderText("Username/email/phone, image file path, domain or IP address"); row.addWidget(self.kind); row.addWidget(self.query, 1); lay.addLayout(row)
        self.osint_btn = QPushButton("Generate search sources"); self.osint_btn.clicked.connect(self.run_osint); lay.addWidget(self.osint_btn)
        self.osint_output = QTextEdit(); self.osint_output.setReadOnly(True); self.osint_output.setPlaceholderText("Search sources will appear here..."); lay.addWidget(self.osint_output, 1)
        self.tabs.addTab(tab, "Public OSINT")

    def build_apk_tab(self):
        tab = QWidget(); lay = QVBoxLayout(tab); lay.setContentsMargins(16,16,16,16); lay.setSpacing(12)
        lay.addWidget(QLabel("Offline Android APK static analysis", objectName="Section"))
        lay.addWidget(QLabel("Analyze a local APK manifest and signing metadata. The file is not uploaded or executed. Install the optional android extra to enable parsing."))
        row = QHBoxLayout()
        self.apk_path = QLineEdit(); self.apk_path.setPlaceholderText("/path/to/application.apk"); row.addWidget(self.apk_path, 1)
        browse = QPushButton("Browse"); browse.setObjectName("Secondary"); browse.clicked.connect(self.choose_apk); row.addWidget(browse)
        lay.addLayout(row)
        self.apk_btn = QPushButton("Analyze APK"); self.apk_btn.clicked.connect(self.run_apk); lay.addWidget(self.apk_btn)
        self.apk_output = QTextEdit(); self.apk_output.setReadOnly(True); self.apk_output.setPlaceholderText("APK analysis results will appear here..."); lay.addWidget(self.apk_output, 1)
        self.tabs.addTab(tab, "Android APK")

    def choose_apk(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select Android APK", "", "Android packages (*.apk);;All files (*)")
        if path: self.apk_path.setText(path)

    def run_apk(self):
        path = self.apk_path.text().strip()
        if not path:
            QMessageBox.warning(self, "Missing APK", "Select a local APK file first."); return
        self.run_task(lambda: self._apk_job(path), self.show_apk)

    def _apk_job(self, path):
        from codyegy.apk_analyzer import analyze_apk
        data = analyze_apk(path)
        report = save_report(data, str(REPORT_DIR))
        return data, report

    def show_apk(self, result):
        data, report = result
        self.apk_output.setPlainText(json.dumps({"report": report, **data}, indent=2, ensure_ascii=False))
        self.refresh_reports()

    def build_reports_tab(self):
        tab = QWidget(); lay = QVBoxLayout(tab); lay.setContentsMargins(16,16,16,16); lay.setSpacing(10)
        lay.addWidget(QLabel("Saved reports", objectName="Section"))
        row = QHBoxLayout(); self.report_list = QListWidget(); row.addWidget(self.report_list, 1)
        actions = QVBoxLayout(); refresh = QPushButton("Refresh"); refresh.setObjectName("Secondary"); refresh.clicked.connect(self.refresh_reports); actions.addWidget(refresh)
        view = QPushButton("Open selected"); view.clicked.connect(self.open_report); actions.addWidget(view)
        export = QPushButton("Export copy"); export.setObjectName("Secondary"); export.clicked.connect(self.export_report); actions.addWidget(export); actions.addStretch(); row.addLayout(actions); lay.addLayout(row, 1)
        self.report_preview = QTextEdit(); self.report_preview.setReadOnly(True); self.report_preview.setPlaceholderText("Select a report to preview its JSON content."); lay.addWidget(self.report_preview, 1)
        self.report_list.currentItemChanged.connect(self.preview_report)
        self.tabs.addTab(tab, "Reports")

    def set_busy(self, busy, label="WORKING"):
        self.scan_btn.setDisabled(busy); self.osint_btn.setDisabled(busy)
        self.status.setText("● " + (label if busy else "READY")); self.status.setStyleSheet("color:#f6c85f;font-weight:800;padding:8px;" if busy else "color:#63d6a3;font-weight:800;padding:8px;")

    def run_task(self, fn, callback):
        if self._thread and self._thread.isRunning(): return
        self.set_busy(True)
        self._thread = QThread(self); self._task = Task(fn); self._task.moveToThread(self._thread)
        self._thread.started.connect(self._task.run)
        self._task.finished.connect(callback); self._task.failed.connect(self.task_failed)
        self._task.finished.connect(self._thread.quit); self._task.failed.connect(self._thread.quit)
        self._thread.finished.connect(lambda: self.set_busy(False))
        self._thread.start()

    def run_scan(self):
        if not self.auth.isChecked():
            QMessageBox.warning(self, "Authorization required", "Confirm ownership or written authorization before assessing a website."); return
        if not self.url.text().strip():
            QMessageBox.warning(self, "Missing URL", "Enter a website URL first."); return
        self.run_task(lambda: self._scan_job(self.url.text().strip()), self.show_scan)

    def _scan_job(self, url):
        data = assess_website(url, authorized=True); path = save_report(data, str(REPORT_DIR)); return data, path

    def show_scan(self, result):
        data, path = result
        summary = data.get("summary", {})
        evidence = data.get("evidence", {})
        lines = [
            "CODYEGY AUTHORIZED SURFACE ASSESSMENT",
            f"Target: {data.get('scope', {}).get('active_target', data['target'])}",
            f"Report: {path}",
            f"Resolved IPs: {', '.join(summary.get('resolved_ips', [])) or 'None'}",
            f"Passive subdomain candidates: {summary.get('subdomain_candidates', 0)}",
            f"Candidate names: {', '.join(evidence.get('subdomains', [])[:80]) or 'None'}",
            f"HTTP status: {evidence.get('http', {}).get('status', 'Not available')}",
            f"Server header: {evidence.get('http', {}).get('server_header', 'Not disclosed')}",
            f"Technology hints: {json.dumps(evidence.get('web_recon', {}).get('technology_hints', {}), ensure_ascii=False)}",
            f"JavaScript references: {len(evidence.get('web_recon', {}).get('javascript_references', []))}",
            f"Sensitive path status checks: {len(evidence.get('web_recon', {}).get('sensitive_path_status', []))}",
            f"CORS allow-origin: {evidence.get('web_recon', {}).get('cors', {}).get('allow_origin', 'Not observed')}",
            "",
            "OPEN TCP PORTS / SERVICES",
        ]
        for port in evidence.get("port_scan", []):
            if port.get("state") == "open":
                lines.append(f"{port['port']}/tcp  OPEN  {port['service']}  {port.get('banner') or ''}")
        if not summary.get("open_tcp_ports"):
            lines.append("No open ports in the bounded common-port profile.")
        lines += ["", "TLS REVIEW"]
        for port, tls in evidence.get("tls", {}).items():
            lines.append(f"{port}: {tls.get('protocol', 'unverified')} | {tls.get('cipher', '-')} | {tls.get('days_remaining', '-')} days to expiry")
        ssh = evidence.get("ssh", {})
        if ssh:
            lines += ["", "SSH REVIEW", f"Reachable: {ssh.get('reachable')}", f"Banner: {ssh.get('banner') or 'Not disclosed'}"]
        lines += ["", f"SEVERITY COUNTS: {summary.get('severity_counts', {})}", "", "FINDINGS — highest severity first"]
        for i, item in enumerate(data.get("findings", []), 1):
            lines += [
                f"{i}. [{item['severity']}] {item['title']}",
                f"   {item['description']}",
                f"   Recommendation: {item['recommendation']}",
            ]
            if item.get("evidence"):
                lines.append("   Evidence: " + json.dumps(item["evidence"], ensure_ascii=False))
            lines.append("")
        if not data.get("findings"):
            lines.append("No findings from the checks performed.")
        lines += ["LIMITATIONS"] + ["• " + x for x in data.get("limitations", [])]
        self.scan_output.setPlainText("\n".join(lines))
        self.refresh_reports()

    def run_osint(self):
        try: kind = self.kind.currentText(); value = self.query.text().strip()
        except Exception: return
        if not value: QMessageBox.warning(self, "Missing input", "Enter a value to search."); return
        self.run_task(lambda: self._osint_job(kind, value), self.show_osint)

    def _osint_job(self, kind, value):
        if kind == "image":
            data = image_intelligence(value)
        elif kind == "image-search":
            data = image_search_sources(value)
        elif kind == "domain":
            data = domain_intelligence(value)
        elif kind == "ip":
            data = ip_intelligence(value)
        else:
            data = osint_lookup(kind, value)
        path = save_report(data, str(REPORT_DIR)); return data, path

    def show_osint(self, result):
        data, path = result
        if "sources" not in data:
            self.osint_output.setPlainText(json.dumps({"report": path, **data}, indent=2, ensure_ascii=False))
            self.refresh_reports()
            return
        lines = [f"Type: {data['type']}", f"Query: {data['query']}", f"Report: {path}", "", "PUBLIC SEARCH SOURCES"]
        for source in data["sources"]: lines.append(f"{source['name']}: {source['url']}")
        if data.get("provider_checks"):
            lines += ["", "LIVE PROVIDER CHECKS"]
            for check in data["provider_checks"]:
                lines.append(f"{check.get('provider')}: {check.get('status')}")
                if check.get("profile_url"): lines.append("Profile: " + check["profile_url"])
                if check.get("breach_count") is not None: lines.append(f"Breaches reported: {check['breach_count']}")
                if check.get("note"): lines.append("Note: " + check["note"])
                if check.get("detail"): lines.append("Detail: " + check["detail"])
                for breach in check.get("breaches", [])[:10]:
                    lines.append(f"• {breach.get('name', 'Unknown breach')} ({breach.get('breach_date', 'date unavailable')})")
        if data.get("phone_metadata"):
            meta = data["phone_metadata"]
            lines += ["", "PHONE NUMBERING METADATA"]
            for key in ("valid", "possible", "region", "country_code", "international_format", "note", "status"):
                if key in meta: lines.append(f"{key}: {meta[key]}")
        lines += ["", "LIMITATIONS"] + ["• " + x for x in data.get("limitations", [])]
        self.osint_output.setPlainText("\n".join(lines)); self.refresh_reports()

    def task_failed(self, message):
        QMessageBox.critical(self, "CodyEgy error", message)

    def refresh_reports(self):
        self.report_list.clear(); REPORT_DIR.mkdir(parents=True, exist_ok=True)
        for path in sorted(REPORT_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
            item = QListWidgetItem(path.name); item.setData(Qt.UserRole, str(path)); self.report_list.addItem(item)

    def preview_report(self, current, previous=None):
        if not current: self.report_preview.clear(); return
        try: self.report_preview.setPlainText(Path(current.data(Qt.UserRole)).read_text(encoding="utf-8"))
        except Exception as exc: self.report_preview.setPlainText(f"Could not read report: {exc}")

    def open_report(self):
        item = self.report_list.currentItem()
        if item: QDesktopServices.openUrl(QUrl.fromLocalFile(item.data(Qt.UserRole)))

    def export_report(self):
        item = self.report_list.currentItem()
        if not item: QMessageBox.information(self, "No report", "Select a report first."); return
        source = Path(item.data(Qt.UserRole)); dest, _ = QFileDialog.getSaveFileName(self, "Export report", source.name, "JSON files (*.json)")
        if dest:
            try: Path(dest).write_bytes(source.read_bytes())
            except Exception as exc: QMessageBox.critical(self, "Export failed", str(exc))


def main():
    app = QApplication(sys.argv); app.setApplicationName("CodyEgy")
    app.setFont(QFont("Noto Sans", 10))
    window = CodyEgyWindow(); window.show(); sys.exit(app.exec())

if __name__ == "__main__": main()
