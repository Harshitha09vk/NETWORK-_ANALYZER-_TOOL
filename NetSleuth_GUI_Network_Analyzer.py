#!/usr/bin/env python3
"""
NetSleuth - Network Scanner + PCAP Analyzer
ChatGPT Edition

Features:
 - Nmap Scanning (Ping sweep, Quick scan, Service scan, Custom scan)
 - PCAP Analyzer (Wireshark .pcap & .pcapng)
 - New Button: "Select PCAP File" (direct file selection from GUI)
"""

import sys
import shutil
import subprocess
import datetime
import json
from pathlib import Path
from typing import Optional, Dict, Set, List

from PyQt5 import QtCore, QtGui, QtWidgets
from scapy.all import rdpcap, TCP, UDP, IP


# ----------------------------- Helpers -----------------------------

def which(cmd: str) -> Optional[str]:
    return shutil.which(cmd)

def ensure_reports_dir():
    p = Path.cwd() / "netsleuth_reports"
    p.mkdir(parents=True, exist_ok=True)
    return p

def timestamp():
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


# ----------------------------- PCAP ANALYZER -----------------------------

class PCAPAnalyzer:
    """Reads a PCAP and infers IPs, open ports, & vulnerability hints."""

    WELL_KNOWN_SERVICES = {
        21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
        80: "http", 110: "pop3", 139: "netbios", 443: "https",
        445: "smb", 3389: "rdp",
    }

    VULN_HINTS = {
        21: "FTP observed — check for anonymous login.",
        22: "SSH detected — check for weak ciphers.",
        23: "Telnet detected — unencrypted protocol.",
        25: "SMTP detected — verify non-open relay.",
        80: "HTTP detected — check outdated server.",
        139: "NetBIOS — SMB enumeration possible.",
        445: "SMB — historically vulnerable.",
        3389: "RDP — ensure strong password & patches.",
    }

    def __init__(self, filename: str):
        self.filename = filename
        self.ips: Set[str] = set()
        self.open_ports: Dict[str, Set[int]] = {}
        self.vuln_notes: Dict[str, List[str]] = {}

    def analyze(self) -> str:
        packets = rdpcap(self.filename)

        for pkt in packets:
            if IP not in pkt:
                continue

            src = pkt[IP].src
            dst = pkt[IP].dst
            self.ips.update([src, dst])

            # TCP inferred open ports
            if TCP in pkt:
                dport = pkt[TCP].dport

                # SYN/ACK or PSH/ACK → likely open
                if pkt[TCP].flags in ["SA", "PA"]:
                    self.open_ports.setdefault(dst, set()).add(dport)

            # UDP observation
            if UDP in pkt:
                dport = pkt[UDP].dport
                self.open_ports.setdefault(dst, set()).add(dport)

        # Vulnerability hints
        for ip, ports in self.open_ports.items():
            for p in ports:
                if p in self.VULN_HINTS:
                    self.vuln_notes.setdefault(ip, []).append(self.VULN_HINTS[p])

        # Build report text
        text = f"\n=== PCAP Analysis: {self.filename} ===\n"
        text += f"Total IPs observed: {len(self.ips)}\n\n"

        text += "Observed IPs:\n"
        for ip in sorted(self.ips):
            text += f" - {ip}\n"

        text += "\nInferred Open Ports:\n"
        for ip, ports in self.open_ports.items():
            text += f"\n{ip}:\n"
            for p in sorted(ports):
                svc = self.WELL_KNOWN_SERVICES.get(p, "unknown")
                text += f"  {p}/tcp  open  {svc}\n"

        text += "\nVulnerability Hints:\n"
        for ip, notes in self.vuln_notes.items():
            text += f"\n{ip}:\n"
            for n in notes:
                text += f"  - {n}\n"

        return text


# ----------------------------- Scan Worker (Nmap) -----------------------------

class ScanWorker(QtCore.QThread):
    progress = QtCore.pyqtSignal(str)
    finished_with_result = QtCore.pyqtSignal(str, str)

    def __init__(self, cmd, scan_type):
        super().__init__()
        self.cmd = cmd
        self.scan_type = scan_type

    def run(self):
        try:
            proc = subprocess.Popen(self.cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            out_lines = []
            for line in proc.stdout:
                out_lines.append(line)
                self.progress.emit(line.rstrip())
            result = "".join(out_lines)
            self.finished_with_result.emit(self.scan_type, result)

        except Exception as e:
            self.finished_with_result.emit(self.scan_type, f"ERROR: {e}")


# ----------------------------- GUI MAIN WINDOW -----------------------------

class MainWindow(QtWidgets.QMainWindow):

    def __init__(self):
        super().__init__()
        self.setWindowTitle("NetSleuth — Network Scanner + PCAP Analyzer")
        self.setMinimumSize(1050, 680)

        central = QtWidgets.QWidget()
        self.setCentralWidget(central)
        layout = QtWidgets.QVBoxLayout(central)

        # Header
        title = QtWidgets.QLabel("<h1>NetSleuth</h1><small>Network Scanner + PCAP Analyzer</small>")
        layout.addWidget(title)

        # Controls section
        controls = QtWidgets.QGridLayout()

        self.target_input = QtWidgets.QLineEdit()
        self.target_input.setPlaceholderText("Target IP / CIDR / Host")

        self.scan_select = QtWidgets.QComboBox()
        self.scan_select.addItems([
            "Ping Sweep",
            "Nmap Quick Scan",
            "Nmap Service/Version Scan",
            "Custom Nmap"
        ])

        self.custom_args = QtWidgets.QLineEdit()
        self.custom_args.setPlaceholderText("Enter custom Nmap arguments...")

        self.run_btn = QtWidgets.QPushButton("Run Network Scan")
        self.run_btn.clicked.connect(self.on_run)

        # NEW BUTTON → Select PCAP file
        self.pcap_btn = QtWidgets.QPushButton("Select PCAP File")
        self.pcap_btn.clicked.connect(self.select_pcap)

        controls.addWidget(QtWidgets.QLabel("Target:"), 0, 0)
        controls.addWidget(self.target_input, 0, 1, 1, 3)
        controls.addWidget(QtWidgets.QLabel("Scan Type:"), 1, 0)
        controls.addWidget(self.scan_select, 1, 1)
        controls.addWidget(self.custom_args, 1, 2)
        controls.addWidget(self.run_btn, 0, 4, 2, 1)
        controls.addWidget(self.pcap_btn, 2, 1, 1, 2)

        layout.addLayout(controls)

        # Splitter (Output left, table right)
        splitter = QtWidgets.QSplitter()
        layout.addWidget(splitter)

        # Left: Raw Output
        left = QtWidgets.QWidget()
        left_l = QtWidgets.QVBoxLayout(left)

        left_l.addWidget(QtWidgets.QLabel("Output:"))
        self.output = QtWidgets.QTextEdit()
        self.output.setReadOnly(True)
        left_l.addWidget(self.output)

        self.save_btn = QtWidgets.QPushButton("Save Report")
        self.save_btn.clicked.connect(self.save_report)
        left_l.addWidget(self.save_btn)

        splitter.addWidget(left)

        # Right: Parsed Ports Table
        right = QtWidgets.QWidget()
        right_l = QtWidgets.QVBoxLayout(right)

        right_l.addWidget(QtWidgets.QLabel("Parsed Ports:"))
        self.table = QtWidgets.QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["Port", "State", "Service"])
        self.table.horizontalHeader().setStretchLastSection(True)
        right_l.addWidget(self.table)

        splitter.addWidget(right)
        splitter.setSizes([650, 350])

        self.status = QtWidgets.QStatusBar()
        self.setStatusBar(self.status)

        self.reports_dir = ensure_reports_dir()
        self.current_report = ""

    # ----------------------------- PCAP SELECTION -----------------------------

    def select_pcap(self):
        fname, _ = QtWidgets.QFileDialog.getOpenFileName(
            self,
            "Open PCAP",
            "",
            "PCAP Files (*.pcap *.pcapng)"
        )
        if not fname:
            return

        self.run_pcap(fname)

    # ----------------------------- PCAP ANALYSIS -----------------------------

    def run_pcap(self, filename):
        analyzer = PCAPAnalyzer(filename)
        result = analyzer.analyze()
        self.current_report = result

        self.output.setPlainText(result)
        self.table.setRowCount(0)

        # Add ports to table
        for ip, ports in analyzer.open_ports.items():
            for p in sorted(ports):
                r = self.table.rowCount()
                self.table.insertRow(r)
                self.table.setItem(r, 0, QtWidgets.QTableWidgetItem(f"{p}/tcp"))
                self.table.setItem(r, 1, QtWidgets.QTableWidgetItem("open"))
                svc = PCAPAnalyzer.WELL_KNOWN_SERVICES.get(p, "unknown")
                self.table.setItem(r, 2, QtWidgets.QTableWidgetItem(svc))

        self.status.showMessage(f"PCAP analyzed: {filename}")

    # ----------------------------- NETWORK SCANNING -----------------------------

    def on_run(self):
        target = self.target_input.text().strip()
        if not target:
            QtWidgets.QMessageBox.warning(self, "Missing target", "Please enter a target IP or host.")
            return

        mode = self.scan_select.currentText()

        if mode == "Ping Sweep":
            cmd = ["nmap", "-sn", target]
            label = "Ping Sweep"

        elif mode == "Nmap Quick Scan":
            cmd = ["nmap", "-sS", "--top-ports", "100", "-oN", "-", target]
            label = "Quick Scan"

        elif mode == "Nmap Service/Version Scan":
            cmd = ["nmap", "-sV", "-sC", "-O", "-oN", "-", target]
            label = "Service Scan"

        else:  # custom
            extra = self.custom_args.text().split()
            cmd = ["nmap", "-oN", "-"] + extra + [target]
            label = "Custom Scan"

        self.output.clear()
        self.table.setRowCount(0)

        self.worker = ScanWorker(cmd, label)
        self.worker.progress.connect(lambda s: self.output.append(s))
        self.worker.finished_with_result.connect(self.on_scan_finished)
        self.worker.start()

    # ----------------------------- NETWORK SCAN FINISHED -----------------------------

    def on_scan_finished(self, _, result: str):
        self.current_report = result
        self.output.append("\n--- Scan Finished ---\n")
        self.output.append(result)

    # ----------------------------- SAVE -----------------------------

    def save_report(self):
        if not self.current_report:
            QtWidgets.QMessageBox.warning(self, "No report", "Nothing to save.")
            return

        name = f"report_{timestamp()}.txt"
        path = self.reports_dir / name
        path.write_text(self.current_report)

        QtWidgets.QMessageBox.information(self, "Saved", f"Saved to {path}")


# ----------------------------- ENTRY -----------------------------

def main():
    app = QtWidgets.QApplication(sys.argv)
    mw = MainWindow()
    mw.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
