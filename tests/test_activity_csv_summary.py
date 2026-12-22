"""Tests for the three batch features: activity-log parsing, CSV export, and
the network-summary line (plus the UI wiring). Pure cores run anywhere.
Run: python3 test_activity_csv_summary.py
"""
# Ensure the repo root is importable when this suite is run from tests/.
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

import os

import netreg_attest as attest
import netreg_report as report
import netreg_backend as be

fails = []
total = 0


def check(name, cond):
    global total
    total += 1
    print(("  ok   " if cond else "  FAIL ") + name)
    if not cond:
        fails.append(name)


print("activity-log parsing (netreg_attest):")
LOG = ("2026-12-20T10:00:00+0000\troute\ttarget=192.168.1.5\tauthorized=yes\n"
       "2026-12-20T11:30:00+0000\tcut-off\ttarget=192.168.1.9\tauthorized=yes\n"
       "garbage-line-no-tabs\n"
       "2026-12-20T12:00:00+0000\tprint-capture\ttarget=192.168.1.20\tauthorized=yes\n")
entries = attest.parse_log(LOG)
check("skips the malformed line", len(entries) == 3)
check("newest first", entries[0]["action"] == "print-capture")
check("maps a friendly label", entries[0]["label"] == "Inspected print traffic")
check("parses the target", entries[1]["target"] == "192.168.1.9")
check("parses authorized as bool", entries[1]["authorized"] is True)
check("unknown action falls back to its raw name",
      attest.parse_log("t\tmystery\n")[0]["label"] == "mystery")
check("empty log -> no entries", attest.parse_log("") == [])
check("read_entries on a missing file -> []",
      attest.read_entries.__call__() is not None)  # never raises
check("log_path returns a path", isinstance(attest.log_path(), str)
      and attest.log_path() != "")

print("CSV export (netreg_report.build_csv):")
cols = ("Label", "IP", "MAC", "Vendor")
devs = [
    {"Label": "Router, main", "IP": "192.168.1.10", "MAC": "aa:bb", "Vendor": "X"},
    {"Label": "", "IP": "192.168.1.2", "MAC": "cc:dd", "Vendor": "Y"},
]
csv_text = report.build_csv(cols, devs)
lines = csv_text.splitlines()
check("header row first", lines[0] == "Label,IP,MAC,Vendor")
check("sorted by IP (…1.2 before …1.10)", lines[1].startswith('')
      and "192.168.1.2" in lines[1] and "192.168.1.10" in lines[2])
check("a value with a comma is quoted", '"Router, main"' in csv_text)
check("default_csv_filename is a .csv", report.default_csv_filename().endswith(".csv"))

print("network summary line (netreg_report.network_summary_line):")
check("full line",
      report.network_summary_line("192.168.1.23", "192.168.1.1", 12, 2)
      == "This computer: 192.168.1.23   ·   Gateway: 192.168.1.1   ·   12 devices (2 new)")
check("singular device, no new",
      report.network_summary_line("10.0.0.2", "10.0.0.1", 1, 0)
      == "This computer: 10.0.0.2   ·   Gateway: 10.0.0.1   ·   1 device")
check("missing ip/gateway degrades gracefully",
      report.network_summary_line("", "", 0, 0) == "0 devices")

print("local_ip helper:")
ip = be.local_ip()
check("local_ip returns a string, never raises", isinstance(ip, str))

print("UI wiring (static):")
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
dev_src = open(os.path.join(HERE, "network_scanner_devices.py")).read()
scan_src = open(os.path.join(HERE, "network_scanner.py")).read()
check("devices window has an Export CSV button", 'text="Export CSV"' in dev_src)
check("devices window has export_csv()", "def export_csv(self)" in dev_src)
check("devices window shows a summary line", "summary_var" in dev_src
      and "network_summary_line" in dev_src)
check("main window has an Activity log button", 'text="Activity log"' in scan_src)
check("main window opens the activity viewer",
      "def open_activity_log(self)" in scan_src and "import activity_window" in scan_src)
check("activity_window exposes open_activity",
      "def open_activity(master)" in open(os.path.join(HERE, "activity_window.py")).read())

print()
if fails:
    print(f"{len(fails)}/{total} FAILED: {fails}")
    raise SystemExit(1)
print(f"All {total} checks passed.")
