"""Tests for the gateway helpers and the device-detail gateway callout.

The pure parsers (route-table text -> gateway IP) and the hotspot heuristic
run anywhere. A couple of static checks confirm the detail window is wired to
show the callout. Run: python3 test_gateway_callout.py
"""
# Ensure the repo root is importable when this suite is run from tests/.
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

import os

import netreg_backend as be

fails = []
total = 0


def check(name, cond):
    global total
    total += 1
    print(("  ok   " if cond else "  FAIL ") + name)
    if not cond:
        fails.append(name)


print("macOS `route -n get default` parsing:")
MAC_ROUTE = """   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING>
"""
check("pulls the gateway IP", be._parse_gateway_macos(MAC_ROUTE) == "192.168.1.1")
check("empty text -> ''", be._parse_gateway_macos("") == "")
check("no gateway line -> ''", be._parse_gateway_macos("interface: en0") == "")

print("Linux `ip route` parsing:")
LINUX_ROUTE = ("default via 10.0.0.1 dev wlan0 proto dhcp metric 600\n"
               "10.0.0.0/24 dev wlan0 proto kernel scope link src 10.0.0.42\n")
check("pulls the default via IP", be._parse_gateway_linux(LINUX_ROUTE) == "10.0.0.1")
check("no default route -> ''",
      be._parse_gateway_linux("10.0.0.0/24 dev wlan0") == "")

print("Windows `route print` parsing:")
WIN_ROUTE = """===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.0.1    192.168.0.23     25
      192.168.0.0    255.255.255.0         On-link     192.168.0.23    281
===========================================================================
"""
check("pulls the 0.0.0.0 default gateway",
      be._parse_gateway_windows(WIN_ROUTE) == "192.168.0.1")
check("on-link only -> ''",
      be._parse_gateway_windows("      192.168.0.0 255.255.255.0 On-link") == "")

print("hotspot-gateway heuristic:")
check("iPhone hotspot gateway recognised", be.is_hotspot_gateway("172.20.10.1"))
check("Android hotspot gateway recognised", be.is_hotspot_gateway("192.168.43.1"))
check("ordinary router IP is not a hotspot", not be.is_hotspot_gateway("192.168.1.1"))
check("blank is not a hotspot", not be.is_hotspot_gateway(""))

print("device_detail is wired for the gateway callout:")
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src = open(os.path.join(HERE, "device_detail.py")).read()
check("open_detail accepts is_gateway", "def open_detail(master, ip=\"\", mac=\"\", hostname=\"\", is_gateway=None)" in src)
check("detail imports the gateway helpers",
      "default_gateway" in src and "is_hotspot_gateway" in src)
check("has a gateway callout label", "self.gateway_lbl" in src)
check("detects the gateway in the background", "def _detect_gateway" in src)
check("shows the callout", "def _show_gateway_callout" in src)
check("passes is_gateway to the classifier",
      "is_gateway=bool(self._is_gateway)" in src)

print()
if fails:
    print(f"{len(fails)}/{total} FAILED: {fails}")
    raise SystemExit(1)
print(f"All {total} checks passed.")
