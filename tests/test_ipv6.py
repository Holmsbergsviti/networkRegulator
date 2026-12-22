"""Tests for IPv6 neighbour discovery (netreg_ipv6) and its backend wiring.

Pure parsers for `ndp -an` (macOS) and `ip -6 neigh` (Linux), MAC
normalisation, the merge into IPv4 rows, and the safe device sort key.
Run: python3 test_ipv6.py
"""
# Ensure the repo root is importable when this suite is run from tests/.
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

import netreg_ipv6 as v6
import netreg_backend as be

fails = []
total = 0


def check(name, cond):
    global total
    total += 1
    print(("  ok   " if cond else "  FAIL ") + name)
    if not cond:
        fails.append(name)


print("MAC normalisation (ndp drops leading zeros):")
check("pads short groups", v6.normalize_mac("0:11:22:33:44:5") == "00:11:22:33:44:05")
check("lowercases", v6.normalize_mac("AA:BB:CC:DD:EE:FF") == "aa:bb:cc:dd:ee:ff")
check("rejects non-mac", v6.normalize_mac("not-a-mac") == "")
check("rejects wrong length", v6.normalize_mac("11:22:33") == "")

print("macOS `ndp -an` parsing:")
NDP = """Neighbor                             Linklayer Address  Netif Expire    St Flgs Prbs
fe80::1%en0                          a4:2b:b0:11:22:33  en0   permanent R
2600:1700:abcd::42                   0:11:22:33:44:55   en0   23h59m58s  S
fe80::ce2d:e0ff:fe12:3456%en0        c8:2d:e0:12:34:56  en0   23h59m50s  S  R
ff02::1                              (incomplete)       en0   permanent R
"""
rows = v6.parse_ndp(NDP)
macs = {r["MAC"] for r in rows}
check("parses the three real neighbours", len(rows) == 3)
check("normalises the zero-trimmed MAC", "00:11:22:33:44:55" in macs)
check("drops the %scope suffix",
      any(r["IPv6"] == "fe80::1" for r in rows))
check("skips multicast / incomplete", "ff02::1" not in {r["IPv6"] for r in rows})

print("Linux `ip -6 neigh` parsing:")
NEIGH = ("fe80::1 dev wlan0 lladdr a4:2b:b0:11:22:33 router REACHABLE\n"
         "2600:1700:abcd::42 dev wlan0 lladdr 00:11:22:33:44:55 STALE\n"
         "fe80::9 dev wlan0  FAILED\n")
rows = v6.parse_ip6_neigh(NEIGH)
check("parses the two with lladdr", len(rows) == 2)
check("skips the FAILED (no lladdr) entry",
      all("fe80::9" != r["IPv6"] for r in rows))

print("best_by_mac prefers routable over link-local:")
best = v6.best_by_mac([
    {"MAC": "aa:bb:cc:dd:ee:ff", "IPv6": "fe80::1"},
    {"MAC": "aa:bb:cc:dd:ee:ff", "IPv6": "2600:1700:abcd::42"},
])
check("global beats link-local", best["aa:bb:cc:dd:ee:ff"] == "2600:1700:abcd::42")

print("merge_into annotates IPv4 rows and adds IPv6-only devices:")
ipv4 = [
    {"IP": "192.168.1.10", "MAC": "a4:2b:b0:11:22:33", "Vendor": "X", "Hostname": ""},
    {"IP": "192.168.1.20", "MAC": "de:ad:be:ef:00:01", "Vendor": "Y", "Hostname": ""},
]
neigh = [
    {"MAC": "a4:2b:b0:11:22:33", "IPv6": "2600:1700:abcd::10"},  # dual-stack
    {"MAC": "c8:2d:e0:12:34:56", "IPv6": "fe80::ce2d:e0ff:fe12:3456"},  # v6-only
]
extra, dual = v6.merge_into(ipv4, neigh)
check("dual-stack IPv4 row gets its IPv6", ipv4[0]["IPv6"] == "2600:1700:abcd::10")
check("non-matching IPv4 row gets a blank IPv6 (not missing)", ipv4[1]["IPv6"] == "")
check("one dual-stack match counted", dual == 1)
check("one IPv6-only device surfaced", len(extra) == 1)
check("the IPv6-only row has a MAC and blank IPv4",
      extra[0]["MAC"] == "c8:2d:e0:12:34:56" and extra[0]["IP"] == "")

print("backend wiring:")
check("Mac device_columns include IPv6",
      be.MacBackend.device_columns(be.MacBackend.__new__(be.MacBackend))
      == ("IP", "IPv6", "MAC", "Vendor", "Hostname"))
check("sort key handles an IPv6-only (blank IP) row without raising",
      be._dev_sort_key({"IP": ""}) == (1,)
      and be._dev_sort_key({"IP": "192.168.1.5"}) == (0, 192, 168, 1, 5))
check("IPv6-only rows sort after IPv4 rows",
      be._dev_sort_key({"IP": "192.168.1.9"}) < be._dev_sort_key({"IP": ""}))

print()
if fails:
    print(f"{len(fails)}/{total} FAILED: {fails}")
    raise SystemExit(1)
print(f"All {total} checks passed.")
