"""netreg_ipv6.py -- IPv6 neighbour discovery.

The device list is built from the IPv4 ARP table (a ping sweep + `arp -a`).
Some devices -- modern phones in particular -- answer poorly to IPv4 ARP yet
are perfectly visible over IPv6, so an IPv4-only sweep can miss them. This
module reads the OS IPv6 neighbour table (`ndp -an` on macOS, `ip -6 neigh`
on Linux), which the normal network chatter already populates, and merges
those neighbours into the device rows:

* a device already found over IPv4 (same MAC) gets its IPv6 address filled in;
* a device seen ONLY over IPv6 is added as its own row.

Everything here is read-only -- it just reads the neighbour table the OS
already keeps. The parsers are pure so they're unit-testable without a network.
"""
import re
import subprocess
import sys

try:
    from netreg_backend import vendor_for_mac
except Exception:  # pragma: no cover - fallback if imported oddly
    def vendor_for_mac(_mac):
        return ""


def normalize_mac(mac: str) -> str:
    """Lower-case a MAC and pad each group to two hex digits. `ndp` prints
    groups without the leading zero (e.g. '0:11:22:...'), which wouldn't match
    the ARP table's 'aa:bb:...' form; this makes the two comparable."""
    mac = (mac or "").strip().lower()
    if ":" not in mac:
        return ""
    parts = mac.split(":")
    if len(parts) != 6:
        return ""
    out = []
    for p in parts:
        if not re.fullmatch(r"[0-9a-f]{1,2}", p):
            return ""
        out.append(p.zfill(2))
    return ":".join(out)


def _is_usable(addr: str, mac: str) -> bool:
    if not addr or not mac:
        return False
    # Skip multicast (ff00::/8) and the unspecified address.
    low = addr.lower()
    if low.startswith("ff") or low in ("::", "::1"):
        return False
    return True


def _rank(addr: str) -> int:
    """Prefer a routable address over a link-local one when a device has both.
    Lower sorts first: 0 = global/ULA, 1 = link-local (fe80::...)."""
    return 1 if addr.lower().startswith("fe80") else 0


def parse_ndp(text: str) -> list[dict]:
    """Parse macOS `ndp -an` output into [{'IPv6', 'MAC'}] rows. Pure."""
    rows = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        addr = parts[0].split("%")[0]  # drop the %en0 scope suffix
        if ":" not in addr:
            continue  # header row or junk
        mac = normalize_mac(parts[1])
        if "incomplete" in line.lower():
            continue
        if not _is_usable(addr, mac):
            continue
        rows.append({"IPv6": addr, "MAC": mac})
    return rows


def parse_ip6_neigh(text: str) -> list[dict]:
    """Parse Linux `ip -6 neigh` output into [{'IPv6', 'MAC'}] rows. Pure."""
    rows = []
    for line in (text or "").splitlines():
        if "lladdr" not in line:
            continue  # FAILED / INCOMPLETE entries have no lladdr
        m = re.match(r"\s*(\S+)\s", line)
        ll = re.search(r"lladdr\s+([0-9a-fA-F:]+)", line)
        if not m or not ll:
            continue
        addr = m.group(1).split("%")[0]
        mac = normalize_mac(ll.group(1))
        if not _is_usable(addr, mac):
            continue
        rows.append({"IPv6": addr, "MAC": mac})
    return rows


def best_by_mac(neighbours: list[dict]) -> dict:
    """Collapse neighbour rows to one IPv6 address per MAC, preferring a
    routable address over a link-local one. Returns {mac: ipv6}."""
    out: dict[str, str] = {}
    for n in neighbours:
        mac, addr = n.get("MAC", ""), n.get("IPv6", "")
        if not mac or not addr:
            continue
        cur = out.get(mac)
        if cur is None or _rank(addr) < _rank(cur):
            out[mac] = addr
    return out


def merge_into(ipv4_rows: list[dict], neighbours: list[dict]) -> tuple[list[dict], int]:
    """Annotate IPv4 rows with a matching IPv6 address (by MAC) and build extra
    rows for devices seen only over IPv6. Pure.

    Returns (extra_rows, dual_stack_count). `ipv4_rows` are annotated in place
    with an 'IPv6' key; `extra_rows` are brand-new rows (blank IPv4 'IP') for
    IPv6-only devices, ready to append to the device list.
    """
    by_mac = best_by_mac(neighbours)
    seen_macs = set()
    dual = 0
    for r in ipv4_rows:
        mac = (r.get("MAC") or "").lower()
        if mac:
            seen_macs.add(mac)
        if mac and mac in by_mac:
            r["IPv6"] = by_mac[mac]
            dual += 1
        else:
            r.setdefault("IPv6", "")
    extra = []
    for mac, addr in by_mac.items():
        if mac in seen_macs:
            continue
        extra.append({"IP": "", "IPv6": addr, "MAC": mac,
                      "Vendor": vendor_for_mac(mac), "Hostname": ""})
    return extra, dual


def neighbours() -> list[dict]:
    """Read the OS IPv6 neighbour table and parse it. Best-effort: returns []
    on any error or unsupported platform. Read-only."""
    try:
        if sys.platform == "darwin":
            r = subprocess.run(["ndp", "-an"], capture_output=True,
                               text=True, timeout=8)
            return parse_ndp(r.stdout)
        if sys.platform.startswith("linux"):
            r = subprocess.run(["ip", "-6", "neigh"], capture_output=True,
                               text=True, timeout=8)
            return parse_ip6_neigh(r.stdout)
    except Exception:
        pass
    return []
