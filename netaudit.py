#!/bin/sh
"""":
for p in python3 python3.13 python3.12 python3.11 python3.10 python3.9 python; do
  command -v "$p" >/dev/null 2>&1 && exec "$p" "$0" "$@"
done
echo "netaudit: no python3 found" >&2; exit 1
"""
"""
netaudit - network audit + bandwidth observer for the terminal.

  netaudit                  full audit: host, links, gateway, DNS, ISP path, LAN devices, findings
  netaudit live             live dashboard: throughput vs plan, gateway latency, bandwidth per app / per remote host
  netaudit speed            multi-stream speed test through the gateway + bufferbloat, % of your ISP plan
  netaudit devices          discover LAN devices (ARP + sweep), vendor, latency, open ports

Standard library only. macOS + Linux (Kali, Ubuntu, WSL). Run with sudo for more detail.
made by aning
"""
import argparse, csv, http.client, ipaddress, json, os, platform, random, re, select, shutil, signal, socket, ssl
import string, struct, subprocess, sys, tempfile, textwrap, threading, time
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, wait

VERSION = "1.2.3"
IS_MAC = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")
IS_BSD = sys.platform.startswith(("freebsd", "openbsd", "netbsd"))
BSDISH = IS_MAC or IS_BSD
IS_PFSENSE = IS_BSD and "pfsense" in (open("/etc/platform").read().lower() if os.path.exists("/etc/platform") else "")
IS_WSL = IS_LINUX and "microsoft" in platform.release().lower()
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
TTY = sys.stdout.isatty()
UA = "netaudit/" + VERSION
ENV = dict(os.environ, LC_ALL="C", LANG="C")

# ─────────────────────────────────────────────── look ──
COLOR = TTY and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"
TRUECOLOR = os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit") or os.environ.get("TERM_PROGRAM") in (
    "Hyper", "iTerm.app", "vscode", "WezTerm", "WarpTerminal", "ghostty", "Tabby")
PAL = {
    "acc": (0, 255, 170), "acc2": (176, 120, 255), "cy": (80, 200, 255), "fg": (214, 222, 228),
    "dim": (112, 126, 138), "mute": (58, 68, 78), "good": (90, 240, 130), "warn": (255, 196, 64),
    "bad": (255, 82, 104), "pink": (255, 110, 200), "black": (8, 10, 12),
}


def _q(v):
    return round(v / 255 * 5)


def fg(rgb):
    if not COLOR:
        return ""
    r, g, b = rgb
    return f"\x1b[38;2;{r};{g};{b}m" if TRUECOLOR else f"\x1b[38;5;{16 + 36 * _q(r) + 6 * _q(g) + _q(b)}m"


def bgc(rgb):
    if not COLOR:
        return ""
    r, g, b = rgb
    return f"\x1b[48;2;{r};{g};{b}m" if TRUECOLOR else f"\x1b[48;5;{16 + 36 * _q(r) + 6 * _q(g) + _q(b)}m"


RST = "\x1b[0m" if COLOR else ""
BOLD = "\x1b[1m" if COLOR else ""
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def c(s, k="fg", bold=False):
    rgb = PAL[k] if isinstance(k, str) else k
    return f"{BOLD if bold else ''}{fg(rgb)}{s}{RST}"


def mix(a, b, t):
    a = PAL[a] if isinstance(a, str) else a
    b = PAL[b] if isinstance(b, str) else b
    t = max(0.0, min(1.0, t))
    return tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3))


def grad(s, a="acc", b="acc2", bold=False):
    if not COLOR:
        return s
    n = max(1, len(s) - 1)
    return "".join((BOLD if bold else "") + fg(mix(a, b, i / n)) + ch for i, ch in enumerate(s)) + RST


def vlen(s):
    return len(ANSI.sub("", s))


def cut(s, w):
    if w <= 0:
        return ""
    if vlen(s) <= w:
        return s
    out, n, i = [], 0, 0
    while i < len(s):
        m = ANSI.match(s, i)
        if m:
            out.append(m.group())
            i = m.end()
            continue
        if n >= w - 1:
            break
        out.append(s[i])
        n += 1
        i += 1
    return "".join(out) + RST + "…"


def pad(s, w, right=False):
    s = cut(str(s), w)
    sp = " " * max(0, w - vlen(s))
    return sp + s if right else s + sp


def center(s, w):
    s = cut(str(s), w)
    left = max(0, (w - vlen(s)) // 2)
    return " " * left + s + " " * max(0, w - vlen(s) - left)


def term():
    s = shutil.get_terminal_size((100, 32))
    return s.columns, s.lines


SEV = {"high": ("bad", "HIGH"), "med": ("warn", "MED"), "low": ("cy", "LOW"), "info": ("dim", "INFO"), "good": ("good", "OK")}
SEV_ORDER = {"high": 0, "med": 1, "low": 2, "info": 3, "good": 4}


def chip(sev):
    k, label = SEV[sev]
    if not COLOR:
        return f"[{label}]".ljust(6)
    return bgc(PAL[k]) + fg(PAL["black"]) + BOLD + f" {label:<4} " + RST


def panel(title, body, width, accent="acc", sub=""):
    inner = width - 4
    t = f" {title} "
    s = f" {sub} " if sub else ""
    fill = max(0, width - 5 - len(t) - len(s))
    out = [c("╭─", "mute") + c("◢", accent) + c(t, accent, True) + c("◣", accent) + c("─" * max(0, fill - 2), "mute")
           + (c(s, "dim") if s else "") + c("─╮", "mute")]
    for line in body:
        out.append(c("│", "mute") + " " + pad(line, inner) + " " + c("│", "mute"))
    out.append(c("╰" + "─" * (width - 2) + "╯", "mute"))
    return out


def wrapped(head, text, width, key="fg", indent=7):
    """chip/label + text wrapped to the panel width"""
    lines = textwrap.wrap(text, max(20, width - indent)) or [""]
    return [head + " " + c(lines[0], key)] + [" " * indent + c(l, key) for l in lines[1:]]


def kv(k, v, kw=13):
    return c(k.ljust(kw), "dim") + str(v)


def table(cols, rows, width):
    """cols: (title, width|None, 'l'|'r')"""
    fixed = sum(w for _, w, _ in cols if w) + (len(cols) - 1) * 2
    flex = [i for i, (_, w, _) in enumerate(cols) if not w]
    fw = max(6, (width - fixed) // max(1, len(flex))) if flex else 0
    widths = [w or fw for _, w, _ in cols]
    out = ["  ".join(pad(c(t, "dim"), widths[i], a == "r") for i, (t, _, a) in enumerate(cols))]
    for r in rows:
        out.append("  ".join(pad(r[i], widths[i], cols[i][2] == "r") for i in range(len(cols))))
    return out


BLOCKS = "▁▂▃▄▅▆▇█"
EIGHTHS = " ▏▎▍▌▋▊▉"


def spark(vals, width, hi=None, colfn=None):
    vals = list(vals)[-width:] if width > 0 else []
    real = [v for v in vals if v is not None]
    top = hi or (max(real) if real else 1) or 1
    out = [c("·" * (width - len(vals)), "mute")]
    for v in vals:
        if v is None:
            out.append(c("✕", "bad"))
            continue
        f = max(0.0, min(1.0, v / top))
        out.append(fg(colfn(v) if colfn else mix("acc", "acc2", f)) + BLOCKS[min(7, int(f * 7.999))])
    return "".join(out) + RST


def bar(f, width, a="acc", b="acc2"):
    f = max(0.0, min(1.0, f))
    full = f * width
    n = int(full)
    rem = int((full - n) * 8)
    s = "".join(fg(mix(a, b, i / max(1, width - 1))) + "█" for i in range(n))
    if n < width:
        s += fg(mix(a, b, n / max(1, width - 1))) + (EIGHTHS[rem] if rem else "") + RST
        s += c("·" * (width - n - (1 if rem else 0)), "mute")
    return s + RST


def lat_rgb(ms, good=10, warn=60):
    if ms is None:
        return PAL["bad"]
    if ms <= good:
        return mix("good", "acc", ms / max(good, 1))
    if ms <= warn:
        return mix("acc", "warn", (ms - good) / (warn - good))
    return mix("warn", "bad", min(1, (ms - warn) / warn))


def hbytes(n):
    n = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or u == "TB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024


def hbits(bps):
    bps = float(bps)
    for u in ("bps", "Kbps", "Mbps", "Gbps"):
        if bps < 1000 or u == "Gbps":
            return f"{bps:.0f} {u}" if u == "bps" else f"{bps:.1f} {u}"
        bps /= 1000


def hdur(s):
    s = int(s)
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, _ = divmod(s, 60)
    return (f"{d}d " if d else "") + f"{h}h {m:02d}m"


def ms(v, nd=1):
    return "—" if v is None else f"{v:.{nd}f} ms"


LOGO = {
    "N": ["███╗   ██╗", "████╗  ██║", "██╔██╗ ██║", "██║╚██╗██║", "██║ ╚████║", "╚═╝  ╚═══╝"],
    "E": ["███████╗", "██╔════╝", "█████╗  ", "██╔══╝  ", "███████╗", "╚══════╝"],
    "T": ["████████╗", "╚══██╔══╝", "   ██║   ", "   ██║   ", "   ██║   ", "   ╚═╝   "],
    "A": [" █████╗ ", "██╔══██╗", "███████║", "██╔══██║", "██║  ██║", "╚═╝  ╚═╝"],
    "U": ["██╗   ██╗", "██║   ██║", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "],
    "D": ["██████╗ ", "██╔══██╗", "██║  ██║", "██║  ██║", "██████╔╝", "╚═════╝ "],
    "I": ["██╗", "██║", "██║", "██║", "██║", "╚═╝"],
}


def banner(sub):
    w, _ = term()
    rows = ["".join(LOGO[ch][i] for ch in "NETAUDIT") for i in range(6)]
    print()
    if w >= 70 and COLOR:
        for i, r in enumerate(rows):
            print("  " + grad(r, mix("acc", "cy", i / 6), mix("acc2", "pink", i / 6)))
    else:
        print("  " + grad("▌ N E T A U D I T ▐", bold=True))
    print("  " + c(f"v{VERSION}", "dim") + c("  ·  ", "mute") + c(sub, "fg") + c("  ·  ", "mute")
          + c("made by aning", "acc2") + (c("  ·  root", "warn") if IS_ROOT else ""))
    print()


# ─────────────────────────────────────────────── shell helpers ──
def run(cmd, timeout=6):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=ENV, errors="replace").stdout
    except Exception:
        return ""


def have(x):
    return shutil.which(x) is not None


def readf(p):
    try:
        with open(p) as f:
            return f.read().strip()
    except Exception:
        return ""


def mac_norm(m):
    try:
        return ":".join(f"{int(x, 16):02x}" for x in m.replace("-", ":").split(":"))
    except Exception:
        return m or ""


# ─────────────────────────────────────────────── collectors: host / links ──
def host_info():
    h = {"hostname": socket.gethostname(), "user": os.environ.get("SUDO_USER") or os.environ.get("USER") or "?",
         "root": IS_ROOT, "kernel": platform.release(), "arch": platform.machine(), "cpus": os.cpu_count(),
         "python": platform.python_version()}
    if IS_BSD:
        ver = readf("/etc/version")
        h["os"] = (f"pfSense {ver} · " if IS_PFSENSE and ver else "") + run(["uname", "-sr"]).strip()
        m = re.search(r"sec = (\d+)", run(["sysctl", "-n", "kern.boottime"]))
        h["uptime"] = time.time() - int(m.group(1)) if m else None
        h["model"] = run(["sysctl", "-n", "hw.model"]).strip()
    elif IS_MAC:
        h["os"] = f"{run(['sw_vers', '-productName']).strip()} {run(['sw_vers', '-productVersion']).strip()}"
        m = re.search(r"sec = (\d+)", run(["sysctl", "-n", "kern.boottime"]))
        h["uptime"] = time.time() - int(m.group(1)) if m else None
        h["model"] = run(["sysctl", "-n", "hw.model"]).strip()
    else:
        m = re.search(r'PRETTY_NAME="?([^"\n]+)', readf("/etc/os-release"))
        h["os"] = (m.group(1) if m else "Linux") + (" (WSL)" if IS_WSL else "")
        up = readf("/proc/uptime").split()
        h["uptime"] = float(up[0]) if up else None
        h["model"] = readf("/sys/devices/virtual/dmi/id/product_name")
    return h


def default_routes():
    routes = []
    if BSDISH:
        out = run(["route", "-n", "get", "default"])
        gw = re.search(r"gateway:\s*(\S+)", out)
        dev = re.search(r"interface:\s*(\S+)", out)
        if gw or dev:
            routes.append({"gateway": gw.group(1) if gw else None, "iface": dev.group(1) if dev else None, "metric": 0})
    else:
        out = run(["ip", "-4", "route", "show", "default"])
        if not out.strip():
            out = "\n".join(l for l in run(["ip", "-4", "route", "show", "table", "all"]).splitlines() if l.startswith("default"))
        for line in out.splitlines():
            gw = re.search(r"via (\S+)", line)
            dev = re.search(r"dev (\S+)", line)
            met = re.search(r"metric (\d+)", line)
            routes.append({"gateway": gw.group(1) if gw else None, "iface": dev.group(1) if dev else None,
                           "metric": int(met.group(1)) if met else 0})
        routes.sort(key=lambda r: r["metric"])
    return routes


def _hwports():
    ports = {}
    if IS_MAC:
        name = None
        for line in run(["networksetup", "-listallhardwareports"]).splitlines():
            if line.startswith("Hardware Port:"):
                name = line.split(":", 1)[1].strip()
            elif line.startswith("Device:") and name:
                ports[line.split(":", 1)[1].strip()] = name
    return ports


def iface_kind(name, hw):
    if name in hw:
        h = hw[name].lower()
        if "wi-fi" in h or "airport" in h:
            return "wifi"
        if "bridge" in h:
            return "bridge"
        return "ethernet"
    if re.match(r"(utun|tun|tap|wg|ppp|ipsec|tailscale|zt|nordlynx|proton|ovpn|enc)", name):
        return "vpn"
    if re.match(r"(docker|br-|virbr|veth|vmnet|bridge|vboxnet|cni|flannel|lxc|anpi|ap\d|awdl|llw|gif|stf|XHC|pflog|pfsync)", name):
        return "virtual"
    if name.startswith("lo"):
        return "loopback"
    if IS_LINUX and os.path.exists(f"/sys/class/net/{name}/wireless"):
        return "wifi"
    if name.startswith(("wl", "wlan")):
        return "wifi"
    if re.match(r"(en|eth|em|eno|ens|enp|igc|igb|ix|ixl|ixgbe|re|bge|vtnet|mlx|cxl|bxe|lagg|vmx)", name):
        return "ethernet"
    return "other"


def interfaces():
    ifs = {}
    if BSDISH:
        cur = None
        for line in run(["ifconfig", "-a"]).splitlines():
            m = re.match(r"^(\S+?):\s+flags=\w+<([^>]*)>.*mtu (\d+)", line)
            if m:
                cur = ifs[m.group(1)] = {"name": m.group(1), "flags": m.group(2).split(","), "mtu": int(m.group(3)),
                                         "mac": None, "ipv4": [], "ipv6": [], "media": None, "status": None, "speed": None}
                continue
            if not cur:
                continue
            l = line.strip()
            p = l.split()
            if l.startswith("ether "):
                cur["mac"] = p[1]
            elif l.startswith("inet "):
                prefix = 32
                if "netmask" in p:
                    nm = p[p.index("netmask") + 1]
                    prefix = bin(int(nm, 16)).count("1") if nm.startswith("0x") else ipaddress.IPv4Network("0.0.0.0/" + nm).prefixlen
                cur["ipv4"].append(f"{p[1]}/{prefix}")
            elif l.startswith("inet6 "):
                pl = p[p.index("prefixlen") + 1] if "prefixlen" in p else "64"
                cur["ipv6"].append(f"{p[1].split('%')[0]}/{pl}")
            elif l.startswith("media:"):
                cur["media"] = l[6:].strip()
                sm = re.search(r"(\d+)(G?)base", cur["media"], re.I)
                if sm:
                    cur["speed"] = int(sm.group(1)) * (1000 if sm.group(2) else 1)
            elif l.startswith("status:"):
                cur["status"] = l[7:].strip()
    else:
        try:
            data = json.loads(run(["ip", "-j", "addr"]) or "[]")
        except Exception:
            data = []
        for d in data:
            n = d.get("ifname")
            i = ifs[n] = {"name": n, "flags": d.get("flags", []), "mtu": d.get("mtu"), "mac": d.get("address"),
                          "ipv4": [], "ipv6": [], "media": None, "status": (d.get("operstate") or "").lower(), "speed": None}
            for a in d.get("addr_info", []):
                (i["ipv4"] if a.get("family") == "inet" else i["ipv6"]).append(f'{a.get("local")}/{a.get("prefixlen")}')
            sp = readf(f"/sys/class/net/{n}/speed")
            dp = readf(f"/sys/class/net/{n}/duplex")
            if sp.lstrip("-").isdigit() and int(sp) > 0:
                i["speed"] = int(sp)
                i["media"] = f"{sp} Mb/s {dp}-duplex" if dp else f"{sp} Mb/s"
    hw = _hwports()
    for n, i in ifs.items():
        i["kind"] = iface_kind(n, hw)
        i["hwport"] = hw.get(n)
        i["up"] = "UP" in i["flags"] or i["status"] in ("active", "up")
    return ifs


def counters():
    res = {}
    if BSDISH:
        ie = -7 if IS_BSD else -6  # FreeBSD has an extra Idrop column
        for line in run(["netstat", "-ibn"]).splitlines()[1:]:
            p = line.split()
            if len(p) >= 10 and p[2].startswith("<Link#") and p[0] not in res:
                try:
                    res[p[0]] = {"rx": int(p[-5]), "tx": int(p[-2]), "rx_err": int(p[ie]) if p[ie].isdigit() else 0,
                                 "tx_err": int(p[-3]) if p[-3].isdigit() else 0, "rx_pkts": int(p[ie - 1]), "tx_pkts": int(p[-4])}
                except ValueError:
                    pass
    else:
        base = "/sys/class/net"
        for n in os.listdir(base) if os.path.isdir(base) else []:
            st = lambda k: int(readf(f"{base}/{n}/statistics/{k}") or 0)
            res[n] = {"rx": st("rx_bytes"), "tx": st("tx_bytes"), "rx_err": st("rx_errors"), "tx_err": st("tx_errors"),
                      "rx_drop": st("rx_dropped"), "tx_drop": st("tx_dropped"), "rx_pkts": st("rx_packets"), "tx_pkts": st("tx_packets")}
    return res


def iface_bytes(name):
    if BSDISH:
        for line in run(["netstat", "-ibn", "-I", name]).splitlines()[1:]:
            p = line.split()
            if len(p) >= 10 and p[2].startswith("<Link#"):
                return int(p[-5]), int(p[-2])
        return None
    rx, tx = readf(f"/sys/class/net/{name}/statistics/rx_bytes"), readf(f"/sys/class/net/{name}/statistics/tx_bytes")
    return (int(rx), int(tx)) if rx and tx else None


def _chan(freq):
    f = int(freq)
    if 2412 <= f <= 2484:
        return 14 if f == 2484 else (f - 2407) // 5
    if 5000 <= f < 5900:
        return (f - 5000) // 5
    if f >= 5925:
        return (f - 5950) // 5
    return None


def wifi_info(ifname):
    w = {}
    if IS_MAC:
        ap = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
        out = run([ap, "-I"]) if os.path.exists(ap) else ""
        d = {}
        for line in out.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                d[k.strip()] = v.strip()
        if d:
            w = {"ssid": d.get("SSID") or None, "rssi": int(d["agrCtlRSSI"]) if d.get("agrCtlRSSI", "").lstrip("-").isdigit() else None,
                 "noise": int(d["agrCtlNoise"]) if d.get("agrCtlNoise", "").lstrip("-").isdigit() else None,
                 "tx_rate": float(d["lastTxRate"]) if d.get("lastTxRate") else None, "channel": d.get("channel"),
                 "security": d.get("link auth"), "bssid": d.get("BSSID") or None, "mcs": d.get("MCS")}
        else:
            out = run(["system_profiler", "SPAirPortDataType"], timeout=15)
            blk = out.split("Current Network Information:", 1)[1] if "Current Network Information:" in out else ""
            if blk:
                ssid = re.search(r"^\s+(.+):\s*$", blk, re.M)
                sn = re.search(r"Signal / Noise: (-?\d+) dBm / (-?\d+) dBm", blk)
                w = {"ssid": ssid.group(1).strip() if ssid else None,
                     "rssi": int(sn.group(1)) if sn else None, "noise": int(sn.group(2)) if sn else None,
                     "tx_rate": float(re.search(r"Transmit Rate: (\d+)", blk).group(1)) if re.search(r"Transmit Rate: (\d+)", blk) else None,
                     "channel": (re.search(r"Channel: (.+)", blk).group(1).strip() if re.search(r"Channel: (.+)", blk) else None),
                     "security": (re.search(r"Security: (.+)", blk).group(1).strip() if re.search(r"Security: (.+)", blk) else None)}
    elif have("iw"):
        out = run(["iw", "dev", ifname, "link"])
        if "Connected" in out:
            g = lambda rx: (re.search(rx, out).group(1) if re.search(rx, out) else None)
            fq = g(r"freq: (\d+)")
            w = {"ssid": g(r"SSID: (.+)"), "rssi": int(g(r"signal: (-?\d+)")) if g(r"signal: (-?\d+)") else None, "noise": None,
                 "tx_rate": float(g(r"tx bitrate: ([\d.]+)")) if g(r"tx bitrate: ([\d.]+)") else None,
                 "channel": f"{_chan(fq)} ({fq} MHz)" if fq else None, "bssid": g(r"Connected to (\S+)"), "security": None}
            if have("nmcli"):
                for line in run(["nmcli", "-t", "-f", "ACTIVE,SECURITY", "dev", "wifi", "list", "--rescan", "no"]).splitlines():
                    if line.startswith("yes:"):
                        w["security"] = line.split(":", 1)[1] or "open"
    return w


def dns_servers():
    servers = []
    if IS_MAC:
        for m in re.finditer(r"nameserver\[\d+\]\s*:\s*(\S+)", run(["scutil", "--dns"])):
            if m.group(1) not in servers:
                servers.append(m.group(1))
    else:
        for line in readf("/etc/resolv.conf").splitlines():
            p = line.split()
            if len(p) >= 2 and p[0] == "nameserver" and p[1] not in servers:
                servers.append(p[1])
        if servers and all(s.startswith("127.") for s in servers) and have("resolvectl"):
            real = re.findall(r"(?:DNS Servers?|Current DNS Server):\s*(.+)", run(["resolvectl", "status"]))
            for chunk in real:
                for s in chunk.split():
                    if s not in servers:
                        servers.append(s)
    return servers


def proxy_info():
    p = {k: os.environ[k] for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy") if os.environ.get(k)}
    if IS_MAC:
        out = run(["scutil", "--proxy"])
        for kind in ("HTTP", "HTTPS", "SOCKS"):
            if re.search(rf"{kind}Enable\s*:\s*1", out):
                h = re.search(rf"{kind}Proxy\s*:\s*(\S+)", out)
                port = re.search(rf"{kind}Port\s*:\s*(\d+)", out)
                p[f"system {kind.lower()}"] = f"{h.group(1) if h else '?'}:{port.group(1) if port else '?'}"
        if re.search(r"ProxyAutoConfigEnable\s*:\s*1", out):
            p["system pac"] = (re.search(r"ProxyAutoConfigURLString\s*:\s*(\S+)", out) or [None, "on"])[1]
    return p


def firewall_info():
    f = {}
    if IS_BSD:
        f["pf"] = "on" if IS_PFSENSE else ("on" if IS_ROOT and "Enabled" in run(["pfctl", "-s", "info"]) else "unknown")
        if IS_PFSENSE:
            f["platform"] = "pfSense"
        f["on"] = True if f["pf"] == "on" else None
        return f
    if IS_MAC:
        fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        st = run([fw, "--getglobalstate"])
        f["app firewall"] = "on" if "enabled" in st.lower() else ("off" if st else "unknown")
        sm = run([fw, "--getstealthmode"])
        f["stealth mode"] = "on" if "enabled" in sm.lower() or "is on" in sm.lower() else ("off" if sm else "unknown")
        f["on"] = f["app firewall"] == "on"
    else:
        state = "unknown"
        for svc in ("ufw", "firewalld", "nftables"):
            if have("systemctl") and run(["systemctl", "is-active", svc]).strip() == "active":
                f[svc] = "active"
                state = "on"
        if IS_ROOT:
            if have("nft"):
                n = len([l for l in run(["nft", "list", "ruleset"]).splitlines() if l.strip() and not l.strip().startswith(("table", "chain", "}", "type"))])
                f["nft rules"] = n
                if n:
                    state = "on"
            if have("iptables"):
                n = len([l for l in run(["iptables", "-S"]).splitlines() if l.startswith("-A")])
                f["iptables rules"] = n
                if n:
                    state = "on"
            if state == "unknown":
                state = "off"
        else:
            f["note"] = "run with sudo to read rules"
        f["on"] = state == "on" if state != "unknown" else None
        f["state"] = state
    return f


# ─────────────────────────────────────────────── probes ──
def ping(host, count=10, interval=0.2, timeout_ms=1000, size=None, df=False):
    if IS_BSD and not IS_ROOT and interval < 1:
        interval, count = 1, min(count, 8)
    cmd = ["ping", "-n", "-c", str(count), "-i", str(interval)]
    cmd += ["-W", str(timeout_ms)] if BSDISH else ["-W", str(max(1, timeout_ms // 1000))]
    if size:
        cmd += ["-s", str(size)]
    if df:
        cmd += ["-D"] if IS_MAC else ["-M", "do"]
    out = run(cmd + [host], timeout=count * interval + timeout_ms / 1000 + 4)
    times = [float(x) for x in re.findall(r"time[=<]([\d.]+)", out)]
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", out)
    sent, recv = (int(m.group(1)), int(m.group(2))) if m else (count, len(times))
    return stats(times, sent, recv)


def stats(times, sent=None, recv=None):
    sent = sent if sent is not None else len(times)
    recv = recv if recv is not None else len(times)
    r = {"sent": sent, "recv": recv, "loss": (1 - recv / sent) * 100 if sent else 100.0, "times": times}
    if times:
        r.update(min=min(times), max=max(times), avg=sum(times) / len(times),
                 jitter=(sum(abs(a - b) for a, b in zip(times, times[1:])) / (len(times) - 1)) if len(times) > 1 else 0.0,
                 med=sorted(times)[len(times) // 2])
    else:
        r.update(min=None, max=None, avg=None, jitter=None, med=None)
    return r


def tcp_ping(host, port, timeout=1.0):
    t = time.perf_counter()
    try:
        socket.create_connection((host, port), timeout).close()
        return "open", (time.perf_counter() - t) * 1000
    except ConnectionRefusedError:
        return "closed", (time.perf_counter() - t) * 1000
    except Exception:
        return "filtered", None


GW_PORTS = {21: "ftp", 22: "ssh", 23: "telnet", 53: "dns", 80: "http", 139: "netbios", 443: "https", 445: "smb",
            554: "rtsp", 1900: "upnp", 2000: "mikrotik-bw", 3389: "rdp", 5000: "upnp-http", 5900: "vnc", 7547: "tr-069",
            8000: "http-alt", 8080: "http-alt", 8291: "winbox", 8443: "https-alt", 8728: "routeros-api", 9100: "printer",
            10000: "webmin", 10443: "https-alt", 49152: "upnp-http"}
DEV_PORTS = {22: "ssh", 23: "telnet", 80: "http", 443: "https", 445: "smb", 554: "rtsp", 3389: "rdp", 5900: "vnc", 8080: "http-alt", 9100: "printer"}


def _cert_info(der):
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(pem)
            path = f.name
        try:
            d = ssl._ssl._test_decode_cert(path)
        finally:
            os.unlink(path)
        name = lambda seq: ", ".join(v for rdn in seq for k, v in rdn if k in ("commonName", "organizationName")) or "?"
        exp = ssl.cert_time_to_seconds(d["notAfter"]) if d.get("notAfter") else None
        return {"subject": name(d.get("subject", ())), "issuer": name(d.get("issuer", ())),
                "self_signed": d.get("subject") == d.get("issuer"), "expires": exp}
    except Exception:
        return {}


def grab(ip, port, timeout=1.5):
    """connect + fingerprint one service"""
    st, lat = tcp_ping(ip, port, timeout)
    if st != "open":
        return st, None
    info = {"rtt": lat}
    try:
        s = socket.create_connection((ip, port), timeout)
        s.settimeout(timeout)
        with s:
            if port in (443, 8443, 10443, 4443):
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with ctx.wrap_socket(s, server_hostname=ip) as t:
                    info["tls"] = t.version()
                    info.update(_cert_info(t.getpeercert(binary_form=True)))
                    t.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: {UA}\r\n\r\n".encode())
                    data = t.recv(2048).decode(errors="replace")
                    sv = re.search(r"^Server:\s*(.+)$", data, re.M | re.I)
                    if sv:
                        info["server"] = sv.group(1).strip()
            elif port in (80, 8080, 8000, 5000, 10000, 49152):
                s.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: {UA}\r\n\r\n".encode())
                data = s.recv(2048).decode(errors="replace")
                first = data.split("\r\n", 1)[0]
                info["status"] = first[9:].strip() if first.startswith("HTTP") else first[:40]
                sv = re.search(r"^Server:\s*(.+)$", data, re.M | re.I)
                loc = re.search(r"^Location:\s*(.+)$", data, re.M | re.I)
                if sv:
                    info["server"] = sv.group(1).strip()
                if loc:
                    info["redirect"] = loc.group(1).strip()
            elif port in (21, 22, 23, 25):
                data = s.recv(256).decode(errors="replace").strip()
                if data:
                    info["banner"] = re.sub(r"[^\x20-\x7e]", "", data.splitlines()[0])[:60]
    except Exception:
        pass
    return "open", info


def scan_ports(ip, ports, timeout=1.0, deep=True):
    res = {}
    with ThreadPoolExecutor(32) as ex:
        futs = {ex.submit(grab if deep else tcp_ping, ip, p, timeout): p for p in ports}
        for f, p in futs.items():
            try:
                st, info = f.result()
            except Exception:
                continue
            if st == "open":
                res[p] = info if isinstance(info, dict) else {"rtt": info}
    return res


def ssdp(timeout=2.0):
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n").encode()
    found = defaultdict(lambda: {"server": set(), "st": set(), "location": None})
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s.settimeout(0.25)
        for _ in range(2):
            s.sendto(msg, ("239.255.255.250", 1900))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = s.recvfrom(4096)
            except socket.timeout:
                continue
            txt = data.decode(errors="replace")
            d = found[addr[0]]
            for k, key in (("server", r"^SERVER:\s*(.+)$"), ("st", r"^ST:\s*(.+)$")):
                m = re.search(key, txt, re.M | re.I)
                if m:
                    d[k].add(m.group(1).strip())
            m = re.search(r"^LOCATION:\s*(.+)$", txt, re.M | re.I)
            if m:
                d["location"] = m.group(1).strip()
        s.close()
    except Exception:
        pass
    return {ip: {"server": sorted(v["server"]), "st": sorted(v["st"]), "location": v["location"],
                 "igd": any("InternetGatewayDevice" in x or "WANIPConnection" in x or "WANPPPConnection" in x for x in v["st"])}
            for ip, v in found.items()}


def path_mtu(host):
    if IS_BSD and not IS_ROOT:
        return None  # FreeBSD: large DF pings need root
    if ping(host, 1, 0.2, 800, size=1472, df=True)["recv"]:
        return 1500
    lo, hi = 548, 1472
    if not ping(host, 1, 0.2, 800, size=lo, df=True)["recv"]:
        return None
    while hi - lo > 4:
        mid = (lo + hi) // 2
        if ping(host, 1, 0.2, 800, size=mid, df=True)["recv"]:
            lo = mid
        else:
            hi = mid
    return lo + 28


def dns_query(server, name, qtype=1, timeout=2.0):
    tid = random.randint(0, 65535)
    q = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\0" + struct.pack(">HH", qtype, 1)
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        t = time.perf_counter()
        s.sendto(q, (server.split("%")[0], 53))
        while True:
            data, _ = s.recvfrom(4096)
            if data[:2] == q[:2]:
                break
        return {"ms": (time.perf_counter() - t) * 1000, "rcode": data[3] & 0xF, "answers": struct.unpack(">H", data[6:8])[0]}
    except Exception:
        return None
    finally:
        s.close()


def rnd(n=14):
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def dns_bench(servers, gateway, offline):
    targets = []
    for s in servers:
        targets.append((s, "system"))
    if gateway and gateway not in servers:
        targets.append((gateway, "gateway"))
    if not offline:
        for s, n in (("1.1.1.1", "cloudflare"), ("8.8.8.8", "google"), ("9.9.9.9", "quad9")):
            if s not in servers:
                targets.append((s, n))

    def one(t):
        srv, role = t
        r = {"server": srv, "role": role}
        a = dns_query(srv, "www.google.com")
        b = dns_query(srv, "www.google.com")
        cold = dns_query(srv, f"{rnd()}.com")
        r["first"] = a["ms"] if a else None
        r["cached"] = b["ms"] if b else None
        r["uncached"] = cold["ms"] if cold else None
        r["reachable"] = bool(a or b or cold)
        r["hijack"] = bool(cold and cold["rcode"] == 0 and cold["answers"] > 0)
        return r

    with ThreadPoolExecutor(8) as ex:
        return list(ex.map(one, targets))


def https_get(host, path, timeout=5, bind=None):
    conn = http.client.HTTPSConnection(host, timeout=timeout, source_address=(bind, 0) if bind else None)
    try:
        conn.request("GET", path, headers={"User-Agent": UA, "Accept": "application/json"})
        r = conn.getresponse()
        return r.status, r.read(200000).decode(errors="replace"), dict(r.getheaders())
    finally:
        conn.close()


def public_info(bind=None):
    try:
        st, body, _ = https_get("ipinfo.io", "/json", bind=bind)
        d = json.loads(body)
        if d.get("ip"):
            return {"ip": d.get("ip"), "org": d.get("org"), "city": d.get("city"), "region": d.get("region"),
                    "country": d.get("country"), "hostname": d.get("hostname")}
    except Exception:
        pass
    try:
        st, body, _ = https_get("api.ipify.org", "/?format=json", bind=bind)
        return {"ip": json.loads(body).get("ip")}
    except Exception:
        return {}


def traceroute(target="1.1.1.1", hops=8):
    if not have("traceroute"):
        return []
    out = run(["traceroute", "-n", "-q", "1", "-w", "1", "-m", str(hops), target], timeout=hops * 2 + 4)
    res = []
    for line in out.splitlines():
        m = re.match(r"^\s*(\d+)\s+(\S+)(?:\s+([\d.]+) ms)?", line)
        if m:
            res.append({"hop": int(m.group(1)), "ip": None if m.group(2) == "*" else m.group(2),
                        "ms": float(m.group(3)) if m.group(3) else None})
    return res


def ip_class(ip):
    try:
        a = ipaddress.ip_address(ip)
    except Exception:
        return "?"
    if a in ipaddress.ip_network("100.64.0.0/10"):
        return "cgnat"
    if a.is_private:
        return "private"
    return "public"


# ─────────────────────────────────────────────── LAN devices ──
_OUI = None
OUI_BUILTIN = {"D8B370": "Ubiquiti", "245A4C": "Ubiquiti", "F09FC2": "Ubiquiti", "788A20": "Ubiquiti", "74ACB9": "Ubiquiti",
               "FCECDA": "Ubiquiti", "B827EB": "Raspberry Pi", "DCA632": "Raspberry Pi", "E45F01": "Raspberry Pi",
               "2CCF67": "Raspberry Pi", "D83ADD": "Raspberry Pi", "001B21": "Intel", "3C7C3F": "ASUSTek", "F4F26D": "TP-Link",
               "50C7BF": "TP-Link", "B0BE76": "TP-Link", "0050F2": "Microsoft", "000C29": "VMware", "005056": "VMware",
               "080027": "VirtualBox", "001132": "Synology", "90090F": "Fortinet", "000B86": "Aruba", "00E04C": "Realtek",
               "4C5E0C": "MikroTik", "6C3B6B": "MikroTik", "E48D8C": "MikroTik", "001A2B": "Ayecom", "A4C3F0": "Intel",
               "F0B479": "Apple", "3C0754": "Apple", "A45E60": "Apple", "ACBC32": "Apple", "8C8590": "Apple", "001E52": "Apple",
               "00155D": "Hyper-V", "525400": "QEMU/KVM", "70B3D5": "IEEE reg", "000D3A": "Microsoft Azure",
               "00A0C9": "Intel", "18E829": "Ubiquiti", "68D79A": "Ubiquiti", "E063DA": "Ubiquiti", "802AA8": "Ubiquiti",
               "001DAA": "DrayTek", "00505A": "Netgate/pfSense?", "000DB9": "PC Engines", "001CC0": "Intel", "60A44C": "ASUSTek",
               "C83A35": "Tenda", "2C3AFD": "AVM", "38D547": "ASUSTek", "E0D55E": "Gigabyte", "B42E99": "Gigabyte"}


def oui(mac):
    global _OUI
    if not mac:
        return ""
    m = mac_norm(mac)
    try:
        if int(m[:2], 16) & 2:
            return "private MAC (randomized)"
    except ValueError:
        return ""
    if _OUI is None:
        _OUI = {}
        for path in ("/usr/local/share/nmap/nmap-mac-prefixes", "/opt/homebrew/share/nmap/nmap-mac-prefixes",
                     "/usr/share/nmap/nmap-mac-prefixes"):
            if os.path.exists(path):
                for line in readf(path).splitlines():
                    if line and line[0] != "#":
                        k, _, v = line.partition(" ")
                        _OUI[k.strip().upper()] = v.strip()
                break
        if not _OUI and os.path.exists("/usr/share/ieee-data/oui.txt"):
            for m2 in re.finditer(r"^([0-9A-F]{6})\s+\(base 16\)\s+(.+)$", readf("/usr/share/ieee-data/oui.txt"), re.M):
                _OUI[m2.group(1)] = m2.group(2).strip()
        for k, v in OUI_BUILTIN.items():
            _OUI.setdefault(k, v)
    return _OUI.get(m.replace(":", "")[:6].upper(), "")


def arp_table():
    res = {}
    if BSDISH:
        for m in re.finditer(r"\((\S+)\) at (\S+) on (\S+)", run(["arp", "-an"])):
            ip, mac, dev = m.groups()
            if "incomplete" in mac:
                continue
            res[ip] = {"mac": mac_norm(mac), "iface": dev}
    else:
        for line in run(["ip", "neigh"]).splitlines():
            m = re.match(r"^(\S+) dev (\S+) lladdr (\S+)\s*(\S*)", line)
            if m and "FAILED" not in line and "INCOMPLETE" not in line and ":" not in m.group(1):
                res[m.group(1)] = {"mac": mac_norm(m.group(3)), "iface": m.group(2), "state": m.group(4)}
    out = {}
    for ip, d in res.items():
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.is_multicast or ip.endswith(".255") or d["mac"] in ("ff:ff:ff:ff:ff:ff",) or d["mac"].startswith("01:00:5e"):
            continue
        out[ip] = d
    return out


def ping1(ip, timeout_ms=800):
    cmd = ["ping", "-n", "-c", "1"] + (["-W", str(timeout_ms)] if BSDISH else ["-W", "1"]) + [ip]
    m = re.search(r"time[=<]([\d.]+)", run(cmd, timeout=3))
    return float(m.group(1)) if m else None


def local_net(ifs, iface):
    i = ifs.get(iface) or {}
    for a in i.get("ipv4", []):
        try:
            n = ipaddress.ip_interface(a)
            return n.ip, n.network
        except ValueError:
            pass
    return None, None


def discover(ifs, iface, gateway, sweep=True, ports=True, progress=None):
    my_ip, net = local_net(ifs, iface)
    rtts = {}
    if sweep and net and net.prefixlen < 31:
        if net.num_addresses > 1024:  # big subnet: sweep the /22 around us
            net = ipaddress.ip_network(f"{my_ip}/22", strict=False)
        hosts = [str(h) for h in net.hosts() if h != my_ip]
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for h in hosts:
                try:
                    s.sendto(b"", (h, 9))
                except OSError:
                    pass
            s.close()
        except OSError:
            pass
        done = [0]

        def one(h):
            r = ping1(h)
            done[0] += 1
            if progress:
                progress(done[0], len(hosts))
            if r is not None:
                rtts[h] = r

        with ThreadPoolExecutor(96) as ex:
            list(ex.map(one, hosts))
        time.sleep(0.4)
    arp = arp_table()
    devs = {}
    for ip, d in arp.items():
        try:
            if net and ipaddress.ip_address(ip) not in net:
                continue
        except ValueError:
            continue
        devs[ip] = {"ip": ip, "mac": d["mac"], "vendor": oui(d["mac"]), "rtt": rtts.get(ip), "name": None, "ports": {}}
    for ip, r in rtts.items():
        devs.setdefault(ip, {"ip": ip, "mac": None, "vendor": "", "rtt": r, "name": None, "ports": {}})
    if my_ip:
        me = str(my_ip)
        mymac = (ifs.get(iface) or {}).get("mac")
        devs[me] = {"ip": me, "mac": mac_norm(mymac) if mymac else None, "vendor": oui(mymac) if mymac else "", "rtt": 0.0,
                    "name": socket.gethostname(), "ports": {}, "self": True}
    if gateway in devs:
        devs[gateway]["gateway"] = True
    ex = ThreadPoolExecutor(32)
    futs = {ex.submit(lambda ip: socket.gethostbyaddr(ip)[0], ip): ip for ip in devs if not devs[ip].get("name")}
    done, _ = wait(futs, timeout=4)
    for f in done:
        try:
            devs[futs[f]]["name"] = f.result()
        except Exception:
            pass
    if ports:
        pf = {}
        for ip in devs:
            if not devs[ip].get("self"):
                for p in DEV_PORTS:
                    pf[ex.submit(tcp_ping, ip, p, 0.7)] = (ip, p)
        done, _ = wait(pf, timeout=12)
        for f in done:
            try:
                st, lat = f.result()
                if st == "open":
                    ip, p = pf[f]
                    devs[ip]["ports"][p] = DEV_PORTS[p]
            except Exception:
                pass
    ex.shutdown(wait=False)
    return sorted(devs.values(), key=lambda d: tuple(int(x) for x in d["ip"].split(".")))


# ─────────────────────────────────────────────── host sockets ──
def host_sockets():
    listen, est = [], []
    if IS_MAC:
        for kind, lst in (("LISTEN", listen), ("ESTABLISHED", est)):
            for line in run(["lsof", "+c", "0", "-nP", "-iTCP", f"-sTCP:{kind}"], timeout=10).splitlines()[1:]:
                p = line.split()
                if len(p) < 9:
                    continue
                st_ = p[-1].startswith("(")
                name = p[-2] if st_ else p[-1]
                tail = 9 if st_ else 8
                cmd = re.sub(r"\\x([0-9a-f]{2})", lambda m: chr(int(m.group(1), 16)), " ".join(p[: len(p) - tail]) or p[0])
                pid = p[len(p) - tail]
                if kind == "LISTEN":
                    lst.append({"proc": cmd, "pid": pid, "addr": name})
                else:
                    loc, _, rem = name.partition("->")
                    lst.append({"proc": cmd, "pid": pid, "local": loc, "remote": rem})
    elif IS_BSD and have("sockstat"):
        for line in run(["sockstat", "-4", "-6", "-l", "-P", "tcp"]).splitlines()[1:]:
            p = line.split()
            if len(p) >= 7:
                listen.append({"proc": p[1], "pid": p[2], "addr": p[5]})
        for line in run(["sockstat", "-4", "-6", "-c", "-P", "tcp"]).splitlines()[1:]:
            p = line.split()
            if len(p) >= 7 and p[6] not in ("*:*",):
                est.append({"proc": p[1], "pid": p[2], "local": p[5], "remote": p[6]})
    elif have("ss"):
        for line in run(["ss", "-H", "-ltnp"]).splitlines():
            p = line.split()
            if len(p) >= 4:
                m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
                listen.append({"proc": m.group(1) if m else "?", "pid": m.group(2) if m else "", "addr": p[3]})
        for line in run(["ss", "-H", "-tnp", "state", "established"]).splitlines():
            p = line.split()
            if len(p) >= 4:
                m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
                est.append({"proc": m.group(1) if m else "?", "pid": m.group(2) if m else "", "local": p[2], "remote": p[3]})
    seen, uniq = set(), []
    for l in listen:
        k = (l["proc"], l["addr"])
        if k not in seen:
            seen.add(k)
            uniq.append(l)
    return uniq, est


def split_hostport(s):
    s = s.strip()
    if s.startswith("["):
        h, _, p = s[1:].partition("]:")
        return h, p
    h, _, p = s.rpartition(":")
    return h, p


def exposed(addr):
    h, _ = split_hostport(addr)
    h = h.split("%")[0]
    if h in ("*", "0.0.0.0", "::", ""):
        return True
    try:
        return not ipaddress.ip_address(h).is_loopback
    except ValueError:
        return True


# ─────────────────────────────────────────────── audit ──
class Steps:
    """parallel task runner with a live boot-screen"""
    SPIN = "⣾⣽⣻⢿⡿⣟⣯⣷"

    def __init__(self):
        self.tasks = []
        self.ex = ThreadPoolExecutor(12)

    def add(self, key, label, fn, *a):
        t = {"key": key, "label": label, "fut": self.ex.submit(fn, *a), "t0": time.time(), "t1": None, "note": ""}
        self.tasks.append(t)
        return t

    def wait(self):
        n = len(self.tasks)
        frame = 0
        if TTY:
            sys.stdout.write("\x1b[?25l")
        try:
            while True:
                alldone = all(t["fut"].done() for t in self.tasks)
                if TTY:
                    lines = []
                    for t in self.tasks:
                        if t["fut"].done():
                            if t["t1"] is None:
                                t["t1"] = time.time()
                            ok = t["fut"].exception() is None
                            tag = c("[  OK  ]", "good") if ok else c("[ FAIL ]", "bad")
                            el = c(f'{t["t1"] - t["t0"]:5.1f}s', "mute")
                        else:
                            sp = self.SPIN[(frame + len(t["label"])) % len(self.SPIN)]
                            tag = c("[  ", "mute") + c(sp, "acc") + c("   ]", "mute")
                            el = c(f'{time.time() - t["t0"]:5.1f}s', "dim")
                        lines.append(f"  {tag} {pad(c(t['label'], 'fg'), 46)} {el} {c(t['note'], 'dim')}\x1b[K")
                    sys.stdout.write("\n".join(lines) + "\n")
                    if not alldone:
                        sys.stdout.write(f"\x1b[{n}A")
                    sys.stdout.flush()
                if alldone:
                    break
                frame += 1
                time.sleep(0.08)
        finally:
            if TTY:
                sys.stdout.write("\x1b[?25h")
        res = {}
        for t in self.tasks:
            try:
                res[t["key"]] = t["fut"].result()
            except Exception as e:
                res[t["key"]] = None
                res.setdefault("_errors", {})[t["key"]] = str(e)
        self.ex.shutdown(wait=False)
        return res


def collect(args):
    ifs = interfaces()
    routes = default_routes()
    r0 = routes[0] if routes else {}
    gw, gif = r0.get("gateway"), r0.get("iface")
    if args.iface:
        gif = args.iface
        gw = next((r["gateway"] for r in routes if r["iface"] == gif), gw)
    st = Steps()
    st.add("host", "host fingerprint", host_info)
    st.add("counters", "interface counters", counters)
    if gif and (ifs.get(gif) or {}).get("kind") == "wifi":
        st.add("wifi", f"wi-fi radio on {gif}", wifi_info, gif)
    st.add("dnsservers", "resolver config", dns_servers)
    st.add("firewall", "host firewall", firewall_info)
    st.add("proxy", "proxy settings", proxy_info)
    st.add("sockets", "listening ports + live connections", host_sockets)
    if gw:
        st.add("gw_ping", f"gateway latency  ({gw}, 30 pings)", ping, gw, 30, 0.2)
        st.add("gw_ports", f"gateway services ({len(GW_PORTS)} ports)", scan_ports, gw, list(GW_PORTS), 1.2)
        st.add("gw_mtu", "path MTU to gateway", path_mtu, gw)
    st.add("ssdp", "UPnP / SSDP discovery", ssdp, 2.5)
    st.add("dns", "DNS resolver bench + hijack check", dns_bench, dns_servers(), gw, args.offline)
    if not args.offline:
        st.add("public", "public IP + ISP", public_info, args.bind)
        st.add("inet_ping", "internet latency (1.1.1.1)", ping, "1.1.1.1", 20, 0.2)
        st.add("trace", "ISP path (traceroute, 8 hops)", traceroute, "1.1.1.1", 8)
    if not args.quick:
        dt = None

        def prog(d, n):
            if dt:
                dt["note"] = f"{d}/{n}"

        dt = st.add("devices", "LAN device discovery + port check", discover, ifs, gif, gw, True, True, prog)
    else:
        st.add("devices", "LAN devices (ARP cache only)", discover, ifs, gif, gw, False, False)
    res = st.wait()
    res.update(ifs=ifs, routes=routes, gateway=gw, gw_iface=gif)
    gwdev = next((d for d in (res.get("devices") or []) if d["ip"] == gw), None)
    res["gw_mac"] = gwdev["mac"] if gwdev else None
    res["gw_vendor"] = gwdev["vendor"] if gwdev else ""
    res["gw_name"] = gwdev["name"] if gwdev else None
    return res


def findings(R, args):
    F = []
    add = lambda sev, title, detail="": F.append({"sev": sev, "title": title, "detail": detail})
    gw = R.get("gateway")
    wsl_nat = IS_WSL and gw and ip_class(gw) == "private" and ipaddress.ip_address(gw) in ipaddress.ip_network("172.16.0.0/12")
    if wsl_nat:
        add("info", "WSL2 NAT mode: the 'gateway' is the Windows host, not your router",
            "LAN results show the virtual switch; set networkingMode=mirrored in %UserProfile%\\.wslconfig to see the real network. Speed tests still measure the real line.")
    if not gw:
        add("high", "no default gateway", "this host has no default route: no internet path")
    gp = R.get("gw_ping") or {}
    if gw and gp and not wsl_nat:
        if gp.get("recv", 0) == 0:
            add("med", "gateway does not answer ping", "ICMP blocked or gateway unreachable")
        else:
            if gp["loss"] >= 5:
                add("high", f"packet loss to gateway {gp['loss']:.0f}%", "loss on the LAN hop: check Wi-Fi signal / cable / switch port")
            elif gp["loss"] > 0:
                add("med", f"packet loss to gateway {gp['loss']:.1f}%", "some loss on the LAN hop")
            if gp["avg"] and gp["avg"] > 20:
                add("med", f"slow LAN hop: {gp['avg']:.1f} ms avg to gateway", "a wired LAN hop is usually < 1 ms, good Wi-Fi < 5 ms")
            if gp.get("jitter") and gp["jitter"] > 10:
                add("low", f"jitter to gateway {gp['jitter']:.1f} ms", "unstable link: calls / games will stutter")
    ports = R.get("gw_ports") or {}
    for p, sev, why in ((23, "high", "telnet sends the admin password in clear text"), (21, "med", "ftp is clear text"),
                        (7547, "med", "TR-069 (ISP remote management) answers on the LAN side"),
                        (445, "low", "SMB on the gateway"), (3389, "med", "RDP on the gateway"), (5900, "med", "VNC on the gateway"),
                        (8291, "low", "MikroTik Winbox open on LAN"), (10000, "low", "Webmin open on LAN")):
        if p in ports:
            add(sev, f"gateway port {p}/{GW_PORTS.get(p)} open", why)
    if 80 in ports and 443 not in ports and 8443 not in ports:
        add("med", "gateway admin only over plain HTTP", "router login travels unencrypted on the LAN")
    for p in (443, 8443, 10443):
        i = ports.get(p) or {}
        if i.get("expires") and i["expires"] < time.time():
            add("low", f"gateway TLS cert on {p} expired", i.get("subject", ""))
        if i.get("tls") in ("TLSv1", "TLSv1.1"):
            add("med", f"gateway {p} speaks {i['tls']}", "old TLS on the admin UI")
    ss = R.get("ssdp") or {}
    if gw in ss:
        add("med" if ss[gw]["igd"] else "low", "UPnP enabled on the gateway" + (" (IGD: apps can open ports)" if ss[gw]["igd"] else ""),
            "any LAN device can ask the router to open inbound ports; disable UPnP if you don't need it")
    elif ss:
        add("info", f"{len(ss)} UPnP device(s) on the LAN", ", ".join(list(ss)[:5]))
    mtu = R.get("gw_mtu")
    if mtu and mtu < 1500:
        add("info", f"path MTU to gateway is {mtu}", "below 1500: PPPoE / VPN / tunnel in the path")
    for d in R.get("dns") or []:
        if d["hijack"]:
            add("med", f"DNS {d['server']} rewrites NXDOMAIN", "non-existent domains resolve: ISP/router DNS hijacking")
        if d["role"] == "system" and not d["reachable"]:
            add("high", f"configured DNS {d['server']} not answering", "name resolution will fail or fall back slowly")
    sysd = [d for d in (R.get("dns") or []) if d["role"] == "system" and d.get("uncached")]
    pub = [d for d in (R.get("dns") or []) if d["role"] not in ("system", "gateway") and d.get("uncached")]
    if sysd and pub:
        best = min(pub, key=lambda d: d["uncached"])
        mine = min(sysd, key=lambda d: d["uncached"])
        if mine["uncached"] > best["uncached"] * 2 and mine["uncached"] - best["uncached"] > 30:
            add("low", f"your DNS is slow ({mine['uncached']:.0f} ms vs {best['server']} {best['uncached']:.0f} ms)",
                f"switching resolver to {best['server']} would speed up every new connection")
    fw = R.get("firewall") or {}
    if fw.get("on") is False:
        add("med", "host firewall is off", "turn on the OS firewall (macOS: System Settings › Network › Firewall; Linux: ufw enable)")
    listen, est = R.get("sockets") or ([], [])
    exp = [l for l in listen if exposed(l["addr"])]
    if exp:
        add("low", f"{len(exp)} service(s) listening on all interfaces",
            ", ".join(sorted({f"{l['proc']}:{split_hostport(l['addr'])[1]}" for l in exp}))[:140])
    w = R.get("wifi") or {}
    sec = (w.get("security") or "").lower()
    if w:
        if sec in ("open", "none", "--") or "wep" in sec:
            add("high", f"Wi-Fi security is {sec or 'open'}", "anyone nearby can join / sniff")
        elif "wpa3" not in sec and sec:
            add("info", f"Wi-Fi uses {sec}", "WPA3 is stronger if all devices support it")
        if w.get("rssi") is not None and w["rssi"] < -72:
            add("med", f"weak Wi-Fi signal {w['rssi']} dBm", "move closer / add an AP: weak signal caps speed")
        elif w.get("rssi") is not None and w["rssi"] < -65:
            add("low", f"fair Wi-Fi signal {w['rssi']} dBm", "")
    cnt = (R.get("counters") or {}).get(R.get("gw_iface") or "", {})
    if cnt.get("rx_err", 0) + cnt.get("tx_err", 0) > 0:
        add("low", f"interface errors on {R.get('gw_iface')}: rx {cnt.get('rx_err', 0)} / tx {cnt.get('tx_err', 0)}",
            "bad cable, duplex mismatch or radio trouble")
    gi = (R.get("ifs") or {}).get(R.get("gw_iface") or "", {})
    link = None if wsl_nat else (gi.get("speed") or (w.get("tx_rate") if w else None))
    if args.plan and link and link < args.plan:
        add("high", f"this host's link ({link:.0f} Mbps) is slower than the {args.plan} Mbps plan",
            "speed tests from this machine can never reach the plan: test from a wired 1G+ host")
    if gi.get("media") and "half-duplex" in gi["media"]:
        add("high", "link negotiated half-duplex", gi["media"])
    tr = R.get("trace") or []
    hops = [h for h in tr if h["ip"]]
    if any(ip_class(h["ip"]) == "cgnat" for h in hops):
        add("info", "ISP uses CGNAT (100.64/10 in the path)", "no inbound port-forwarding possible on this line")
    priv = [h for h in hops[1:4] if ip_class(h["ip"]) == "private"]
    if len(hops) > 1 and priv:
        add("info", f"double NAT: private hop {priv[0]['ip']} after the gateway", "ISP modem/router in router mode behind your gateway")
    ip_ = R.get("inet_ping") or {}
    if ip_.get("recv") and ip_["loss"] >= 2:
        add("med", f"packet loss to internet {ip_['loss']:.0f}%", "loss beyond the gateway: ISP side")
    devs = R.get("devices") or []
    for d in devs:
        if 23 in d.get("ports", {}) and not d.get("gateway"):
            add("high", f"telnet open on {d['ip']}", d.get("name") or d.get("vendor") or "")
    rdp = [d["ip"] for d in devs if 3389 in d.get("ports", {})]
    vnc = [d["ip"] for d in devs if 5900 in d.get("ports", {})]
    if rdp:
        add("low", f"RDP open on {len(rdp)} device(s)", ", ".join(rdp[:6]))
    if vnc:
        add("low", f"VNC open on {len(vnc)} device(s)", ", ".join(vnc[:6]))
    if R.get("proxy"):
        add("info", "proxy configured", ", ".join(f"{k}={v}" for k, v in R["proxy"].items())[:120])
    vpn = [i for i in (R.get("ifs") or {}).values() if i["kind"] == "vpn" and i["ipv4"]]
    if vpn:
        add("info", "VPN tunnel up: " + ", ".join(i["name"] for i in vpn), "results may reflect the VPN path")
    if IS_PFSENSE and not IS_ROOT and os.access("/cf/conf/config.xml", os.R_OK):
        add("high", "pfSense config.xml is readable by non-root users",
            "/cf/conf/config.xml holds password hashes, VPN keys and cert private keys: chmod 600 it (re-check after upgrades)")
    if not F or all(f["sev"] in ("info", "good") for f in F):
        add("good", "no real problems found", "")
    F.sort(key=lambda f: SEV_ORDER[f["sev"]])
    return F


def score(F):
    s = 100 - sum({"high": 20, "med": 9, "low": 3}.get(f["sev"], 0) for f in F)
    s = max(0, s)
    g = "A+" if s >= 97 else "A" if s >= 90 else "B" if s >= 80 else "C" if s >= 65 else "D" if s >= 50 else "F"
    return s, g


def topo(nodes, edges, W):
    gap = 10
    bw = max(16, min(24, (W - 2 - 2 * gap) // 3))
    L = ["  "] * 5
    for i, (title, l1, l2, col) in enumerate(nodes):
        L[0] += c("╭" + "─" * (bw - 2) + "╮", "mute")
        L[1] += c("│", "mute") + pad(" " + c(title, col, True), bw - 2) + c("│", "mute")
        L[2] += c("│", "mute") + pad(" " + c(l1, "fg"), bw - 2) + c("│", "mute")
        L[3] += c("│", "mute") + pad(" " + c(l2, "dim"), bw - 2) + c("│", "mute")
        L[4] += c("╰" + "─" * (bw - 2) + "╯", "mute")
        if i < len(edges):
            top, label, rgb = edges[i]
            L[0] += center(c(top, rgb, True), gap)
            L[1] += fg(rgb) + "━" * (gap - 1) + "▶" + RST
            L[2] += center(c(label, "dim"), gap)
            L[3] += " " * gap
            L[4] += " " * gap
    return L


def devices_panel(R, args, W):
    devs = R.get("devices") or []
    if devs:
        rows = []
        for d in devs:
            pt = ",".join(str(p) for p in sorted(d.get("ports", {})))
            if d.get("gateway"):
                ipc, nm = c("◈ " + d["ip"], "cy", True), c("gateway", "cy", True) + (c(" " + d["name"].split(".")[0], "dim") if d.get("name") else "")
            elif d.get("self"):
                ipc, nm = c("▣ " + d["ip"], "acc", True), c("this host", "acc", True)
            else:
                ipc, nm = c("  " + d["ip"], "fg"), c((d.get("name") or "").split(".")[0], "fg")
            rows.append([ipc, c(d.get("mac") or "—", "dim"), c(d.get("vendor") or "", "acc2" if d.get("vendor") else "mute"), nm,
                         c(ms(d.get("rtt")), lat_rgb(d.get("rtt"), 5, 50)) if d.get("rtt") is not None else c("—", "mute"),
                         c(pt, "warn" if any(p in d.get("ports", {}) for p in (23, 3389, 5900, 445)) else "dim")])
        body = table([("IP", 17, "l"), ("MAC", 17, "l"), ("VENDOR", None, "l"), ("NAME", None, "l"), ("RTT", 8, "r"), ("PORTS", 13, "l")], rows, W - 4)
        rnd_ = sum(1 for d in devs if "random" in (d.get("vendor") or ""))
        body.append(c(f"{len(devs)} devices" + (f" · {rnd_} with private/random MACs (phones)" if rnd_ else "")
                      + ("" if not args.quick else " · ARP cache only (no --quick for a full sweep)"), "dim"))
        return panel("LAN DEVICES", body, W, accent="acc2", sub=str(local_net(R.get("ifs") or {}, R.get("gw_iface"))[1] or ""))
    return []



def render_audit(R, args):
    W = min(term()[0], 112)
    out = []
    P = lambda *a, **k: out.extend(panel(*a, width=W, **k)) or out.append("")
    h = R.get("host") or {}
    gw = R.get("gateway")
    gif = R.get("gw_iface")
    ifs = R.get("ifs") or {}
    gi = ifs.get(gif) or {}
    w = R.get("wifi") or {}
    pubi = R.get("public") or {}
    gp = R.get("gw_ping") or {}
    ip_ = R.get("inet_ping") or {}
    F = findings(R, args)
    sc, grade = score(F)
    R["findings"], R["score"], R["grade"] = F, sc, grade

    myip = (gi.get("ipv4") or ["?"])[0].split("/")[0]
    link = f"{gi['speed']}M {gi['kind']}" if gi.get("speed") else (f"wifi {w['tx_rate']:.0f}M" if w.get("tx_rate") else gi.get("kind", "?"))
    isp = (pubi.get("org") or "").split(" ", 1)
    nodes = [("▣ THIS HOST", myip, f"{gif or '?'} · {h.get('hostname', '')}", "acc"),
             ("◈ GATEWAY", gw or "none", (R.get("gw_vendor") or R.get("gw_name") or "")[:22], "cy"),
             ("◎ INTERNET", pubi.get("ip") or ("offline" if args.offline else "?"), (isp[1] if len(isp) > 1 else isp[0])[:22], "acc2")]
    edges = [(ms(gp.get("avg")), link, lat_rgb(gp.get("avg"), 3, 20)), (ms(ip_.get("avg")), "1.1.1.1", lat_rgb(ip_.get("avg"), 25, 80))]
    out.extend(topo(nodes, edges, W))
    out.append("")

    # score strip
    gk = "good" if sc >= 90 else "warn" if sc >= 65 else "bad"
    counts = defaultdict(int)
    for f in F:
        counts[f["sev"]] += 1
    strip = (c(" AUDIT SCORE ", "dim") + c(f"{sc:3d}", gk, True) + c("/100 ", "dim") + c(f" grade {grade} ", gk, True) + " "
             + bar(sc / 100, 24, "bad" if sc < 65 else "warn", "good") + "   "
             + "  ".join(f"{chip(s)} {counts[s]}" for s in ("high", "med", "low", "info") if counts[s]))
    out.append("  " + strip)
    out.append("")

    # host
    body = [kv("hostname", c(h.get("hostname"), "fg", True) + c(f"  ({h.get('user')}{' · root' if h.get('root') else ''})", "dim")),
            kv("system", f"{h.get('os')} · {h.get('arch')} · kernel {h.get('kernel')}" + (f" · {h['model']}" if h.get("model") else "")),
            kv("uptime", hdur(h["uptime"]) if h.get("uptime") else "?") + c(f"   cpus {h.get('cpus')}   python {h.get('python')}", "dim")]
    fw = R.get("firewall") or {}
    fwtxt = "  ".join(f"{k} {c(v, 'good' if v in ('on', 'active') else 'warn' if v == 'off' else 'fg')}"
                      for k, v in fw.items() if k not in ("on", "state"))
    body.append(kv("firewall", fwtxt or "?"))
    if R.get("proxy"):
        body.append(kv("proxy", ", ".join(f"{k}={v}" for k, v in R["proxy"].items())))
    P("HOST", body)

    # interfaces
    cnt = R.get("counters") or {}
    rows = []
    for n, i in sorted(ifs.items(), key=lambda kv_: (kv_[0] != gif, kv_[0])):
        if i["kind"] in ("loopback", "virtual") and not (i["ipv4"] and i["kind"] == "virtual" and not n.startswith(("anpi", "ap", "awdl", "llw"))):
            if n != gif:
                continue
        if not i["ipv4"] and n != gif:
            continue
        k = cnt.get(n, {})
        state = c("● up", "good") if i["up"] and (i.get("status") in (None, "active", "up", "unknown")) else c("○ down", "bad")
        sp = f"{i['speed']} Mb/s" if i.get("speed") else (f"{w['tx_rate']:.0f} Mb/s phy" if n == gif and w.get("tx_rate") else "")
        rows.append([c(("▸ " if n == gif else "  ") + n, "acc" if n == gif else "fg", n == gif), c(i["kind"], "cy"), state,
                     ", ".join(a for a in i["ipv4"]) or c("—", "mute"), sp, str(i.get("mtu") or ""),
                     c(f"↓{hbytes(k.get('rx', 0))} ↑{hbytes(k.get('tx', 0))}", "dim"),
                     c(f"{k.get('rx_err', 0) + k.get('tx_err', 0)}", "bad" if k.get("rx_err", 0) + k.get("tx_err", 0) else "dim")])
    body = table([("IFACE", 11, "l"), ("TYPE", 8, "l"), ("STATE", 6, "l"), ("IPv4", None, "l"), ("LINK", 12, "l"),
                  ("MTU", 5, "r"), ("TRAFFIC", 20, "l"), ("ERR", 3, "r")], rows, W - 4)
    if gi.get("ipv6"):
        glob = [a for a in gi["ipv6"] if not a.startswith("fe80")]
        body.append(kv("ipv6", ", ".join(glob[:3]) if glob else c("link-local only (no IPv6 internet)", "dim")))
    if gi.get("mac"):
        body.append(kv("mac", f"{gi['mac']}  {c(oui(gi['mac']), 'dim')}") + (c(f"   media {gi['media']}", "dim") if gi.get("media") else ""))
    routes = R.get("routes") or []
    if len(routes) > 1:
        body.append(kv("default rts", "  ".join(f"{r['gateway']} via {r['iface']} (metric {r['metric']})" for r in routes)))
    P("INTERFACES", body)

    # wifi
    if w:
        snr = (w["rssi"] - w["noise"]) if w.get("rssi") is not None and w.get("noise") is not None else None
        sig = w.get("rssi")
        sigf = 0 if sig is None else max(0, min(1, (sig + 90) / 50))
        body = [kv("ssid", c(w.get("ssid") or "?", "fg", True) + c(f"   bssid {w.get('bssid') or '—'}", "dim")),
                kv("signal", (f"{sig} dBm  " if sig is not None else "?  ") + bar(sigf, 20, "bad", "good")
                   + (c(f"   snr {snr} dB", "dim") if snr is not None else "")),
                kv("phy rate", f"{w['tx_rate']:.0f} Mbps" if w.get("tx_rate") else "?") + c(f"   channel {w.get('channel') or '?'}", "dim")
                + (c(f"   mcs {w['mcs']}", "dim") if w.get("mcs") else ""),
                kv("security", w.get("security") or "?")]
        P("WI-FI", body, accent="cy")

    # gateway
    if gw:
        body = [kv("address", c(gw, "fg", True) + c(f"   mac {R.get('gw_mac') or '?'}", "dim") + (c(f"   {R['gw_vendor']}", "cy") if R.get("gw_vendor") else "")
                   + (c(f"   {R['gw_name']}", "dim") if R.get("gw_name") else ""))]
        if gp.get("recv"):
            body.append(kv("latency", f"min {ms(gp['min'])}  avg {c(ms(gp['avg']), lat_rgb(gp['avg'], 3, 20), True)}  max {ms(gp['max'])}  "
                           f"jitter {ms(gp['jitter'])}  loss " + c(f"{gp['loss']:.0f}%", "good" if gp["loss"] == 0 else "bad")))
            body.append(kv("", spark(gp["times"], min(60, W - 20), colfn=lambda v: lat_rgb(v, 3, 20))))
        else:
            body.append(kv("latency", c("no ICMP reply", "warn")))
        body.append(kv("path mtu", f"{R.get('gw_mtu') or '?'}"))
        ports = R.get("gw_ports") or {}
        if ports:
            body.append(kv("services", ""))
            for p in sorted(ports):
                i = ports[p] or {}
                det = []
                for key in ("server", "banner", "status", "tls", "subject", "redirect"):
                    if i.get(key):
                        det.append(f"{key} {i[key]}" if key in ("tls", "subject") else str(i[key]))
                if i.get("self_signed"):
                    det.append("self-signed")
                bad = p in (21, 23, 7547)
                body.append("  " + c(f"{p:>5}/tcp ", "bad" if bad else "acc") + c(f"{GW_PORTS.get(p, ''):<12}", "fg") + c("  ·  ".join(det)[:W - 34], "dim"))
        else:
            body.append(kv("services", c("no common TCP ports answer", "dim")))
        ss = (R.get("ssdp") or {}).get(gw)
        if ss:
            body.append(kv("upnp", c("IGD " if ss["igd"] else "", "warn") + ", ".join(ss["server"])[:W - 24]))
        P("GATEWAY", body, accent="cy")

    # ISP
    if not args.offline:
        body = [kv("public ip", c(pubi.get("ip") or "?", "fg", True) + c(f"   {pubi.get('hostname') or ''}", "dim")),
                kv("isp", c(pubi.get("org") or "?", "acc2", True)),
                kv("location", ", ".join(x for x in (pubi.get("city"), pubi.get("region"), pubi.get("country")) if x) or "?")]
        if ip_.get("recv"):
            body.append(kv("1.1.1.1", f"avg {c(ms(ip_['avg']), lat_rgb(ip_['avg'], 25, 80), True)}  jitter {ms(ip_['jitter'])}  loss {ip_['loss']:.0f}%  "
                           + spark(ip_["times"], 20, colfn=lambda v: lat_rgb(v, 25, 80))))
        tr = R.get("trace") or []
        if tr:
            body.append(kv("path", ""))
            for hp in tr:
                cls = ip_class(hp["ip"]) if hp["ip"] else ""
                tag = {"cgnat": c("CGNAT", "warn"), "private": c("private", "dim"), "public": c("public", "acc2")}.get(cls, "")
                body.append("  " + c(f"{hp['hop']:>2} ", "mute") + pad(c(hp["ip"] or "*", "fg" if hp["ip"] else "mute"), 18)
                            + pad(c(ms(hp["ms"]), lat_rgb(hp["ms"], 10, 60) if hp["ms"] else "mute"), 11) + tag)
        P("ISP / INTERNET", body, accent="acc2")

    # DNS
    dns = R.get("dns") or []
    if dns:
        rows = []
        for d in dns:
            col = lambda v: c(ms(v), lat_rgb(v, 20, 100)) if v is not None else c("timeout", "bad")
            rows.append([c(d["server"], "fg", d["role"] == "system"), c(d["role"], "cy" if d["role"] == "system" else "dim"),
                         col(d["cached"]), col(d["uncached"]),
                         c("HIJACK", "bad", True) if d["hijack"] else (c("clean", "good") if d["reachable"] else c("—", "mute"))])
        body = table([("RESOLVER", None, "l"), ("ROLE", 11, "l"), ("CACHED", 10, "r"), ("UNCACHED", 10, "r"), ("NXDOMAIN", 9, "l")], rows, W - 4)
        ok = [d for d in dns if d.get("uncached")]
        if ok:
            best = min(ok, key=lambda d: d["uncached"])
            body.append(c(f"fastest recursive lookup: {best['server']} ({best['role']}) {best['uncached']:.0f} ms", "dim"))
        P("DNS", body)

    # sockets
    listen, est = R.get("sockets") or ([], [])
    if listen or est:
        body = []
        exp = [l for l in listen if exposed(l["addr"])]
        loc = [l for l in listen if not exposed(l["addr"])]
        body.append(kv("listening", f"{c(len(exp), 'warn' if exp else 'good', True)} on all/LAN interfaces, {len(loc)} loopback only"
                       + ("" if IS_ROOT else c("   (own processes only, sudo for all)", "mute"))))
        for l in sorted(exp, key=lambda x: int(split_hostport(x["addr"])[1] or 0))[:12]:
            body.append("  " + c(f"{split_hostport(l['addr'])[1]:>5}/tcp ", "warn") + pad(c(l["proc"], "fg"), 26) + c(l["addr"], "dim"))
        per = defaultdict(lambda: {"n": 0, "peers": set(), "lan": 0})
        for e in est:
            hst, _ = split_hostport(e["remote"])
            p = per[e["proc"]]
            p["n"] += 1
            p["peers"].add(hst)
            if ip_class(hst) == "private":
                p["lan"] += 1
        if per:
            body.append(kv("connections", f"{len(est)} established, {len(per)} apps"))
            rows = [[c(k, "fg"), str(v["n"]), str(len(v["peers"])), str(v["lan"]) if v["lan"] else c("0", "mute"),
                     c(", ".join(sorted(v["peers"])[:3]), "dim")]
                    for k, v in sorted(per.items(), key=lambda kv_: -kv_[1]["n"])[:10]]
            body += table([("APP", 24, "l"), ("CONNS", 5, "r"), ("PEERS", 5, "r"), ("LAN", 4, "r"), ("SAMPLE PEERS", None, "l")], rows, W - 4)
        P("THIS HOST'S SOCKETS", body)

    out.extend(devices_panel(R, args, W))
    if R.get("devices"):
        out.append("")

    # findings
    body = []
    for f in F:
        body += wrapped(chip(f["sev"]), f["title"], W - 4)
        if f["detail"]:
            body += [" " * 7 + c(l, "dim") for l in textwrap.wrap(f["detail"], W - 11)]
    P("FINDINGS", body, accent="warn" if sc < 90 else "good")
    out.append("  " + c(f"done · {time.strftime('%Y-%m-%d %H:%M:%S')} · next: ", "dim") + c("netaudit speed --plan 1000", "acc")
               + c("  ·  ", "dim") + c("netaudit live", "acc"))
    out.append("")
    return out


def cmd_audit(args):
    if not args.json:
        banner("network audit")
    R = collect(args)
    if args.json:
        findings_ = findings(R, args)
        sc, gr = score(findings_)
        R.update(findings=findings_, score=sc, grade=gr)
        print(json.dumps(R, default=lambda o: sorted(o) if isinstance(o, set) else str(o), indent=1))
        return
    print()
    lines = render_audit(R, args)
    print("\n".join(lines))
    if args.out:
        with open(args.out, "w") as f:
            f.write("\n".join(ANSI.sub("", l) for l in lines) + "\n")
        print(c(f"  report saved to {args.out}", "dim"))


def cmd_devices(args):
    banner("LAN devices")
    ifs = interfaces()
    routes = default_routes()
    gw = routes[0]["gateway"] if routes else None
    gif = args.iface or (routes[0]["iface"] if routes else None)
    st = Steps()
    t = None

    def prog(d, n):
        if t:
            t["note"] = f"{d}/{n}"

    t = st.add("devices", f"sweep {local_net(ifs, gif)[1]} + port check", discover, ifs, gif, gw, True, True, prog)
    R = st.wait()
    R.update(ifs=ifs, gateway=gw, gw_iface=gif, routes=routes)
    print()

    a = argparse.Namespace(**vars(args))
    a.quick = False
    print("\n".join(devices_panel(R, a, min(term()[0], 112))))
    print()


# ─────────────────────────────────────────────── live sampling ──
class Pinger:
    def __init__(self, host, interval=1.0):
        self.host = host
        self.samples = deque(maxlen=4000)
        if IS_BSD and not IS_ROOT:
            interval = max(1.0, interval)
        cmd = ["ping", "-n", "-i", str(interval)]
        if IS_LINUX:
            cmd.append("-O")
        self.p = subprocess.Popen(cmd + [host], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=ENV, bufsize=1)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            m = re.search(r"time[=<]([\d.]+)", line)
            if m:
                self.samples.append((time.time(), float(m.group(1))))
            elif "timeout" in line.lower() or "no answer" in line.lower():
                self.samples.append((time.time(), None))

    def since(self, t0, t1=None):
        t1 = t1 or time.time()
        return [v for t, v in self.samples if t0 <= t <= t1]

    def stop(self):
        try:
            self.p.terminate()
        except Exception:
            pass


class AppSampler:
    """per-process + per-remote-host byte deltas, once a second"""

    def __init__(self):
        self.lock = threading.Lock()
        self.latest = None  # (apps{(name,pid):[in,out]}, peers{ip:[in,out,set(apps)]})
        self.err = None
        self.prev = {}
        if IS_MAC:
            self.p = subprocess.Popen(["nettop", "-L", "0", "-s", "1", "-d", "-x", "-J", "bytes_in,bytes_out", "-n"],
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=ENV, bufsize=1, errors="replace")
            threading.Thread(target=self._mac, daemon=True).start()
        elif have("ss"):
            self.p = None
            threading.Thread(target=self._linux, daemon=True).start()
        else:
            self.err = "no nettop/ss: per-app view unavailable"

    def _mac(self):
        block = -1
        apps, peers, cur = {}, defaultdict(lambda: [0, 0, set()]), None
        for line in self.p.stdout:
            line = line.rstrip("\n")
            if line.startswith(",bytes_in"):
                if block >= 1:
                    with self.lock:
                        self.latest = (apps, peers)
                block += 1
                apps, peers, cur = {}, defaultdict(lambda: [0, 0, set()]), None
                continue
            if re.match(r"^(tcp|udp)[46] ", line):
                if cur is None:
                    continue
                parts = line.rsplit(",", 3)
                if len(parts) < 3:
                    continue
                conn, bi, bo = parts[0], parts[1], parts[2]
                bi, bo = int(bi or 0), int(bo or 0)
                if not (bi or bo) or "<->" not in conn:
                    continue
                rem = conn.split("<->", 1)[1]
                host = rem.rsplit(":", 1)[0] if conn.startswith(("tcp4", "udp4")) else rem.rsplit(".", 1)[0]
                if host in ("*", "") or host.startswith(("127.", "::1")):
                    continue
                pr = peers[host.split("%")[0]]
                pr[0] += bi
                pr[1] += bo
                pr[2].add(cur[0])
                continue
            m = re.match(r"^(.*)\.(\d+),(\d*),(\d*),?$", line)
            if m:
                cur = (m.group(1) or f"pid {m.group(2)}", m.group(2))
                bi, bo = int(m.group(3) or 0), int(m.group(4) or 0)
                if bi or bo:
                    apps[cur] = [bi, bo]

    def _linux(self):
        while True:
            t = time.time()
            out = run(["ss", "-H", "-tinp", "state", "established"], timeout=3)
            cur = {}
            lines = out.splitlines()
            i = 0
            while i < len(lines):
                head = lines[i]
                info = lines[i + 1] if i + 1 < len(lines) and lines[i + 1].startswith((" ", "\t")) else ""
                i += 2 if info else 1
                p = head.split()
                if len(p) < 4:
                    continue
                m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', head)
                app = (m.group(1), m.group(2)) if m else ("?", "")
                bi = re.search(r"bytes_received:(\d+)", info)
                bo = re.search(r"bytes_acked:(\d+)", info) or re.search(r"bytes_sent:(\d+)", info)
                cur[(p[2], p[3])] = (app, int(bi.group(1)) if bi else 0, int(bo.group(1)) if bo else 0)
            apps, peers = defaultdict(lambda: [0, 0]), defaultdict(lambda: [0, 0, set()])
            if self.prev:
                for k, (app, bi, bo) in cur.items():
                    pb = self.prev.get(k)
                    di, do = (bi - pb[1], bo - pb[2]) if pb else (0, 0)
                    if di < 0 or do < 0:
                        continue
                    if (di or do) and not k[1].startswith(("127.", "[::1]", "::1")):
                        apps[app][0] += di
                        apps[app][1] += do
                        h = split_hostport(k[1])[0]
                        peers[h][0] += di
                        peers[h][1] += do
                        peers[h][2].add(app[0])
                with self.lock:
                    self.latest = (dict(apps), peers)
            self.prev = cur
            time.sleep(max(0.05, 1 - (time.time() - t)))

    def take(self):
        with self.lock:
            v, self.latest = self.latest, None
        return v

    def stop(self):
        if getattr(self, "p", None):
            try:
                self.p.terminate()
            except Exception:
                pass


class Sniffer:
    """Linux + root: per-device bytes from every frame seen on an interface (gateway / mirror port)."""

    def __init__(self, ifname, gw_mac=None):
        self.acc = defaultdict(lambda: [0, 0])  # mac -> [down, up]
        self.lock = threading.Lock()
        self.gw_mac = bytes.fromhex(gw_mac.replace(":", "")) if gw_mac else None
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        self.s.bind((ifname, 0))
        mreq = struct.pack("iHH8s", socket.if_nametoindex(ifname), 1, 0, b"")
        self.s.setsockopt(263, 1, mreq)  # SOL_PACKET, PACKET_ADD_MEMBERSHIP, PACKET_MR_PROMISC
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        buf = bytearray(65536)
        while True:
            try:
                n = self.s.recv_into(buf)
            except OSError:
                return
            if n < 14:
                continue
            dst, src = bytes(buf[0:6]), bytes(buf[6:12])
            with self.lock:
                if not dst[0] & 1 and dst != self.gw_mac:
                    self.acc[dst][0] += n
                if src != self.gw_mac:
                    self.acc[src][1] += n

    def take(self):
        with self.lock:
            v = {":".join(f"{b:02x}" for b in k): x for k, x in self.acc.items()}
            self.acc = defaultdict(lambda: [0, 0])
        return v


_PNAME = {}


def proc_name(name, pid):
    """nettop cuts names at 15 chars: ask ps for the full one"""
    if not IS_MAC or len(name) < 15:
        return name
    if not pid:
        return next((v for v in _PNAME.values() if v.startswith(name)), name)
    if pid not in _PNAME:
        full = run(["ps", "-o", "comm=", "-p", str(pid)], timeout=2).strip()
        base = full.rsplit("/", 1)[-1] if full else ""
        _PNAME[pid] = base if base.startswith(name[:10]) else (full.split(".app/")[0].rsplit("/", 1)[-1] if ".app/" in full else name)
    return _PNAME[pid]


def cmd_live(args):
    if args.cmd == "gateway" or (is_router() and not args.host_view and not args.sniff):
        return cmd_gateway(args)
    routes = default_routes()
    ifs = interfaces()
    gif = args.iface or (routes[0]["iface"] if routes else None)
    gw = next((r["gateway"] for r in routes if r["iface"] == gif), routes[0]["gateway"] if routes else None)
    if not gif:
        print(c("no default interface", "bad"))
        return
    gi = ifs.get(gif, {})
    w = wifi_info(gif) if gi.get("kind") == "wifi" else {}
    link = gi.get("speed") or w.get("tx_rate")
    my_ip, net = local_net(ifs, gif)
    pinger = Pinger(gw, 1.0) if gw else None
    apps = AppSampler()
    sniffer = None
    arp = arp_table()
    gw_mac = (arp.get(gw) or {}).get("mac") if gw else None
    if args.sniff:
        if not (IS_LINUX and IS_ROOT):
            print(c("--sniff needs Linux + root (sudo)", "bad"))
            return
        sniffer = Sniffer(args.sniff, gw_mac)
    mac2ip = {d["mac"]: ip for ip, d in arp.items()}
    if gi.get("mac") and my_ip:
        mac2ip[mac_norm(gi["mac"])] = str(my_ip)
    names = {}
    namer = ThreadPoolExecutor(4)

    def name_of(ip):
        if ip not in names:
            names[ip] = None

            def lk():
                try:
                    names[ip] = socket.gethostbyaddr(ip)[0]
                except Exception:
                    names[ip] = ""
            namer.submit(lk)
        return names.get(ip) or ""

    down_h, up_h, gw_h = deque(maxlen=300), deque(maxlen=300), deque(maxlen=300)
    app_tot = defaultdict(lambda: [0, 0])
    app_now = {}
    app_hist = defaultdict(lambda: deque(maxlen=12))
    peer_tot = defaultdict(lambda: [0, 0, set()])
    peer_now = {}
    dev_tot, dev_now = defaultdict(lambda: [0, 0]), {}
    sort_modes = ["now", "total", "up"]
    sort_i = 0
    paused = False
    peak = [0, 0]
    t_start = time.time()
    session = [0, 0]
    prev = iface_bytes(gif)
    prev_t = time.time()
    logf = None
    if args.log:
        new = not os.path.exists(args.log)
        logf = open(args.log, "a", newline="")
        lw = csv.writer(logf)
        if new:
            lw.writerow(["time", "iface", "down_mbps", "up_mbps", "gw_ms", "top_app", "top_app_mbps"])

    old = None
    if TTY and sys.stdin.isatty():
        import termios, tty
        old = termios.tcgetattr(sys.stdin)
        tty.setcbreak(sys.stdin.fileno())
    sys.stdout.write("\x1b[?1049h\x1b[?25l")
    try:
        while True:
            # keys
            end = time.time() + 1.0
            while time.time() < end:
                r = select.select([sys.stdin], [], [], max(0, end - time.time()))[0] if old else time.sleep(end - time.time())
                if r:
                    ch = sys.stdin.read(1).lower()
                    if ch == "q":
                        return
                    if ch == "s":
                        sort_i = (sort_i + 1) % len(sort_modes)
                    if ch == "p":
                        paused = not paused
                    if ch == "r":
                        app_tot.clear(), peer_tot.clear(), dev_tot.clear()
                        session[:] = [0, 0]
                        peak[:] = [0, 0]
                        t_start = time.time()
                    break
            now = time.time()
            cur = iface_bytes(gif)
            dt = max(0.2, now - prev_t)
            if cur and prev:
                d_in, d_out = max(0, cur[0] - prev[0]) * 8 / dt, max(0, cur[1] - prev[1]) * 8 / dt
            else:
                d_in = d_out = 0
            prev, prev_t = cur, now
            if not paused:
                down_h.append(d_in)
                up_h.append(d_out)
                session[0] += d_in * dt / 8
                session[1] += d_out * dt / 8
                peak[0], peak[1] = max(peak[0], d_in), max(peak[1], d_out)
                gl = pinger.since(now - 1.5) if pinger else []
                gw_h.append(gl[-1] if gl else (gw_h[-1] if gw_h else None))
                snap = apps.take()
                if snap:
                    a, p = snap
                    app_now = {}
                    for k, (bi, bo) in a.items():
                        k = (proc_name(k[0], k[1]), k[1])
                        app_now[k] = (bi * 8, bo * 8)
                        app_tot[k][0] += bi
                        app_tot[k][1] += bo
                    for k in list(app_hist):
                        app_hist[k].append((app_now.get(k, (0, 0))[0] + app_now.get(k, (0, 0))[1]))
                    for k in app_now:
                        if k not in app_hist or not app_hist[k]:
                            app_hist[k].append(app_now[k][0] + app_now[k][1])
                    peer_now = {}
                    for h, (bi, bo, s) in p.items():
                        s = {proc_name(n, None) for n in s}
                        peer_now[h] = (bi * 8, bo * 8, s)
                        peer_tot[h][0] += bi
                        peer_tot[h][1] += bo
                        peer_tot[h][2] |= s
                if sniffer:
                    dev_now = {}
                    for m_, (dn, up) in sniffer.take().items():
                        dev_now[m_] = (dn * 8, up * 8)
                        dev_tot[m_][0] += dn
                        dev_tot[m_][1] += up
                if logf:
                    top = max(app_now.items(), key=lambda kv_: kv_[1][0] + kv_[1][1], default=None)
                    lw.writerow([time.strftime("%Y-%m-%d %H:%M:%S"), gif, f"{d_in / 1e6:.2f}", f"{d_out / 1e6:.2f}",
                                 f"{gw_h[-1]:.1f}" if gw_h and gw_h[-1] is not None else "",
                                 top[0][0] if top else "", f"{(top[1][0] + top[1][1]) / 1e6:.2f}" if top else ""])
                    logf.flush()

            # ── draw ──
            Wt, Ht = term()
            W = min(Wt, 140)
            L = []
            title = (grad(" NETAUDIT ", bold=True) + c("live", "acc", True) + c(" ▸ ", "mute") + c(gif, "fg", True)
                     + c(f" {gi.get('kind', '')}", "cy") + (c(f" {w.get('ssid')}", "dim") if w.get("ssid") else "")
                     + (c(f" · link {link:.0f} Mbps", "dim") if link else "") + c(" → ", "mute") + c(f"gw {gw}", "cy"))
            right = c(time.strftime("%H:%M:%S"), "dim") + ("  " + c(" PAUSED ", "warn", True) if paused else "")
            L.append(title + " " * max(1, W - vlen(title) - vlen(right)) + right)
            L.append("")
            sw = max(10, W - 62)
            plan = args.plan
            body = []
            for arrow, lab, h, pk, key in (("↓", "down", down_h, peak[0], "acc"), ("↑", "up", up_h, peak[1], "acc2")):
                v = h[-1] if h else 0
                top_ = max(plan * 1e6 if plan else 0, max(h) if h else 1, 1)
                row = c(f" {arrow} ", key, True) + pad(c(hbits(v), key, True), 12, True) + "  " + spark(h, sw, hi=top_) + "  "
                row += c("peak ", "dim") + pad(hbits(pk), 11, True)
                if plan:
                    f_ = v / (plan * 1e6)
                    row += "  " + bar(f_, 12, "acc", "warn" if f_ > .8 else "acc2") + c(f" {f_ * 100:4.0f}%", "warn" if f_ > .8 else "fg")
                body.append(row)
            gv = [x for x in gw_h if x is not None]
            glast = gw_h[-1] if gw_h else None
            loss = (sum(1 for x in list(gw_h)[-60:] if x is None) / max(1, len(list(gw_h)[-60:]))) * 100
            body.append(c(" ◉ ", "cy", True) + pad(c(ms(glast), lat_rgb(glast, 3, 20), True), 12, True) + "  "
                        + spark(gw_h, sw, hi=max(gv) if gv else 1, colfn=lambda v: lat_rgb(v, 3, 20)) + "  "
                        + c("avg ", "dim") + pad(ms(sum(gv) / len(gv)) if gv else "—", 11, True)
                        + c(f"  loss {loss:.0f}%", "bad" if loss else "dim"))
            body.append(c(f" session {hdur(time.time() - t_start)}  ·  ↓ {hbytes(session[0])}  ↑ {hbytes(session[1])}"
                          + (f"  ·  plan {plan} Mbps" if plan else "  ·  add --plan 1000 to see % of your ISP plan"), "dim"))
            L += panel("THROUGHPUT", body, W, sub=f"host ⇄ gateway · {gif}")
            rows_left = max(3, Ht - len(L) - 6)
            mode = sort_modes[sort_i]
            keyf = {"now": lambda k: -(app_now.get(k, (0, 0))[0] + app_now.get(k, (0, 0))[1]) * 1e6 - sum(app_tot[k]),
                    "total": lambda k: -sum(app_tot[k]), "up": lambda k: -app_now.get(k, (0, 0))[1] * 1e6 - app_tot[k][1]}[mode]
            napps = max(2, rows_left // 2 - (2 if sniffer else 0))
            npeers = max(2, rows_left - napps - (napps if sniffer else 0))
            if apps.err:
                body = [c(apps.err, "warn")]
            else:
                ks = sorted(app_tot, key=keyf)[:napps]
                tot_now = sum(a + b for a, b in app_now.values()) or 1
                rows = []
                for k in ks:
                    n_ = app_now.get(k, (0, 0))
                    share = (n_[0] + n_[1]) / tot_now
                    rows.append([c(k[0], "fg", True), c(k[1], "dim"), c(hbits(n_[0]), "acc" if n_[0] else "mute"), c(hbits(n_[1]), "acc2" if n_[1] else "mute"),
                                 c(f"{hbytes(app_tot[k][0])} / {hbytes(app_tot[k][1])}", "dim"), bar(share, 10),
                                 spark(app_hist[k], 12)])
                body = table([("APP", None, "l"), ("PID", 8, "r"), ("↓ NOW", 11, "r"), ("↑ NOW", 11, "r"), ("SESSION ↓ / ↑", 21, "r"),
                              ("SHARE", 10, "l"), ("ACTIVITY", 12, "l")], rows, W - 4)
                if not ks:
                    body.append(c("waiting for traffic…", "dim"))
            L += panel("BANDWIDTH PER APP", body, W, sub=f"sort: {mode}  [s]")
            rows = []
            for h in sorted(peer_tot, key=lambda h: -(sum(peer_now.get(h, (0, 0, 0))[:2]) * 1e6 + peer_tot[h][0] + peer_tot[h][1]))[:npeers]:
                n_ = peer_now.get(h, (0, 0, set()))
                cls = ip_class(h)
                lan = net and cls == "private" and _in(h, net)
                tag = c("LAN", "cy", True) if lan else c("gw" if h == gw else ("WAN" if cls == "public" else cls), "acc2" if cls == "public" else "dim")
                rows.append([c(h, "fg"), tag, c(name_of(h)[:40], "dim"), c(hbits(n_[0]), "acc" if n_[0] else "mute"), c(hbits(n_[1]), "acc2" if n_[1] else "mute"),
                             c(f"{hbytes(peer_tot[h][0])} / {hbytes(peer_tot[h][1])}", "dim"), c(", ".join(sorted(peer_tot[h][2]))[:24], "fg")])
            body = table([("REMOTE", 22, "l"), ("", 4, "l"), ("NAME", None, "l"), ("↓ NOW", 11, "r"), ("↑ NOW", 11, "r"), ("SESSION ↓ / ↑", 21, "r"), ("APPS", 24, "l")], rows, W - 4)
            if not rows:
                body.append(c("waiting for traffic…", "dim"))
            L += panel("PER REMOTE HOST / DEVICE", body, W, accent="acc2", sub="from this host")
            if sniffer:
                rows = []
                for m_ in sorted(dev_tot, key=lambda m_: -(sum(dev_now.get(m_, (0, 0))) * 1e6 + sum(dev_tot[m_])))[:napps]:
                    n_ = dev_now.get(m_, (0, 0))
                    ip = mac2ip.get(m_, "")
                    rows.append([c(ip or "?", "fg"), c(m_, "dim"), c(oui(m_)[:20], "acc2"), c(name_of(ip)[:24] if ip else "", "dim"),
                                 c(hbits(n_[0]), "acc"), c(hbits(n_[1]), "acc2"), c(f"{hbytes(dev_tot[m_][0])} / {hbytes(dev_tot[m_][1])}", "dim")])
                    if not ip and len(mac2ip) < 2000:
                        mac2ip.update({d["mac"]: i for i, d in arp_table().items()}) if random.random() < 0.05 else None
                body = table([("DEVICE", 15, "l"), ("MAC", 17, "l"), ("VENDOR", None, "l"), ("NAME", 24, "l"), ("↓ NOW", 11, "r"), ("↑ NOW", 11, "r"), ("SESSION", 21, "r")], rows, W - 4)
                L += panel("ALL DEVICES (sniffed)", body, W, accent="pink", sub=f"{args.sniff} · promiscuous")
            foot = (c(" [q]", "acc") + c("uit ", "dim") + c("[s]", "acc") + c("ort ", "dim") + c("[p]", "acc") + c("ause ", "dim")
                    + c("[r]", "acc") + c("eset ", "dim"))
            note = ("per-app = TCP+UDP via nettop" if IS_MAC else "per-app = TCP via ss (QUIC/UDP not counted)" + ("" if IS_ROOT else "; sudo to see all processes"))
            if args.log:
                note += f" · logging {args.log}"
            L.append(foot + c("· " + note, "mute"))
            sys.stdout.write("\x1b[H" + "\n".join(cut(l, Wt) + "\x1b[K" for l in L[:Ht - 1]) + "\x1b[J")
            sys.stdout.flush()
    except KeyboardInterrupt:
        pass
    finally:
        sys.stdout.write("\x1b[?25h\x1b[?1049l")
        sys.stdout.flush()
        if old:
            import termios
            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old)
        apps.stop()
        if pinger:
            pinger.stop()
        if logf:
            logf.close()
        namer.shutdown(wait=False)


def _in(ip, net):
    try:
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


# ─────────────────────────────────────────────── gateway mode (router: UDM / Linux) ──
def is_router():
    if IS_BSD:
        return run(["sysctl", "-n", "net.inet.ip.forwarding"]).strip() == "1"
    return IS_LINUX and os.access("/proc/net/nf_conntrack", os.R_OK) and readf("/proc/sys/net/ipv4/ip_forward") == "1"


def wan_links(ifs):
    if IS_BSD:
        return bsd_wans(ifs)
    wans, seen = [], set()
    for line in run(["ip", "-4", "route", "show", "table", "all"]).splitlines():
        if not line.startswith("default"):
            continue
        dev = re.search(r"dev (\S+)", line)
        via = re.search(r"via (\S+)", line)
        if not dev or dev.group(1) in seen:
            continue
        d = dev.group(1)
        seen.add(d)
        ip = ((ifs.get(d) or {}).get("ipv4") or [""])[0].split("/")[0]
        tb = re.search(r"table (\S+)", line)
        wans.append({"iface": d, "gw": via.group(1) if via else None, "ip": ip, "table": tb.group(1) if tb else "main"})
    return wans


def wan_marks(wans):
    """policy routing: fwmark → WAN iface (UDM marks each flow with its WAN)"""
    by_table = {w["table"]: w["iface"] for w in wans}
    marks = []
    for line in run(["ip", "-4", "rule"]).splitlines():
        m = re.search(r"fwmark (0x[0-9a-f]+)(?:/(0x[0-9a-f]+))? lookup (\S+)", line)
        if m and m.group(3) in by_table:
            marks.append((int(m.group(1), 16), int(m.group(2) or "0xffffffff", 16), by_table[m.group(3)]))
    return marks


def bsd_wans(ifs):
    """pfSense: one dpinger per gateway (dpinger_NAME~srcip~monitorip.sock); else the default route"""
    ip2if = {}
    for n, i in ifs.items():
        for a in i.get("ipv4", []):
            ip2if[a.split("/")[0]] = n
    wans = []
    for path in sorted(os.listdir("/var/run")) if os.path.isdir("/var/run") else []:
        m = re.match(r"^dpinger_(.+?)~([\d.]+)~([\d.]+)\.sock$", path)
        if m:
            name, src, mon = m.groups()
            wans.append({"iface": ip2if.get(src, name), "name": name, "ip": src, "gw": mon, "sock": "/var/run/" + path, "table": name})
    if not wans:
        for r in default_routes():
            ip = ((ifs.get(r["iface"]) or {}).get("ipv4") or [""])[0].split("/")[0]
            wans.append({"iface": r["iface"], "name": r["iface"], "ip": ip, "gw": r["gateway"], "table": "main"})
    return wans


class DpingerReader:
    """pfSense gateway monitor: latency/loss per WAN without root"""

    def __init__(self, sock):
        self.sock = sock
        self.samples = deque(maxlen=4000)
        self.loss = None
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(2)
                s.connect(self.sock)
                data = s.recv(256).decode(errors="replace").split()
                s.close()
                if len(data) >= 4:
                    self.samples.append((time.time(), int(data[1]) / 1000.0))
                    self.loss = float(data[3])
            except Exception:
                pass
            time.sleep(1)

    def since(self, t0, t1=None):
        t1 = t1 or time.time()
        return [v for t, v in self.samples if t0 <= t <= t1]

    def stop(self):
        pass


class PfStateSampler:
    """pfSense / FreeBSD (root): per-device bytes from pf states (pfctl -ss -v)"""

    def __init__(self, wans, ifs, interval=2.0):
        self.wan_by_ip = {w["ip"]: w["iface"] for w in wans if w["ip"]}
        self.wan_ifs = {w["iface"] for w in wans}
        self.own = {a.split("/")[0] for i in ifs.values() for a in i.get("ipv4", [])}
        self.interval = interval
        self.prev = {}
        self.lock = threading.Lock()
        self.latest = None
        self.flows = 0
        self.parse_ms = 0
        self.err = None if IS_ROOT else "per-device needs root on pfSense: sudo python3.11 netaudit.py live"
        if IS_ROOT:
            threading.Thread(target=self._loop, daemon=True).start()

    HEAD = re.compile(r"^(\S+) (\S+) (\S+?)(?: \((\S+?)\))? (->|<-) (\S+?)(?: \((\S+?)\))?\s+\S+:\S+\s*$")

    @staticmethod
    def _ip(ap):
        m = re.match(r"^\[?([0-9a-fA-F.:]+?)\]?[:\[](\d+)\]?$", ap or "")
        return (m.group(1), m.group(2)) if m else ((ap or "").split(":")[0], "")

    def _loop(self):
        while True:
            t = time.time()
            out = run(["pfctl", "-ss", "-v"], timeout=20)
            cur, devs, flows = {}, defaultdict(lambda: {"down": 0, "up": 0, "wan": set(), "flows": 0}), []
            hd = None
            for line in out.splitlines():
                if not line.startswith((" ", "\t")):
                    hd = self.HEAD.match(line)
                    continue
                if not hd:
                    continue
                b = re.search(r"(\d+):(\d+) bytes", line)
                if b:
                    hd_bytes = (int(b.group(1)), int(b.group(2)))
                    hd = (hd, hd_bytes)
                    continue
                i = re.search(r"id: ([0-9a-f]+)", line)
                if not i or not isinstance(hd, tuple):
                    continue
                (m, (a_b, b_b)) = hd
                hd = None
                ifn, proto, left, left_orig, arrow, right, right_orig = m.groups()
                if arrow == "->":
                    # FreeBSD prints "stack (wire)": client first, NAT address in brackets; accept either order
                    a_ip, a_port = self._ip(left)
                    b_ip, _ = self._ip(left_orig) if left_orig else (None, "")
                    if b_ip and ip_class(a_ip) != "private" and ip_class(b_ip) == "private":
                        a_ip, b_ip = b_ip, a_ip
                    src_ip, sport, nat_ip = a_ip, a_port, (b_ip or a_ip)
                    dst_ip, dport = self._ip(right)
                else:                                  # inbound copy on the LAN side: "dst <- src"
                    src_ip, sport = self._ip(right)
                    dst_ip, dport = self._ip(left)
                    nat_ip = None
                if src_ip in self.own or ip_class(src_ip) != "private" or ip_class(dst_ip) == "private":
                    continue
                k4 = (proto, src_ip, sport, dst_ip, dport)
                wan = self.wan_by_ip.get(nat_ip) or (ifn if ifn in self.wan_ifs else "?")
                if arrow == "->" or k4 not in cur:     # one record per connection, outbound copy preferred
                    cur[k4] = (a_b, b_b, wan if wan != "?" else (cur.get(k4, (0, 0, "?"))[2]))
            for k4, (a_b, b_b, wan) in cur.items():
                proto, src_ip, sport, dst_ip, dport = k4
                pv = self.prev.get(k4)
                if pv is None:
                    if not self.prev:
                        continue
                    pv = (0, 0, wan)
                du, dd = a_b - pv[0], b_b - pv[1]
                if du < 0 or dd < 0:
                    du, dd = a_b, b_b
                d = devs[src_ip]
                d["flows"] += 1
                if du or dd:
                    d["down"] += dd
                    d["up"] += du
                    d["wan"].add(wan)
                    flows.append((dd + du, src_ip, dst_ip, dport, proto, dd, du, wan))
            first = not self.prev
            self.prev = cur
            self.flows = len(cur)
            self.parse_ms = (time.time() - t) * 1000
            if not first:
                flows.sort(reverse=True)
                with self.lock:
                    self.latest = (time.time(), dict(devs), flows[:50])
            time.sleep(max(0.1, self.interval - (time.time() - t)))

    def take(self):
        with self.lock:
            v, self.latest = self.latest, None
        return v


def parse_plans(plan_arg, wans):
    if not plan_arg:
        return {}
    if "=" not in str(plan_arg):
        return {w["iface"]: int(plan_arg) for w in wans}
    out = {}
    alias = {w.get("name", w["iface"]): w["iface"] for w in wans}
    for part in str(plan_arg).split(","):
        k, _, v = part.partition("=")
        if v.strip().isdigit():
            out[alias.get(k.strip(), k.strip())] = int(v)
    return out


def dhcp_names():
    names = {}
    for path in ("/var/lib/kea/dhcp4.leases", "/var/dhcpd/var/db/dhcpd.leases"):
        txt = readf(path)
        for m in re.finditer(r"^(\d+\.\d+\.\d+\.\d+),([0-9a-f:]{17}),[^,]*,\d+,\d+,\d+,\d+,\d+,([^,]*)", txt, re.M):
            if m.group(3):
                names[m.group(1)] = {"name": m.group(3).rstrip("."), "mac": mac_norm(m.group(2))}
        for m in re.finditer(r"lease (\S+) \{(.*?)\}", txt, re.S):
            h = re.search(r'client-hostname "([^"]+)"', m.group(2))
            mac = re.search(r"hardware ethernet (\S+);", m.group(2))
            if h:
                names[m.group(1)] = {"name": h.group(1), "mac": mac_norm(mac.group(1)) if mac else ""}
    for path in ("/run/dnsmasq.lease", "/data/udapi-config/dnsmasq.lease", "/var/lib/misc/dnsmasq.leases"):
        for line in readf(path).splitlines():
            p = line.split()
            if len(p) >= 4 and p[3] != "*":
                names[p[2]] = {"name": p[3], "mac": mac_norm(p[1])}
    return names


class GatewaySampler:
    """per-device WAN usage from the router's conntrack byte counters (nf_conntrack_acct=1)"""

    def __init__(self, wans, ifs, interval=1.0):
        self.wan_by_ip = {w["ip"]: w["iface"] for w in wans if w["ip"]}
        self.marks = wan_marks(wans)
        self.default_wan = wans[0]["iface"] if wans else "?"
        self.own = set()
        self.lans = []
        for n, i in ifs.items():
            for a in i.get("ipv4", []):
                try:
                    itf = ipaddress.ip_interface(a)
                except ValueError:
                    continue
                self.own.add(str(itf.ip))
                if n not in {w["iface"] for w in wans} and not itf.ip.is_loopback and itf.network.prefixlen < 32:
                    self.lans.append(itf.network)
        self.interval = interval
        self.prev = {}
        self.lock = threading.Lock()
        self.latest = None
        self.acct = readf("/proc/sys/net/netfilter/nf_conntrack_acct") == "1"
        self.err = None if self.acct else "conntrack accounting is off: sysctl net.netfilter.nf_conntrack_acct=1"
        self.flows = 0
        self.parse_ms = 0
        threading.Thread(target=self._loop, daemon=True).start()

    def _wan_of(self, tok):
        for t in tok:
            if t.startswith("mark="):
                try:
                    mk = int(t[5:])
                except ValueError:
                    break
                for val, mask, dev in self.marks:
                    if mk & mask == val:
                        return dev
                break
        return self.default_wan

    def _lan(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in self.lans)

    def _loop(self):
        while True:
            t = time.time()
            try:
                with open("/proc/net/nf_conntrack") as f:
                    lines = f.readlines()
            except OSError:
                lines = []
            cur = {}
            devs = defaultdict(lambda: {"down": 0, "up": 0, "wan": set(), "flows": 0})
            flows = []
            for line in lines:
                tok = line.split()
                if len(tok) < 6 or tok[0] != "ipv4":
                    continue
                proto = tok[2]
                o, r = {}, {}
                for x in tok:
                    k, eq, v = x.partition("=")
                    if not eq or k not in ("src", "dst", "sport", "dport", "bytes"):
                        continue
                    (o if k not in o else r)[k] = v
                if "bytes" not in o or "src" not in r:
                    continue
                key = (proto, o["src"], o["dst"], o.get("sport"), o.get("dport"))
                ob, rb = int(o["bytes"]), int(r.get("bytes", 0))
                cur[key] = (ob, rb)
                if r.get("dst") in self.wan_by_ip and o["src"] not in self.own:      # LAN client → internet (SNAT)
                    client, remote, port, wan, snat = o["src"], o["dst"], o.get("dport"), self.wan_by_ip[r["dst"]], True
                elif o["dst"] in self.wan_by_ip and self._lan(r["src"]):           # internet → port-forward (DNAT)
                    client, remote, port, wan, snat = r["src"], o["src"], o.get("dport"), self.wan_by_ip[o["dst"]], False
                elif o["src"] in self.own or o["dst"] in self.own or o["src"].startswith("127."):
                    continue
                else:                                                               # routed, NAT done upstream
                    sl, dl = self._lan(o["src"]), self._lan(o["dst"])
                    if sl == dl:
                        continue                                                    # inter-VLAN or transit
                    if sl:
                        client, remote, port, snat = o["src"], o["dst"], o.get("dport"), True
                    else:
                        client, remote, port, snat = o["dst"], o["src"], o.get("dport"), False
                    wan = self._wan_of(tok)
                pv = self.prev.get(key)
                if pv is None:
                    if not self.prev:
                        continue
                    pv = (0, 0)
                d_o, d_r = ob - pv[0], rb - pv[1]
                if d_o < 0 or d_r < 0:
                    d_o, d_r = ob, rb
                dd, du = (d_r, d_o) if snat else (d_o, d_r)
                d = devs[client]
                d["flows"] += 1
                if dd or du:
                    d["down"] += dd
                    d["up"] += du
                    d["wan"].add(wan)
                    flows.append((dd + du, client, remote, port, proto, dd, du, wan))
            first = not self.prev
            self.prev = cur
            self.flows = len(cur)
            self.parse_ms = (time.time() - t) * 1000
            if not first:
                flows.sort(reverse=True)
                with self.lock:
                    self.latest = (time.time(), dict(devs), flows[:50])
            time.sleep(max(0.1, self.interval - (time.time() - t)))

    def take(self):
        with self.lock:
            v, self.latest = self.latest, None
        return v


class IfacePinger(Pinger):
    def __init__(self, host, iface, interval=1.0):
        self.host = host
        self.samples = deque(maxlen=4000)
        self.p = subprocess.Popen(["ping", "-n", "-O", "-i", str(interval), "-I", iface, host], stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, text=True, env=ENV, bufsize=1)
        threading.Thread(target=self._read, daemon=True).start()


def cmd_gateway(args):
    ifs = interfaces()
    wans = wan_links(ifs)
    if not wans:
        print(c("no WAN default routes found", "bad"))
        return
    plans = parse_plans(args.plan_map, wans)
    if IS_BSD:
        args.interval = max(args.interval, 2.0)
        gs = PfStateSampler(wans, ifs, args.interval)
        pingers = {w["iface"]: DpingerReader(w["sock"]) if w.get("sock") else Pinger(w["gw"], 1.0) for w in wans if w["gw"]}
    else:
        gs = GatewaySampler(wans, ifs, args.interval)
        pingers = {w["iface"]: IfacePinger(w["gw"], w["iface"]) for w in wans if w["gw"]}
    leases = dhcp_names()
    neigh = arp_table()
    host = socket.gethostname()
    names = {}
    namer = ThreadPoolExecutor(4)

    def rname(ip):
        if ip not in names:
            names[ip] = None

            def lk():
                try:
                    names[ip] = socket.gethostbyaddr(ip)[0]
                except Exception:
                    names[ip] = ""
            namer.submit(lk)
        return names.get(ip) or ""

    def dname(ip):
        l = leases.get(ip)
        return (l or {}).get("name") or rname(ip).split(".")[0]

    def dmac(ip):
        return (leases.get(ip) or {}).get("mac") or (neigh.get(ip) or {}).get("mac") or ""

    wh = {w["iface"]: {"down": deque(maxlen=300), "up": deque(maxlen=300), "peak": [0, 0], "tot": [0, 0], "prev": iface_bytes(w["iface"])} for w in wans}
    dev_tot = defaultdict(lambda: [0, 0])
    dev_now, dev_wan, dev_flows = {}, defaultdict(set), {}
    dev_hist = defaultdict(lambda: deque(maxlen=12))
    top_flows = []
    cov = deque(maxlen=10)
    t_start = time.time()
    prev_t = time.time()
    sort_modes = ["now", "total"]
    sort_i = 0
    paused = False
    logf = lw = None
    if args.log:
        new = not os.path.exists(args.log)
        logf = open(args.log, "a", newline="")
        lw = csv.writer(logf)
        if new:
            lw.writerow(["time", "kind", "name", "ip", "wan", "down_mbps", "up_mbps"])
    deadline = time.time() + args.duration if args.duration else None
    old = None
    interactive = TTY and sys.stdin.isatty()
    if interactive:
        import termios, tty
        old = termios.tcgetattr(sys.stdin)
        tty.setcbreak(sys.stdin.fileno())
    if TTY:
        sys.stdout.write("\x1b[?1049h\x1b[?25l")
    try:
        while True:
            end = time.time() + args.interval
            while time.time() < end:
                if old:
                    r = select.select([sys.stdin], [], [], max(0, end - time.time()))[0]
                    if r:
                        ch = sys.stdin.read(1).lower()
                        if ch == "q":
                            return
                        if ch == "s":
                            sort_i = (sort_i + 1) % len(sort_modes)
                        if ch == "p":
                            paused = not paused
                        if ch == "r":
                            dev_tot.clear()
                            t_start = time.time()
                            for w in wh.values():
                                w["tot"], w["peak"] = [0, 0], [0, 0]
                else:
                    time.sleep(max(0, end - time.time()))
            if deadline and time.time() >= deadline:
                return
            now = time.time()
            dt = max(0.2, now - prev_t)
            prev_t = now
            wan_rx = 0
            for w in wans:
                h = wh[w["iface"]]
                cur = iface_bytes(w["iface"])
                d_in = d_out = 0
                if cur and h["prev"]:
                    d_in, d_out = max(0, cur[0] - h["prev"][0]) * 8 / dt, max(0, cur[1] - h["prev"][1]) * 8 / dt
                h["prev"] = cur
                if not paused:
                    h["down"].append(d_in)
                    h["up"].append(d_out)
                    h["peak"] = [max(h["peak"][0], d_in), max(h["peak"][1], d_out)]
                    h["tot"][0] += d_in * dt / 8
                    h["tot"][1] += d_out * dt / 8
                    wan_rx += d_in
                    if lw:
                        lw.writerow([time.strftime("%Y-%m-%d %H:%M:%S"), "wan", w["iface"], w["ip"], w["iface"], f"{d_in / 1e6:.2f}", f"{d_out / 1e6:.2f}"])
            snap = gs.take()
            if snap and not paused:
                _, devs, flows = snap
                dev_now = {}
                for ip, d in devs.items():
                    dev_now[ip] = (d["down"] * 8 / args.interval, d["up"] * 8 / args.interval)
                    dev_flows[ip] = d["flows"]
                    if d["down"] or d["up"]:
                        dev_tot[ip][0] += d["down"]
                        dev_tot[ip][1] += d["up"]
                        dev_wan[ip] |= d["wan"]
                for ip in set(dev_hist) | set(dev_now):
                    dev_hist[ip].append(sum(dev_now.get(ip, (0, 0))))
                top_flows = flows
                seen = sum(v[0] for v in dev_now.values())
                if wan_rx > 2e5:
                    cov.append(min(1.5, seen / wan_rx))
                if lw:
                    for ip, (dn, up) in dev_now.items():
                        if dn + up > 1e5:
                            lw.writerow([time.strftime("%Y-%m-%d %H:%M:%S"), "device", dname(ip), ip, "+".join(sorted(dev_wan[ip])), f"{dn / 1e6:.2f}", f"{up / 1e6:.2f}"])
            if logf:
                logf.flush()
            if not TTY:
                continue
            # ── draw ──
            Wt, Ht = term()
            W = min(Wt, 150)
            L = []
            title = (grad(" NETAUDIT ", bold=True) + c("gateway", "pink", True) + c(" ▸ ", "mute") + c(host, "fg", True)
                     + (c(" pfSense", "cy") if IS_PFSENSE else "")
                     + c(f"  {len(wans)} WAN · {len(leases)} leases · {gs.flows} flows", "dim"))
            right = c(time.strftime("%H:%M:%S"), "dim") + ("  " + c(" PAUSED ", "warn", True) if paused else "")
            L.append(title + " " * max(1, W - vlen(title) - vlen(right)) + right)
            L.append("")
            narrow = W < 125
            sw = 0 if narrow else max(8, W - (114 if plans else 90))
            body = []
            for w in wans:
                h = wh[w["iface"]]
                pl = plans.get(w["iface"])
                gl = pingers[w["iface"]].since(now - 2) if w["iface"] in pingers else []
                glat = next((x for x in reversed(gl) if x is not None), None) if gl else None
                lab = w.get("name") or w["iface"]
                lab = lab if lab == w["iface"] else f"{lab[:12]} {w['iface']}"
                hw = 14 if narrow else 36
                head = c(f"{lab[:20]:<21}", "acc2", True) + c(f"{w['ip']:<15}", "dim") if not narrow else c(f"{lab[:13]:<14}", "acc2", True)
                for arrow, key, hist, pk in (("↓", "acc", h["down"], h["peak"][0]), ("↑", "acc2", h["up"], h["peak"][1])):
                    v = hist[-1] if hist else 0
                    top_ = max(pl * 1e6 if pl else 0, max(hist) if hist else 1, 1)
                    row = (head if arrow == "↓" else " " * hw) + c(f" {arrow} ", key, True) + pad(c(hbits(v), key, True), 11, True)
                    if not narrow:
                        row += " " + spark(hist, sw, hi=top_) + c("  peak ", "dim") + pad(hbits(pk), 10, True)
                    if pl:
                        f_ = v / (pl * 1e6)
                        row += "  " + bar(f_, 6 if narrow else 10, "acc", "warn" if f_ > .8 else "acc2") + c(f" {f_ * 100:3.0f}%" + ("" if narrow else f" of {pl}"), "warn" if f_ > .8 else "fg")
                    if arrow == "↓":
                        row += c("  gw " if narrow else "   gw ", "dim") + c(ms(glat), lat_rgb(glat, 5, 40))
                        lo = getattr(pingers.get(w["iface"]), "loss", None)
                        if lo is not None:
                            row += c(f" loss {lo:.0f}%", "bad" if lo else "dim")
                    else:
                        row += c(f"  Σ ↓{hbytes(h['tot'][0])} ↑{hbytes(h['tot'][1])}", "dim")
                    body.append(row)
            L += panel("WAN LINKS", body, W, accent="pink", sub=f"session {hdur(now - t_start)}" + ("" if plans or narrow else " · --plan 1000 for % of plan"))
            rows_left = max(4, Ht - len(L) - 7)
            ndev = max(3, int(rows_left * 0.62))
            nfl = max(2, rows_left - ndev - 1)
            mode = sort_modes[sort_i]
            keyf = (lambda ip: -(sum(dev_now.get(ip, (0, 0))) * 1e6 + sum(dev_tot[ip]))) if mode == "now" else (lambda ip: -sum(dev_tot[ip]))
            tot_now = sum(sum(v) for v in dev_now.values()) or 1
            rows = []
            for ip in sorted(dev_tot, key=keyf)[:ndev]:
                n_ = dev_now.get(ip, (0, 0))
                mac = dmac(ip)
                if narrow:
                    rows.append([c(ip, "fg"), c(dname(ip) or "—", "fg", True), c(hbits(n_[0]), "acc" if n_[0] else "mute"),
                                 c(hbits(n_[1]), "acc2" if n_[1] else "mute"), c(hbytes(dev_tot[ip][0]), "fg"), c(hbytes(dev_tot[ip][1]), "dim")])
                else:
                    rows.append([c(ip, "fg"), c(dname(ip) or "—", "fg", True), c(oui(mac)[:18] if mac else "", "acc2"), c("+".join(sorted(dev_wan[ip])), "dim"),
                                 c(hbits(n_[0]), "acc" if n_[0] else "mute"), c(hbits(n_[1]), "acc2" if n_[1] else "mute"),
                                 c(f"{hbytes(dev_tot[ip][0])} / {hbytes(dev_tot[ip][1])}", "fg"), bar(sum(n_) / tot_now, 8), spark(dev_hist[ip], 10)])
            if narrow:
                body = table([("DEVICE", 13, "l"), ("NAME", None, "l"), ("↓ NOW", 10, "r"), ("↑ NOW", 10, "r"), ("PULLED", 9, "r"), ("SENT", 9, "r")], rows, W - 4)
            else:
                body = table([("DEVICE", 15, "l"), ("NAME", None, "l"), ("VENDOR", 18, "l"), ("WAN", 9, "l"), ("↓ NOW", 11, "r"), ("↑ NOW", 11, "r"),
                              ("PULLED ↓ / SENT ↑", 21, "r"), ("SHARE", 8, "l"), ("ACTIVITY", 10, "l")], rows, W - 4)
            if not rows:
                body.append(c(gs.err, "warn") if getattr(gs, "err", None) else c("collecting… (first sample needs 2 reads)", "dim"))
            cv = (sum(cov) / len(cov)) if cov else None
            covtxt = ("coverage ≈100% of WAN ↓" if cv is not None and cv >= 0.92 else f"coverage {cv * 100:.0f}% of WAN ↓") if cv is not None else "coverage —"
            L += panel("DEVICES ⇄ GATEWAY", body, W, accent="acc", sub=(f"{len(dev_tot)} seen · {mode}" if narrow else f"{len(dev_tot)} seen · sort: {mode} [s] · {covtxt}"))
            rows = []
            for _, client, remote, port, proto, dd, du, wan in top_flows[:nfl]:
                if narrow:
                    rows.append([c(dname(client) or client, "fg"), c(f"{remote}:{port}", "acc2"), c(hbits(dd * 8 / args.interval), "acc"), c(hbits(du * 8 / args.interval), "acc2")])
                else:
                    rows.append([c(dname(client) or client, "fg"), c(client, "dim"), c(f"{remote}:{port}", "acc2"), c(rname(remote)[:40], "dim"), c(proto, "dim"),
                                 c(hbits(dd * 8 / args.interval), "acc"), c(hbits(du * 8 / args.interval), "acc2"), c(wan, "dim")])
            if narrow:
                body = table([("FROM", None, "l"), ("TO", 21, "l"), ("↓ NOW", 10, "r"), ("↑ NOW", 10, "r")], rows, W - 4)
            else:
                body = table([("FROM", 18, "l"), ("IP", 15, "l"), ("TO", 21, "l"), ("REMOTE NAME", None, "l"), ("", 4, "l"), ("↓ NOW", 11, "r"), ("↑ NOW", 11, "r"), ("WAN", 9, "l")], rows, W - 4)
            if not rows:
                body.append(c("no active flows this second", "dim"))
            L += panel("TOP FLOWS", body, W, accent="acc2", sub="right now")
            foot = (c(" [q]", "acc") + c("uit ", "dim") + c("[s]", "acc") + c("ort ", "dim") + c("[p]", "acc") + c("ause ", "dim") + c("[r]", "acc") + c("eset ", "dim"))
            note = f"{'pf states' if IS_BSD else 'conntrack'} {gs.flows} flows parsed in {gs.parse_ms:.0f} ms · LAN→WAN only (inter-VLAN not counted)"
            if cv is not None and cv < 0.75:
                note += " · low coverage: hardware offload skips counters"
            if args.log:
                note += f" · logging {args.log}"
            L.append(foot + c("· " + note, "mute"))
            sys.stdout.write("\x1b[H" + "\n".join(cut(l, Wt) + "\x1b[K" for l in L[:Ht - 1]) + "\x1b[J")
            sys.stdout.flush()
    except KeyboardInterrupt:
        pass
    finally:
        if TTY:
            sys.stdout.write("\x1b[?25h\x1b[?1049l")
            sys.stdout.flush()
        if old:
            import termios
            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old)
        for p in pingers.values():
            p.stop()
        el = time.time() - t_start
        W = min(term()[0], 120)
        rows = []
        for ip in sorted(dev_tot, key=lambda ip: -sum(dev_tot[ip]))[:args.top]:
            rows.append([c(ip, "fg"), c(dname(ip) or "—", "fg", True), c("+".join(sorted(dev_wan[ip])), "dim"),
                         c(hbytes(dev_tot[ip][0]), "acc", True), c(hbytes(dev_tot[ip][1]), "acc2"),
                         c(hbits(dev_tot[ip][0] * 8 / max(1, el)), "dim")])
        body = [("  ".join(f"{w['iface']} ↓{hbytes(wh[w['iface']]['tot'][0])} ↑{hbytes(wh[w['iface']]['tot'][1])} peak ↓{hbits(wh[w['iface']]['peak'][0])}" for w in wans))]
        body += table([("DEVICE", 15, "l"), ("NAME", None, "l"), ("WAN", 10, "l"), ("PULLED ↓", 11, "r"), ("SENT ↑", 11, "r"), ("AVG ↓", 11, "r")], rows, W - 4)
        print("\n".join(panel("SESSION TOTALS", body, W, accent="pink", sub=f"{hdur(el)} · top {args.top}")))
        if logf:
            totp = re.sub(r"\.csv$", "", args.log) + ".totals.csv"
            with open(totp, "w", newline="") as f:
                tw = csv.writer(f)
                tw.writerow(["ip", "name", "mac", "wan", "pulled_bytes", "sent_bytes", "seconds"])
                for ip in sorted(dev_tot, key=lambda ip: -sum(dev_tot[ip])):
                    tw.writerow([ip, dname(ip), dmac(ip), "+".join(sorted(dev_wan[ip])), dev_tot[ip][0], dev_tot[ip][1], int(el)])
            logf.close()
            print(c(f"  per-second log: {args.log} · totals: {totp}", "dim"))
        namer.shutdown(wait=False)


# ─────────────────────────────────────────────── speed test ──
CF = "speed.cloudflare.com"
CHUNK = os.urandom(256 * 1024)


def _down(idx, counts, stop, bind, errs, meta):
    buf = bytearray(256 * 1024)
    mv = memoryview(buf)
    conn = None
    while not stop.is_set():
        try:
            if conn is None:
                conn = http.client.HTTPSConnection(CF, timeout=10, source_address=(bind, 0) if bind else None)
            conn.request("GET", "/__down?bytes=50000000", headers={"User-Agent": UA})
            r = conn.getresponse()
            if "colo" not in meta:
                meta["colo"] = (r.getheader("cf-meta-colo") or (r.getheader("cf-ray") or "").rpartition("-")[2] or "?")
            if r.status != 200:
                errs.append(f"HTTP {r.status}")
                r.read()
                time.sleep(0.5)
                continue
            while not stop.is_set():
                n = r.readinto(mv)
                if not n:
                    break
                counts[idx] += n
            if stop.is_set():
                break
        except Exception as e:
            if not stop.is_set():
                errs.append(type(e).__name__)
                time.sleep(0.3)
            if conn:
                conn.close()
            conn = None
    if conn:
        conn.close()


def _up(idx, counts, stop, bind, errs, meta):
    while not stop.is_set():
        conn = None
        try:
            conn = http.client.HTTPSConnection(CF, timeout=10, source_address=(bind, 0) if bind else None)
            total = 50_000_000
            conn.putrequest("POST", "/__up")
            conn.putheader("User-Agent", UA)
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("Content-Length", str(total))
            conn.endheaders()
            sent = 0
            while sent < total and not stop.is_set():
                n = min(len(CHUNK), total - sent)
                conn.send(CHUNK[:n] if n < len(CHUNK) else CHUNK)
                sent += n
                counts[idx] += n
            if sent >= total:
                r = conn.getresponse()
                meta.setdefault("colo", (r.getheader("cf-meta-colo") or (r.getheader("cf-ray") or "").rpartition("-")[2] or "?"))
                r.read()
        except Exception as e:
            if not stop.is_set():
                errs.append(type(e).__name__)
                time.sleep(0.3)
        finally:
            if conn:
                conn.close()


def run_transfer(kind, streams, seconds, bind, plan, pingers, quiet=False):
    counts = [0] * streams
    stop = threading.Event()
    errs, meta = [], {}
    fn = _down if kind == "down" else _up
    cpu0 = sum(os.times()[:2])
    t0 = time.perf_counter()
    wall0 = time.time()
    ths = [threading.Thread(target=fn, args=(i, counts, stop, bind, errs, meta), daemon=True) for i in range(streams)]
    for t in ths:
        t.start()
    samples = [(0.0, 0)]
    key = "acc" if kind == "down" else "acc2"
    label = "↓ DOWNLOAD" if kind == "down" else "↑ UPLOAD  "
    W = min(term()[0], 110)
    hist = []
    warm = min(2.0, seconds * 0.2)
    try:
        while True:
            time.sleep(0.25)
            el = time.perf_counter() - t0
            tot = sum(counts)
            samples.append((el, tot))
            back = [s for s in samples if s[0] >= el - 1.0]
            inst = (tot - back[0][1]) * 8 / max(0.05, el - back[0][0]) if len(back) > 1 else 0
            hist.append(inst)
            if not quiet and TTY:
                ref = plan * 1e6 if plan else max(hist) or 1
                f = min(1.0, inst / ref)
                line = ("  " + c(label, key, True) + "  " + bar(f, max(10, W - 72), key, "pink") + "  " + pad(c(hbits(inst), key, True), 12, True)
                        + (c(f"  {inst / (plan * 1e6) * 100:4.0f}% of plan", "fg") if plan else "")
                        + "  " + spark(hist, 10, hi=max(hist) or 1) + c(f"  {el:4.1f}s", "dim"))
                sys.stdout.write("\r" + line + "\x1b[K")
                sys.stdout.flush()
            if el >= seconds:
                break
    finally:
        stop.set()
    el_end, tot_end = samples[-1]
    ws = next((s for s in samples if s[0] >= warm), samples[0])
    mbps = (tot_end - ws[1]) * 8 / max(0.1, el_end - ws[0]) / 1e6
    peak = 0
    for i, (t, b) in enumerate(samples):
        j = next((k for k in range(i, len(samples)) if samples[k][0] - t >= 1.0), None)
        if j:
            peak = max(peak, (samples[j][1] - b) * 8 / (samples[j][0] - t) / 1e6)
    cpu = (sum(os.times()[:2]) - cpu0) / max(0.1, el_end)
    loaded = {n: p.since(wall0 + warm, wall0 + el_end) for n, p in pingers.items()}
    if not quiet and TTY:
        sys.stdout.write("\r\x1b[K")
    return {"mbps": mbps, "peak": peak, "bytes": tot_end, "errors": len(errs), "err_kinds": sorted(set(errs))[:3],
            "colo": meta.get("colo"), "cpu": cpu, "loaded": loaded, "series": [round(x / 1e6, 1) for x in hist]}


def bloat_grade(idle, loaded):
    if idle is None or loaded is None:
        return "?", "dim"
    d = loaded - idle
    for lim, g, k in ((5, "A+", "good"), (30, "A", "good"), (60, "B", "acc"), (200, "C", "warn"), (400, "D", "bad")):
        if d < lim:
            return g, k
    return "F", "bad"


def med(v):
    v = sorted(x for x in v if x is not None)
    return v[len(v) // 2] if v else None


def iperf_test(host, seconds, streams):
    res = {}
    for rev, k in ((True, "down"), (False, "up")):
        out = run(["iperf3", "-c", host, "-t", str(seconds), "-P", str(streams), "-J"] + (["-R"] if rev else []), timeout=seconds + 15)
        try:
            d = json.loads(out)
            res[k] = d["end"]["sum_received"]["bits_per_second"] / 1e6
        except Exception:
            res[k] = None
            res["error"] = (re.search(r'"error":\s*"([^"]+)"', out or "") or [None, "no iperf3 server answered"])[1]
    return res


def speed_once(args, ctx, quiet=False):
    gw, gif, link = ctx["gw"], ctx["gif"], ctx["link"]
    pingers = {}
    if gw:
        pingers["gateway"] = Pinger(gw, 0.2)
    pingers["internet"] = Pinger("1.1.1.1", 0.2)
    if not quiet and TTY:
        sys.stdout.write("  " + c("measuring idle latency…", "dim"))
        sys.stdout.flush()
    time.sleep(3)
    idle = {n: med(p.since(time.time() - 3)) for n, p in pingers.items()}
    if not quiet and TTY:
        sys.stdout.write("\r\x1b[K")
        print("  " + c("idle latency   ", "dim") + "   ".join(f"{n} {c(ms(v), lat_rgb(v, 5 if n == 'gateway' else 25, 80), True)}" for n, v in idle.items()))
    res = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "iface": gif, "idle": idle}
    if args.iperf:
        if not have("iperf3"):
            res["iperf"] = {"error": "iperf3 not installed"}
        else:
            if not quiet and TTY:
                sys.stdout.write("  " + c(f"iperf3 to {args.iperf} ({args.streams} streams, {args.seconds}s each way)…", "dim"))
                sys.stdout.flush()
            res["iperf"] = iperf_test(args.iperf, args.seconds, args.streams)
            if not quiet and TTY:
                sys.stdout.write("\r\x1b[K")
    if not args.no_internet:
        res["down"] = run_transfer("down", args.streams, args.seconds, args.bind, args.plan, pingers, quiet)
        if not quiet:
            print("  " + c("↓ download", "acc", True) + "   " + c(f"{res['down']['mbps']:.1f} Mbps", "acc", True) + c(f"   peak {res['down']['peak']:.0f}", "dim"))
        if not args.no_upload:
            res["up"] = run_transfer("up", args.streams, args.seconds, args.bind, args.plan, pingers, quiet)
            if not quiet:
                print("  " + c("↑ upload  ", "acc2", True) + "   " + c(f"{res['up']['mbps']:.1f} Mbps", "acc2", True) + c(f"   peak {res['up']['peak']:.0f}", "dim"))
    for p in pingers.values():
        p.stop()
    return res


def speed_verdict(res, args, ctx):
    plan = args.plan
    link = ctx["link"]
    v = []
    d = (res.get("down") or {}).get("mbps")
    u = (res.get("up") or {}).get("mbps")
    if plan and d is not None:
        practical = plan * 0.94
        pct = d / practical
        if pct >= 0.9:
            v.append(("good", f"MAXED: download {d:.0f} Mbps = {d / plan * 100:.0f}% of the {plan} Mbps plan (~{practical:.0f} is the real-world TCP ceiling)"))
        elif pct >= 0.7:
            v.append(("warn", f"CLOSE: download {d:.0f} Mbps = {d / plan * 100:.0f}% of plan"))
        else:
            v.append(("bad", f"UNDER: download {d:.0f} Mbps = {d / plan * 100:.0f}% of the {plan} Mbps plan"))
        if u is not None and args.up_plan:
            v.append(("good" if u >= args.up_plan * 0.85 else "warn", f"upload {u:.0f} Mbps = {u / args.up_plan * 100:.0f}% of {args.up_plan} Mbps"))
        if link and link < plan:
            v.append(("bad", f"bottleneck: this host's link is {link:.0f} Mbps ({ctx['kind']}). It can't show a {plan} Mbps line: test from a wired 1G+ host"))
        elif link and link < plan * 1.1 and pct >= 0.85:
            v.append(("info", f"host link {link:.0f} Mbps ≈ plan: you are at the NIC limit too; a 2.5G NIC/port would prove the line has headroom"))
    for k in ("down", "up"):
        r = res.get(k) or {}
        if r.get("cpu", 0) > 0.9:
            v.append(("warn", f"{k}: test client used {r['cpu'] * 100:.0f}% CPU: this machine may be the limit (try --streams 16 or iperf3)"))
        if r.get("errors"):
            v.append(("warn", f"{k}: {r['errors']} stream errors ({', '.join(r['err_kinds'])})"))
    gi, gl = res["idle"].get("gateway"), med(((res.get("down") or {}).get("loaded") or {}).get("gateway", []))
    ii, il = res["idle"].get("internet"), med(((res.get("down") or {}).get("loaded") or {}).get("internet", []))
    if gl is not None and gi is not None and gl - gi > 30:
        v.append(("warn", f"LAN latency rises {gi:.0f}→{gl:.0f} ms under load: congestion between this host and the gateway (Wi-Fi / switch)"))
    if il is not None and ii is not None and (il - ii) > 60 and not (gl is not None and gi is not None and gl - gi > 30):
        v.append(("warn", f"bufferbloat on the ISP side ({ii:.0f}→{il:.0f} ms): enable SQM / fq_codel on the gateway WAN"))
    return v


def cmd_speed(args):
    routes = default_routes()
    ifs = interfaces()
    gif = args.iface or (routes[0]["iface"] if routes else None)
    gw = next((r["gateway"] for r in routes if r["iface"] == gif), routes[0]["gateway"] if routes else None)
    gi = ifs.get(gif, {})
    w = wifi_info(gif) if gi.get("kind") == "wifi" else {}
    link = gi.get("speed") or w.get("tx_rate")
    if IS_WSL and gw and ip_class(gw) == "private" and ipaddress.ip_address(gw) in ipaddress.ip_network("172.16.0.0/12"):
        link = None  # WSL2 NAT: virtual 10G link, the real NIC is on the Windows side
    if args.bind is None and args.iface and gi.get("ipv4"):
        args.bind = gi["ipv4"][0].split("/")[0]
    ctx = {"gw": gw, "gif": gif, "link": link, "kind": gi.get("kind", "?")}
    if not args.json:
        banner("bandwidth / ISP plan check")
    pub = {} if args.no_internet else public_info(args.bind)
    if not args.json:
        W = min(term()[0], 110)
        body = [kv("interface", c(gif or "?", "fg", True) + c(f"  {gi.get('kind', '')}", "cy") + (c(f"  {w.get('ssid')}", "dim") if w.get("ssid") else "")
                   + (c(f"  bound to {args.bind}", "warn") if args.bind else "")),
                kv("host link", (c(f"{link:.0f} Mbps", "fg", True) if link else c("unknown", "dim"))
                   + (c("  (Wi-Fi PHY rate: real throughput ≈ 50-70% of it)", "dim") if gi.get("kind") == "wifi" else "")
                   + (c(f"   ⚠ below the {args.plan} Mbps plan", "bad", True) if link and args.plan and link < args.plan else "")),
                kv("gateway", c(gw or "?", "cy")),
                kv("isp", c(pub.get("org") or "?", "acc2", True) + c(f"   public {pub.get('ip') or '?'}", "dim")),
                kv("plan", (c(f"{args.plan} Mbps", "fg", True) + (c(f" / {args.up_plan} up", "dim") if args.up_plan else "")) if args.plan else c("not set (--plan 1000)", "dim")),
                kv("method", f"{args.streams} parallel HTTPS streams × {args.seconds}s each way (Cloudflare edge)" + (f" + iperf3 to {args.iperf}" if args.iperf else ""))]
        print("\n".join(panel("LINE UNDER TEST", body, W)))
        print()
    rounds = 0
    try:
        while True:
            rounds += 1
            res = speed_once(args, ctx, quiet=args.json)
            res["isp"] = pub.get("org")
            res["public_ip"] = pub.get("ip")
            res["verdict"] = speed_verdict(res, args, ctx)
            if args.json:
                print(json.dumps(res, default=str))
            else:
                print_speed(res, args, ctx)
            if args.log:
                log_speed(args.log, res, ctx, args)
                if not args.json:
                    print(c(f"  logged to {args.log}", "dim"))
            if not args.every:
                break
            nxt = time.time() + args.every * 60
            while time.time() < nxt:
                left = int(nxt - time.time())
                if TTY and not args.json:
                    sys.stdout.write("\r  " + c(f"round {rounds} done · next test in {left // 60:02d}:{left % 60:02d} · Ctrl-C to stop", "dim") + "\x1b[K")
                    sys.stdout.flush()
                time.sleep(1)
            if TTY and not args.json:
                sys.stdout.write("\r\x1b[K")
    except KeyboardInterrupt:
        print("\n  " + c("stopped", "dim"))


def print_speed(res, args, ctx):
    W = min(term()[0], 110)
    plan = args.plan
    d, u = res.get("down"), res.get("up")
    body = []
    gw = max(10, W - 50)
    for r, lab, key, pl in ((d, "download", "acc", plan), (u, "upload", "acc2", args.up_plan or plan)):
        if not r:
            continue
        ref = pl or max(r["peak"], r["mbps"], 1)
        body.append(c(f"{lab:<9}", key, True) + pad(c(f"{r['mbps']:.1f}", key, True), 8, True) + c(" Mbps  ", "dim")
                    + bar(r["mbps"] / ref, gw, key, "pink") + (c(f" {r['mbps'] / pl * 100:4.0f}%", "fg", True) if pl else ""))
        body.append(c(" " * 9 + f"peak {r['peak']:.0f} · {hbytes(r['bytes'])} moved · cpu {r['cpu'] * 100:.0f}% · server {r.get('colo') or (d or {}).get('colo') or '?'}", "dim")
                    + "  " + spark([x for x in r["series"]], 24, hi=max(r["series"] or [1])))
    if res.get("iperf"):
        ip = res["iperf"]
        if ip.get("error") and not ip.get("down"):
            body.append(c("iperf3   ", "cy", True) + c(ip["error"], "warn"))
        else:
            body.append(c("iperf3   ", "cy", True) + f"↓ {ip.get('down') or 0:.0f} Mbps   ↑ {ip.get('up') or 0:.0f} Mbps" + c(f"   LAN, to {args.iperf}", "dim"))
    body.append("")
    for n in ("gateway", "internet"):
        idle = res["idle"].get(n)
        ld = med(((d or {}).get("loaded") or {}).get(n, []))
        lu = med(((u or {}).get("loaded") or {}).get(n, []))
        if idle is None and ld is None:
            continue
        g, gk = bloat_grade(idle, max(x for x in (ld, lu, idle) if x is not None))
        body.append(c(f"{n:<9}", "cy") + f"idle {c(ms(idle), lat_rgb(idle, 5, 60), True)}   under ↓ load {c(ms(ld), lat_rgb(ld, 10, 100))}   under ↑ load {c(ms(lu), lat_rgb(lu, 10, 100))}"
                    + "   " + c(" bufferbloat ", "dim") + c(f" {g} ", gk, True))
    if res["verdict"]:
        body.append("")
        for sev, txt in res["verdict"]:
            body += wrapped(chip({"good": "good", "warn": "med", "bad": "high", "info": "info"}[sev]), txt, W - 4)
    print("\n".join(panel("RESULT", body, W, sub=res["time"])))
    print()


def log_speed(path, res, ctx, args):
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["time", "iface", "isp", "public_ip", "plan_mbps", "down_mbps", "up_mbps", "down_peak", "up_peak", "pct_of_plan",
                        "idle_gw_ms", "idle_inet_ms", "loaded_inet_ms", "bufferbloat", "iperf_down", "iperf_up"])
        d, u = res.get("down") or {}, res.get("up") or {}
        il = med((d.get("loaded") or {}).get("internet", []))
        w.writerow([res["time"], ctx["gif"], res.get("isp") or "", res.get("public_ip") or "", args.plan or "",
                    f"{d.get('mbps', 0):.1f}" if d else "", f"{u.get('mbps', 0):.1f}" if u else "",
                    f"{d.get('peak', 0):.0f}" if d else "", f"{u.get('peak', 0):.0f}" if u else "",
                    f"{d['mbps'] / args.plan * 100:.0f}" if d and args.plan else "",
                    f"{res['idle'].get('gateway') or ''}", f"{res['idle'].get('internet') or ''}", f"{il or ''}",
                    bloat_grade(res["idle"].get("internet"), il)[0],
                    f"{(res.get('iperf') or {}).get('down') or ''}", f"{(res.get('iperf') or {}).get('up') or ''}"])


# ─────────────────────────────────────────────── cli ──
HELP = """
{logo}
  {usage}  netaudit [command] [options]

  {cmds}
    {a}           full audit: host, interfaces, Wi-Fi, gateway services, DNS, ISP path, LAN devices, findings + score
    {l}           live dashboard: throughput vs plan, gateway latency, bandwidth per app and per remote host
                      on a router (UDM / Linux gateway) it switches to gateway mode: every WAN vs its plan,
                      every device's pulled/sent bytes, top flows (reads conntrack counters, no sniffing)
    {s}           speed test through the gateway: multi-stream, % of ISP plan, bufferbloat, bottleneck hints
    {d}           LAN device discovery: ARP + ping sweep, vendor, names, open ports

  {opts}
    --plan MBPS           your ISP plan, e.g. 1000 (live + speed show % of plan, audit flags slow host links)
                          gateway mode: per WAN, e.g. --plan eth9=1000,eth8=500
    --duration SEC        live: stop after SEC (unattended, with --log); prints session totals per device
    --interval SEC        live gateway: sample every SEC (default 1; use 2 on very busy routers)
    --top N               rows in the session totals table (default 25)
    --host-view           live on a router: show this box's own apps instead of gateway mode
    --up-plan MBPS        upload plan if different (speed)
    --iface IF            use this interface (multi-WAN / several NICs); speed binds to its IP
    --bind IP             source IP for speed tests (pick the WAN when policy routing by source)
    --streams N           parallel streams for speed (default 8; 16 for multi-gig)
    --seconds N           seconds per direction (default 10)
    --every MIN           speed: repeat every MIN minutes (observe a line over hours/days)
    --log FILE.csv        speed: append each result; live: one row per second
    --iperf HOST          speed: also run iperf3 to HOST (e.g. a gateway running iperf3 -s) = pure LAN test
    --sniff IF            live (Linux, sudo): per-device bandwidth of EVERY device seen on IF
                          (run on the gateway or a switch mirror/SPAN port of the ISP link)
    --quick               audit: no sweep / port checks       --offline   audit: no internet lookups
    --json                machine readable output             --out FILE  audit: save plain-text report

  {ex}
    netaudit                                     audit everything
    netaudit speed --plan 1000                   is the 1 Gbps ISP really 1 Gbps?
    netaudit speed --plan 1000 --every 30 --log isp3.csv      observe it all day
    netaudit live --plan 1000                    who is using the bandwidth right now
    sudo netaudit live --sniff eth1 --plan 1000  per-device usage from a mirror port
    netaudit live --plan eth9=1000               on the UDM: every device, every WAN
    netaudit live --duration 3600 --log udm.csv  on the UDM: record 1 hour, totals per device
"""


def show_help():
    print(HELP.format(logo="  " + grad("▌ N E T A U D I T ▐", bold=True) + c(f"  v{VERSION} · made by aning", "dim"),
                      usage=c("usage", "acc", True), cmds=c("commands", "acc", True), opts=c("options", "acc", True), ex=c("examples", "acc", True),
                      a=c("audit  ", "acc2", True), l=c("live   ", "acc2", True), s=c("speed  ", "acc2", True), d=c("devices", "acc2", True)))


def main():
    if any(a in ("-h", "--help", "help") for a in sys.argv[1:]):
        show_help()
        return
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("cmd", nargs="?", default="audit", choices=["audit", "live", "gateway", "speed", "devices"])
    ap.add_argument("--plan")
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--duration", type=float)
    ap.add_argument("--top", type=int, default=25)
    ap.add_argument("--host-view", action="store_true")
    ap.add_argument("--up-plan", type=int)
    ap.add_argument("--iface")
    ap.add_argument("--bind")
    ap.add_argument("--streams", type=int, default=8)
    ap.add_argument("--seconds", type=int, default=10)
    ap.add_argument("--every", type=float)
    ap.add_argument("--log")
    ap.add_argument("--iperf")
    ap.add_argument("--sniff")
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--no-upload", action="store_true")
    ap.add_argument("--no-internet", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args()
    args.plan_map = args.plan
    if args.plan:
        vals = [int(v) for v in re.findall(r"\d+", str(args.plan).split("=")[-1] if "=" not in str(args.plan) else ",".join(x.partition("=")[2] for x in str(args.plan).split(",")))]
        args.plan = max(vals) if vals else None
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        {"audit": cmd_audit, "live": cmd_live, "gateway": cmd_live, "speed": cmd_speed, "devices": cmd_devices}[args.cmd](args)
    except KeyboardInterrupt:
        sys.stdout.write("\x1b[?25h" if TTY else "")
        print()


if __name__ == "__main__":
    main()
