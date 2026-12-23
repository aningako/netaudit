# netaudit

Network audit + bandwidth observer for the terminal. One Python file, standard library only.
Runs on macOS, Linux (Kali, Ubuntu, WSL) and FreeBSD / pfSense. made by aning.

```
netaudit                  full audit: host, interfaces, Wi-Fi, gateway services, DNS, ISP path, LAN devices, findings + score
netaudit live             live dashboard: throughput vs plan, gateway latency, bandwidth per app + per remote host
netaudit speed            multi-stream speed test through the gateway: % of ISP plan, bufferbloat, bottleneck hints
netaudit devices          LAN devices: ARP + ping sweep, vendor, names, open ports
```

## checking a 1 Gbps ISP line

```
netaudit speed --plan 1000                               one test: % of plan + verdict
netaudit speed --plan 1000 --every 30 --log isp3.csv     test every 30 min, keep a CSV (Ctrl-C to stop)
netaudit live --plan 1000 --log isp3-live.csv            who uses the line right now, logged per second
sudo netaudit live --sniff eth1 --plan 1000              per-device usage of EVERY device (Linux)
```

- Test from a **wired** host with a 1G (better 2.5G) NIC. Wi-Fi or a 100M port can never show 1 Gbps;
  the tool flags this. ~940 Mbps is the real TCP ceiling of a 1 Gbps line, so "MAXED" starts there.
- `--iface` / `--bind` pick the WAN when a box has several NICs or policy routing by source IP.
- `--iperf HOST` adds a pure LAN test against an `iperf3 -s` server (pfSense has an iperf package).
- `--sniff IF` (Linux + sudo) counts every frame on IF per MAC: run it on the gateway or on a switch
  mirror/SPAN port of the ISP link to see every device. Python is approximate at full line rate.
- Speed tests use Cloudflare's speed endpoints (8 parallel HTTPS streams, 10 s each way, first 2 s ignored).

## on the gateway (UDM Pro / any Linux router)

Run `netaudit live` on the router itself and it switches to **gateway mode** (no sniffing, reads the
kernel's conntrack byte counters, ~16% of one core on a UDM Pro with 4k flows):

```
netaudit live --plan eth9=1000,eth8=500          every WAN vs its plan + every device + top flows
netaudit live --duration 3600 --log udm.csv         record 1 hour unattended; writes udm.totals.csv
```

- every WAN (policy-routed multi-WAN too): live ↓/↑, % of plan, latency to each ISP's next hop
- every device: name (DHCP leases), vendor, which WAN, current ↓/↑, total pulled / sent
- top flows: which device pulls from which server right now
- coverage %: device totals vs WAN counters (hardware offload can hide flows from conntrack)
- counts LAN ↔ internet only; inter-VLAN traffic is skipped

## on pfSense

```
python3.11 netaudit.py                                   audit (pf, WANs, VLANs, OpenVPN, gateway, DNS)
python3.11 netaudit.py live --plan WAN_GW=1000           every WAN gateway vs its plan, latency + loss from dpinger
sudo python3.11 netaudit.py live                         + every device and top flows (reads pf states, needs root)
```

WANs are found from pfSense's gateway monitors (`/var/run/dpinger_*`), so `--plan` takes the gateway
name or the interface (`--plan WAN_GW=1000,ix2=500`). Without root you get WAN throughput, latency and
loss; per-device usage needs `pfctl`, i.e. sudo.

## options

`--plan MBPS` `--up-plan MBPS` `--iface IF` `--bind IP` `--streams N` `--seconds N` `--every MIN`
`--log FILE.csv` `--iperf HOST` `--sniff IF` `--quick` `--offline` `--json` `--out FILE` · `netaudit -h`

Run with sudo for full process names, firewall rules and all sockets.
