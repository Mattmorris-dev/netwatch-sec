<p align="center">
  <img src="https://raw.githubusercontent.com/Mattmorris-dev/netwatch-sec/main/docs/banner.png" alt="NetWatch — all-in-one network security dashboard" width="100%">
</p>

# NetWatch

[![PyPI version](https://img.shields.io/pypi/v/netwatch-sec.svg)](https://pypi.org/project/netwatch-sec/)
[![Downloads](https://static.pepy.tech/badge/netwatch-sec)](https://pepy.tech/project/netwatch-sec)
[![Downloads/month](https://static.pepy.tech/badge/netwatch-sec/month)](https://pepy.tech/project/netwatch-sec)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Flask](https://img.shields.io/badge/Flask-3.1+-000000?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Raspberry Pi](https://img.shields.io/badge/Raspberry%20Pi-A22846?logo=raspberrypi&logoColor=white)](https://www.raspberrypi.org/)
[![Linux](https://img.shields.io/badge/Linux-FCC624?logo=linux&logoColor=black)](https://www.linux.org/)
[![Parrot OS](https://img.shields.io/badge/Parrot%20OS-15CDCA?logo=parrotsecurity&logoColor=white)](https://www.parrotsec.org/)
[![Kali](https://img.shields.io/badge/Kali-557C94?logo=kalilinux&logoColor=white)](https://www.kali.org/)
[![Platform: Debian](https://img.shields.io/badge/platform-debian-A81D33?logo=debian&logoColor=white)](https://www.debian.org/)
[![Tests](https://img.shields.io/badge/tests-2749-brightgreen.svg)](tests/)
[![Version](https://img.shields.io/badge/version-1.6.2-blue.svg)](CHANGELOG.md)
[![Status: Active](https://img.shields.io/badge/status-active-brightgreen.svg)]()
[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-FFDD00?logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/pr0xy_22)

**All-in-one network security dashboard** — deploy honeypots, capture traffic, run OSINT, find known CVEs, scan targets, block threats, and forward alerts over mesh radio. One command, real-time.

```
sudo netwatch
```

NetWatch turns any Linux box into a full network security sensor. It deploys 4 honeypot services that lure and log attackers, sniffs all traffic on your interface with raw sockets and tshark, auto-enriches every IP with geolocation and threat scoring, and gives you 100+ commands to investigate, track, and block threats — all from a single terminal or browser.

Built for Raspberry Pi, Kali, Parrot OS, and any Debian-based Linux. A few Python modules, no microservices, no cloud dependency. Docker is optional.

---

## How It Works

1. **Launch** — `sudo netwatch` starts everything: 4 honeypots bind their ports, raw socket sniffer attaches to your interface, tshark begins protocol analysis, ARP monitor discovers devices, web dashboard opens on :9090
2. **Capture** — Every packet is parsed for source/destination IPs, ports, protocols, and DNS queries. Honeypots log credentials, commands, file uploads, and malware download attempts
3. **Enrich** — Every IP is scored, and re-scored as its behaviour changes, from port behaviour, known bad ports and scan patterns. Run OSINT commands to add geolocation, WHOIS, abuse reports and ASN data, and `cve` to find known vulnerabilities in the services a host runs
4. **Respond** — Block attackers with iptables, tag and watchlist IPs, run deep nmap scans, capture payloads, export reports. Forward critical alerts over LoRa mesh radio for off-grid monitoring
5. **View** — Full-screen TUI with 16 tabs, or browser dashboard with live charts, clickable IPs, 5 color themes, and CRT scanline effects

---

## Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                     NETWATCH v1.6.2                          │
├──────────────────────────────────────────────────────────────┤
│  TERMINAL UI (TUI)        │  WEB DASHBOARD (:9090)           │
│  Full-screen ANSI         │  Flask + SSE live updates        │
│  16 tabs, console mode    │  5 themes, CRT scanlines         │
│  Tab/number key nav       │  Charts, clickable IPs, API      │
├──────────────────────────────────────────────────────────────┤
│  HONEYPOTS                │  TRAFFIC MONITORING              │
│  HTTP :8080 (NVR panel)   │  Raw socket sniffer              │
│  Telnet :2323 (DVR)       │  tshark protocol analysis        │
│  FTP :2121 (bait files)   │  tcpdump PCAP recording          │
│  RTSP :8554 (camera)      │  ARP device discovery            │
├──────────────────────────────────────────────────────────────┤
│  SCANNING & RECON         │  OSINT (16 tools)                │
│  nmap integration         │  GeoIP, WHOIS, DNS enum          │
│  Port scanning            │  SSL/TLS, HTTP headers           │
│  CVE lookup (NVD + KEV)   │  Abuse/ASN, cert transparency    │
│  Stealth (Tor) mode       │  Tech fingerprinting, speedtest  │
├──────────────────────────────────────────────────────────────┤
│  DEFENSE                  │  MESH RADIO                      │
│  iptables blocking        │  Meshtastic LoRa support         │
│  Threat scoring           │  Alert forwarding                │
│  Watchlists & tagging     │  Two-way messaging               │
└──────────────────────────────────────────────────────────────┘
```

## Install

Needs **Python 3.11 or later** (`python3 --version`). Raspberry Pi OS Bookworm, Debian 12, Ubuntu 24.04, Kali and Parrot ship it.

**One-liner (fastest):**
```bash
curl -fsSL https://raw.githubusercontent.com/Mattmorris-dev/netwatch-sec/main/install.sh | bash
```
Installs the `netwatch` CLI (via pipx when present), reports any missing capture
tools, and prints next steps. Runs passively without root.

**Quick install (from PyPI):**
```bash
sudo apt install -y nmap tshark tcpdump traceroute iproute2 iptables \
                    openssl curl dnsutils whois psmisc arp-scan tor proxychains4
pipx install netwatch-sec
sudo netwatch
```

**From source:**
```bash
# System tools (one-shot — covers all commands NetWatch shells out to)
sudo apt install -y nmap tshark tcpdump traceroute iproute2 iptables \
                    openssl curl dnsutils whois psmisc arp-scan \
                    tor proxychains4

# Python deps
pip3 install -r requirements.txt

# Optional features
pip3 install graphene flask-graphql    # GraphQL API at :9090/graphql
pip3 install meshtastic                # LoRa mesh radio alerts
sudo apt install -y speedtest-cli      # `speed` command
sudo apt install -y wireguard-tools openvpn   # `vpn` (either one, for the servers you use)

# Install launcher system-wide
chmod +x netwatch-start.sh
sudo ln -s $(pwd)/netwatch-start.sh /usr/local/bin/netwatch
```

**Docker (one-liner):**
```bash
docker run -d --name netwatch --restart unless-stopped \
  --network host --cap-add NET_ADMIN --cap-add NET_RAW \
  -e NETWATCH_TELNET_PORT=23 -e NETWATCH_FTP_PORT=21 \
  -e NETWATCH_HTTP_PORT=80 -e NETWATCH_RTSP_PORT=554 \
  -v netwatch-logs:/app/logs \
  ghcr.io/mattmorris-dev/netwatch-sec:latest eth0
```
This runs headless: honeypots on standard ports (23/21/80/554) + the web dashboard on `:9090`. System tools (nmap, tshark, tcpdump, …) are baked into the image. Multi-arch — works on x86-64 and ARM64 (Raspberry Pi). Swap `eth0` for your capture interface.

Or with Compose:
```bash
docker compose up -d        # uses docker-compose.yml
docker compose logs -f      # watch attacks
```

Watch the attack feed (clean JSON, one line per hit):
```bash
docker exec netwatch tail -f /app/logs/all_events.json
```

> `--network host` and the `NET_ADMIN`/`NET_RAW` caps let NetWatch bind privileged ports and capture traffic. Host networking is Linux-only; on macOS/Windows drop `--network host` and publish ports with `-p` instead (capture features are limited there).

**Verify your install:** start NetWatch and run `doctor` (aliases `deps`/`check`) at the prompt — it lists every required Python package and system tool with present/missing status, flags passive (non-root) mode, and tells you what to install for anything missing.

## Quick Start

```bash
# Random token each launch (default — more secure)
sudo netwatch

# Persistent token across restarts (requires NETWATCH_FIXED_TOKEN env var)
export NETWATCH_FIXED_TOKEN=$(openssl rand -hex 24)
sudo -E netwatch --fixed-token

# Specific interface
sudo netwatch eth0
```

On launch a redacted token preview is printed (`ABCDEF…WXYZ`) and the full token is written to `~/.config/netwatch/token` (mode 0600). Use it to log into the web dashboard at `http://<your-ip>:9090`.

Both TUI and web UI launch together — one command runs everything.

### Key & token rotation

From the TUI prompt:

| Command | Effect |
|---------|--------|
| `rotate-key` | Generate a new Fernet key — invalidates all active web sessions. Persisted to `~/.config/netwatch/web.key`. |
| `rotate-token` | Generate a new auth token — invalidates all sessions. Re-written to `~/.config/netwatch/token` (0600). |

### Honeypot ports

Defaults bind to high ports so root isn't required: HTTP `:8080`, Telnet `:2323`, FTP `:2121`, RTSP `:8554`. To move to the standard ports (needs `CAP_NET_BIND_SERVICE` or root), save them once and restart:

```bash
sudo netwatch config set http-port 80
sudo netwatch config set telnet-port 23
sudo netwatch config set ftp-port 21
sudo netwatch config set rtsp-port 554
```

`NETWATCH_HTTP_PORT` and the other variables still work and win over the saved value. Internet-facing scanners hit the standard ports — non-standard ports stay invisible to most drive-by traffic.

On a cloud server, also open the honeypot ports in the provider's firewall (for example a DigitalOcean Cloud Firewall). A port that the firewall drops never reaches NetWatch. Do **not** open `:9090`; reach the dashboard through an SSH tunnel or the Cloudflare tunnel.

### CVE lookup

`cve <ip>` runs an nmap version scan, matches every product version it finds against the [NVD](https://nvd.nist.gov/) CVE API, and lists the results with entries from the CISA Known Exploited Vulnerabilities catalog first. Results are cached for 24 hours in `cve_cache.json` in the config directory. It needs outbound HTTPS to `services.nvd.nist.gov` only.

```bash
sudo netwatch config set nvd-key <key>   # optional, free key from nvd.nist.gov: 10x faster lookups
```

The match is by version string. A distribution can fix a CVE and keep the version number, so confirm a finding before you act on it.

### Saved settings

Settings are saved with one command, so you do not need environment variables or `sudo -E`:

```
config                               show every setting and where its value comes from
config set nvd-key <key>             save a setting (takes effect at once unless it says "restart")
config unset nvd-key                 remove it
```

From the shell, use the same user that starts NetWatch: `sudo netwatch config set nvd-key <key>`.

| Name | Purpose |
|------|---------|
| `whitelist` | Addresses that skip threat scoring: `198.51.100.7,203.0.113.` (a trailing `.` is a prefix). The shipped list holds loopback and large CDN ranges only. |
| `nvd-key` | NVD API key for `cve` (free; raises the rate limit). |
| `ipinfo-token` | [IPinfo Lite](https://ipinfo.io/lite) token (free). Geo lookups then use HTTPS and **commercial use is allowed with attribution**. It gives country and ASN only: no city, ISP detail or proxy flags. |
| `ipapi-key` | ip-api.com paid key: HTTPS and full detail. Used before `ipinfo-token` when both are set. |
| `mesh-port`, `mesh-timeout` | Serial device of the Meshtastic radio, and seconds to wait for its config. |
| `vpn-lan` | Private LAN ranges the VPN kill switch keeps open: `192.168.1.0/24,fd00::/8`. Unset, it uses this machine's own LAN. |
| `http-port`, `telnet-port`, `ftp-port`, `rtsp-port`, `retention-days` | Honeypot ports and log retention (restart to apply). |

With no `ipinfo-token` and no `ipapi-key`, geo lookups use the free ip-api.com endpoint: plain HTTP, 45 requests a minute, **non-commercial use only**.

The file is `settings.env` in the config directory (mode 0600). A `NETWATCH_*` variable in the real environment wins over the file. Settings that change who can log in or which program is run (token, tier, `NETWATCH_WEB_ALLOW`, binary paths) cannot be saved there on purpose; give those on the command line.

Geo data from IPinfo Lite is licensed CC BY-SA 4.0: [IP address data powered by IPinfo](https://ipinfo.io).

### Replay tunables

Same-IP telnet attempts roll up into one aggregated session (`all_<ip>`) so a scanner banging your honeypot all day shows as one entry instead of fifty. Inside the timeline, `── ATTEMPT N (timestamp UTC) ──` markers separate bursts. Tune the burst threshold with:

```bash
NETWATCH_TELNET_GAP_SEC=86400 sudo -E netwatch   # one marker per day (default: 300 = 5 min)
```

Individual per-attempt sessions remain loadable via their original `<ip>_HHMMSS` id for drill-down.

### CrowdSec auto-ban (optional)

If [`cscli`](https://docs.crowdsec.net/) is installed on the host, every honeypot capture (`credential`, `telnet`, `ftp`, `rtsp`, `malware_attempt`, `ftp_upload`, `telnet_cmd`) automatically calls `cscli decisions add` with a 4h ban. The CrowdSec firewall bouncer enforces the drop via ipset, so the rule count never blows up. Same-IP events within 60s are deduped. Set `NETWATCH_AUTODEFEND=0` to disable. With no CrowdSec installed, the hook silently no-ops.

Install on Debian:

```bash
curl -s https://install.crowdsec.net | sudo sh
sudo apt install -y crowdsec crowdsec-firewall-bouncer-iptables
sudo systemctl enable --now crowdsec crowdsec-firewall-bouncer
```

Whitelist your operator IP so you don't ban yourself — add `/etc/crowdsec/parsers/s02-enrich/whitelists.yaml`:

```yaml
name: netwatch/operator-whitelist
whitelist:
  reason: "operator home"
  ip: ["<your-public-ip>"]
```

## Session Replay

```bash
sudo netwatch                                          # capture starts immediately
python tools/synth_ftp_session.py 198.51.100.42        # optional — fake an attacker
# open http://localhost:9090 and click the REPLAY tab
```

Every captured session (FTP, Telnet, HTTP probes) is recorded as a scrubbable timeline. The web player auto-lists sessions; pick one and step through the keystrokes frame by frame. In the TUI, `replay list` shows recent sessions and `replay <idx>` drops into the player.

Player keys: `space` play/pause · `←/→` step · `</>` jump session · `+/-` speed · `Home/End` ends.

## Remote Access

When `cloudflared` is available, NetWatch starts a quick tunnel automatically at launch. The public `*.trycloudflare.com` URL is printed at startup and pinned to the top of the **all** tab on the dashboard so you can copy it without scrolling through alerts.

Console commands (type into the prompt):

| Command | Purpose |
|---------|---------|
| `tunnel` | Reprint the current trycloudflare URL + full web token |
| `restart-tunnel` | Kill cloudflared, spawn a fresh tunnel (new URL) |
| `token` | Reprint the full web token + on-disk path |

```bash
# Manual fallback if cloudflared isn't on $PATH
cloudflared tunnel --url http://localhost:9090

# Or point NetWatch at a non-default cloudflared binary
NETWATCH_CLOUDFLARED_BIN=/opt/cf/cloudflared sudo -E netwatch
```

### Public-IP access (no tunnel)

The web dashboard's IP allowlist defaults to **loopback + RFC1918 + Tailscale (100.64/10)** so a fresh install can't be reached from the open internet by accident. To allow your home/office IP, set `NETWATCH_WEB_ALLOW` to one or more CIDRs:

```bash
# Single host
NETWATCH_WEB_ALLOW=203.0.113.42/32 sudo -E netwatch

# Multiple ranges (comma-separated)
NETWATCH_WEB_ALLOW="203.0.113.42/32,198.51.100.0/24" sudo -E netwatch
```

Invalid CIDRs are skipped with a warning at startup. Token auth still applies — adding an IP only lets the login page render. Pair with `ufw`/`iptables` for defense in depth.

## Termux / non-root (passive mode)

NetWatch runs on Termux (Android) and any non-root environment in **passive mode** — honeypots, OSINT, web dashboard, and nmap connect-scan still work. Features that need raw sockets or kernel access are auto-disabled:

| Feature | Root | Termux / non-root |
|---------|------|-------------------|
| Honeypots (HTTP/Telnet/FTP/RTSP) | ✓ | ✓ |
| Web dashboard + OSINT | ✓ | ✓ |
| nmap (connect / `-sV`) | ✓ | ✓ |
| Raw-socket sniffer / `traffic` | ✓ | — |
| `tshark` / `tcpdump` capture | ✓ | — |
| ARP monitor | ✓ | — |
| `block` / `unblock` (iptables) | ✓ | — |
| nmap SYN scan (`-sS`) | ✓ | — |

```bash
# Termux quick start
pkg install python nmap whois tor
pip install netwatch-sec
netwatch                    # passive mode — no sudo needed
```

## Terminal UI

Three screens, hotkey-toggled. Switching screens keeps your tab and scroll position.

| Screen | Hotkey | Purpose |
|--------|--------|---------|
| **Dashboard** | `F1` | 16 tabs, live host/protocol/honeypot view |
| **Command Line** | `F2` | Full-screen prompt + command output |
| **Console** | `F3` | Full-screen log of tool output |

```
F1 / F2 / F3       Switch screens
1-9, 0             Jump to tab 1-10 (type a tab name for the rest)
Type anything      Open command prompt
Up/Down            History recall
PgUp / PgDn        Scrollback
Home / End         Top / bottom
ESC                Close help overlay
clear              Wipe console buffer
```

### Tabs

`all` · `hosts` · `proto` · `dns` · `honeypot` · `nmap` · `arp` · `alerts` · `osint` · `proxy` · `mesh` · `fleet` · `scan` · `cam` · `hive` · `audit`

Type a tab name at the prompt to open it. Some tabs show data only with a Pro license.

## Web Dashboard

Browser UI on `:9090` with live SSE updates, 5 themes, and CRT scanline effects.

- **Themes**: Terminal Classic, Matrix Green, Midnight Blue, Cyberpunk, Light Mode
- **CRT Scanlines**: Off, Soft, Heavy — retro terminal aesthetic
- **Charts**: Live traffic timeline, protocol distribution, threat breakdown
- **Click any IP** for context menu — scan, geo, whois, traceroute, full recon
- **Resizable output panel** with drag handle
- **Host detail modal** with ports, tags, OSINT results, honeypot activity
- **Keyboard shortcuts**: 1-0 for tabs, `/` to focus command bar, ESC to dismiss

### Security

- Token auth required (auto-generated or `--token <val>` or env var `NETWATCH_TOKEN`)
- Fernet-encrypted session cookies, key persisted at `~/.config/netwatch/web.key`
- Private network access by default (127/10/192.168/100.64); add public CIDRs via `NETWATCH_WEB_ALLOW=cidr,cidr,...`
- CSRF origin validation on all POST endpoints
- Destructive commands disabled via web
- SSRF protection on outbound OSINT (fails closed, private IP rejection)
- Rate limiting: 20 cmd/min, 3 expensive/min per IP
- CIDR max /20 on web scan commands
- Nmap target validation at function entry (regex + flag allowlist)

## Commands

### OSINT (16 tools)

| Command | Description |
|---------|-------------|
| `geo <ip>` | IP geolocation |
| `whois <ip/domain>` | WHOIS lookup |
| `dnsinfo <domain>` | DNS enumeration (A/AAAA/MX/NS/TXT/SOA/CNAME/SRV) |
| `rdns <ip>` | Reverse DNS |
| `ssl <host> [port]` | TLS certificate inspection |
| `secheaders <url>` | Security header audit + grade |
| `techstack <url>` | Web technology fingerprinting |
| `ping <ip> [count]` | Jitter analysis + TTL OS guess |
| `health <target>` | Full profile (ping + SSL + headers + tech + geo + DNS) |
| `etrace <target>` | Enriched traceroute with per-hop GeoIP |
| `portscan <ip>` | Socket-based top 1000 port scan |
| `subnet [cidr]` | Threaded ping sweep |
| `crt <domain>` | Certificate transparency search |
| `headers <url>` | HTTP response headers |
| `asn <ip>` | ASN/BGP info |
| `abuse <ip>` | IP reputation check |
| `speed` | Network speed test (download/upload/ping) |
| `ifinfo` | Local interface info + routing table |

### Scanning

| Command | Description |
|---------|-------------|
| `scan <ip> [preset]` | Nmap scan (quick/syn/udp/ping/full) |
| `deep <ip>` | All ports + vuln scripts |
| `cve <ip\|host>` | Version scan, then known CVEs for each product version — known-exploited first |
| `cve <CVE-id>` / `cve <cpe>` | Look up one CVE, or one product version, in NVD |
| `stealth <ip>` | SYN scan through Tor |
| `recon <ip>` | Full OSINT profile |
| `fullrecon <ip>` | 7-phase recon chain |
| `sweep [cidr]` | ARP + ping + port scan |
| `banner <ip> <port>` | Service banner grab |
| `trace <ip>` | Traceroute |

### Tracking & Capture

Requires root. Disabled automatically in passive mode.

| Command | Description |
|---------|-------------|
| `track <ip> [secs]` | Live packet tail (tshark) |
| `conns <ip>` | TCP conversation capture |
| `sniff <ip> [secs]` | Raw payload capture |
| `trackdns <ip>` | DNS query capture |
| `pcap start/stop` | PCAP recording |

### Defense

| Command | Description |
|---------|-------------|
| `block <ip>` | iptables DROP (root only) |
| `unblock <ip>` | Remove block (root only) |
| `blockall attackers` | Block all honeypot IPs (root only) |
| `diffarp` | ARP table change detection |

### System

| Command | Description |
|---------|-------------|
| `status` | Service info + uptime |
| `dashboard` / `d` | Return to dashboard screen |
| `clear` | Wipe console buffer |
| `help` | Show full reference overlay |
| `help <word>` | Search the reference (`help cve`, `help traceroute`) |
| `config` | Saved settings: API keys, whitelist, ports |
| `doctor` | Check Python packages and system tools |
| `rotate-key` | New Fernet key (invalidates web sessions) |
| `rotate-token` | New web auth token (invalidates sessions) |

### Smart Filters

| Command | Description |
|---------|-------------|
| `top [n]` | Top N talkers |
| `sus` | Suspicious hosts (threat > 0) |
| `new [mins]` | Recently appeared |
| `loud` | Most ports touched |
| `find <pattern>` | Search all data |
| `ports <port>` | Hosts using port |
| `country <CC>` | Filter by country |

### Batch Operations

```
scanall [list]     reconall [list]     geoall [list]     whoisall [list]
```

Lists: `hosts` · `attackers` · `arp` · `nmap` · `watchlist` · `tracked` · `blocked`

Use `@N` to reference IPs by index: `scan @3` scans the 3rd IP in the current list.

### Proxy / Tor

```
proxy add socks5 127.0.0.1:9050    proxy list
proxy test                         proxy rotate
proxy start                        proxy stop
proxy chain [strict|dynamic|random|round_robin] [len]    write proxychains.conf from the list
proxy chain test                   send one request through that chain (needs proxychains4)
```

The chain file is `proxychains.conf` in the config directory (mode 0600). Use it with `proxychains4 -f <file> <command>`. Host names are resolved when the file is written, because proxychains needs numeric addresses. `https` proxies are left out: proxychains cannot use them.

### VPN

Keep a book of VPN servers, switch between them, check for leaks, and block every connection that does not go through the VPN.

```
vpn add <name> wireguard /etc/wireguard/wg0.conf     vpn list
vpn add <name> openvpn /etc/openvpn/client/x.ovpn   vpn rm <name|n>
vpn add <name> nmcli <NetworkManager connection>
vpn up <name|n>        connect, then check for leaks     vpn down
vpn next               the next server; skips servers that fail
vpn check              public IPv4 + IPv6, and the route to your DNS servers
vpn killswitch on [cidr ...] [allow-dns]             vpn killswitch off
vpn reset              emergency: kill switch off + VPN down
vpn auto <minutes>|off rotate on a timer, with jitter (Pro)
```

- **Needs root** for WireGuard, OpenVPN and the kill switch (`nmcli` servers can run without it). Install `wireguard-tools` or `openvpn`.
- **Config files are checked before use.** wg-quick and openvpn run `PostUp` / `up` commands from the file as root, so a file is used only if it is a plain file (not a link) owned by root or by you that nobody else can write. NetWatch shows a warning when a file runs commands.
- **Leak check** after each connect: your public IPv4 and IPv6 are compared with the addresses you had without the VPN, and the route to each DNS server must use the tunnel.
- **Kill switch** (`iptables` and `ip6tables`, chain `NETWATCH-VPN`): only the tunnel, the VPN server addresses, loopback, DHCP / IPv6 neighbour discovery and your LAN ranges are allowed out. Replies to connections that other machines open to this one still work (SSH, the honeypots, the web dashboard on the LAN). Connections this machine opened **before** the switch went on are cut, so they cannot continue outside the VPN. DNS to the LAN is blocked unless you add `allow-dns` (your VPN config must then set a DNS server). Changing the server list rebuilds the rules without a gap.
- **The kill switch stays on when NetWatch exits.** Without a VPN you then have no internet. Remove it with `vpn killswitch off`, or from a shell: `sudo netwatch vpn reset`.
- It covers this machine's own traffic, not traffic it forwards for Docker containers, VMs or other devices.
- **From the web dashboard** you can read `vpn`, `vpn list` and `vpn check`. Changes run on the NetWatch console only: a wrong move could cut the remote session (a Cloudflare tunnel is an outbound connection).
- From a shell: `sudo netwatch vpn ...` runs the same commands without the app.

### Mesh Radio

```
mesh connect [/dev/ttyACM0]     mesh disconnect     mesh status
mesh send <text>     mesh nodes     mesh alert on/off
```

The radio connects in the background at start-up. If it does not connect, `mesh status` shows the reason (permission, port in use, no answer, not found). For a permission error, add your user to the `dialout` group or run with `sudo`. Save the port with `config set mesh-port /dev/ttyACM0`.

### Alerts (Discord / Slack / webhook)

```
alert set <https-webhook-url>     alert test     alert off
```

`alert test` sends one message and, if it fails, prints the reason (HTTP status, DNS or network).

## Honeypots

| Service | Port | Captures |
|---------|------|----------|
| **HTTP NVR Panel** | 8080 | Credentials, session tokens, API probes |
| **Telnet DVR** | 2323 | Login attempts, shell commands, malware downloads |
| **FTP Bait Server** | 2121 | Credentials, keystroke logs, file uploads (max 10MB) |
| **RTSP Camera** | 8554 | Auth probes, stream requests |

All events logged to JSON with ANSI-stripped, sanitized data. Connection limits per service (50 max). FTP has path traversal protection and filename sanitization.

### Session replay → GIF

Turn any FTP session log into a watchable asciinema cast and GIF:

```bash
python3 tools/replay_to_gif.py logs/ftp_session_<ip>_<ts>.log demo.gif
```

Real attacker cadence preserved, idle stalls compressed. Requires [`agg`](https://github.com/asciinema/agg) for the GIF step.

## GraphQL API

Available at `:9090/graphql` when `graphene` is installed.

```graphql
{ hosts(minThreat: 10, limit: 20) { ip hostname threatScore tags } }
{ honeypotEvents(service: "telnet") { time ip summary } }
mutation { runCommand(cmd: "geo 8.8.8.8") { output } }
```

## Testing

```bash
python3 -m pytest tests/ -q
# 2881 tests, ~90s on a Pi 5
```

Lint (CI threshold `--fail-under=9.0`):

```bash
pylint $(git ls-files '*.py') --fail-under=9.0
```

## Security Model

- All subprocess calls use argument lists, never `shell=True`
- Nmap target regex validation at function entry + flag allowlist
- ANSI escape stripping on all logged data (log injection prevention)
- FTP upload path traversal blocked via `os.path.realpath` checks
- FTP data connection synchronized with `threading.Event`
- Session stores bounded with TTL eviction
- Log rotation at 50MB
- SSRF protection: private IP rejection on outbound OSINT, fails closed on DNS errors
- PTR records never trusted for security decisions
- Flask secret keys randomized per startup
- Fernet-encrypted web cookies — no plaintext fallback
- Thread-safe rendering with RLock synchronization
- GraphQL query complexity limited (depth 7, aliases 10, length 4000)
- Web API rate limiting: 20 cmd/min, 3 expensive/min per IP
- CIDR max /20 on web scan commands
- VPN configs used only when root- or user-owned and not writable by others; VPN changes are console-only, never from the web

## Requirements

| Component | Details |
|-----------|---------|
| **OS** | Linux (Debian, Ubuntu, Raspbian, Parrot, Kali) — also runs on Termux (Android) in passive mode |
| **Python** | 3.11+ |
| **Root** | Recommended (raw sockets, iptables, sub-1024 binding). Non-root and Termux run in passive mode (honeypots, OSINT, web, nmap connect-scan). |
| **System** | nmap, tshark, tcpdump, traceroute (more for optional commands: see Install) |
| **Python** | flask, requests, python-whois, dnspython, markupsafe, cryptography |
| **Optional** | graphene, flask-graphql, meshtastic, speedtest-cli |

Tested on Raspberry Pi 5, Parrot OS, and Termux (Android, passive mode).

## Deploy

```bash
git clone https://github.com/Mattmorris-dev/netwatch-sec.git && cd netwatch-sec
sudo apt install nmap tshark tcpdump traceroute
python3 --version                      # must be 3.11 or later
pip3 install -r requirements.txt

# System-wide install
sudo ln -s $(pwd)/netwatch-start.sh /usr/local/bin/netwatch

# Start on boot (optional)
sudo cp netwatch.service /etc/systemd/system/
sudo systemctl enable --now netwatch
```

<a href="https://www.digitalocean.com/?refcode=acc36004569d&utm_campaign=Referral_Invite&utm_medium=Referral_Program&utm_source=badge"><img src="https://web-platforms.sfo2.cdn.digitaloceanspaces.com/WWW/Badge%203.svg" alt="DigitalOcean Referral Badge" /></a>

## Headless Mode

No TTY detected (SSH pipe, systemd, Docker) = headless mode. Web dashboard only on `:9090`. All honeypots and traffic monitoring still active.

## NetWatch Pro

The core you're reading about is **free and open source (AGPL-3.0)** — all four
honeypots, live capture, session replay, the TUI and web dashboard. It stays
free, forever.

**NetWatch Pro** is an optional paid add-on for people running NetWatch across
more than one box or in front of a team. It layers fleet, intelligence, and
reporting on top of the free core — the free package detects a valid license and
unlocks these; without one it simply keeps running as Free.

| | Free | Pro | Business | Enterprise |
|---|---|---|---|---|
| Honeypots · capture · replay · dashboards | ✓ | ✓ | ✓ | ✓ |
| VPN book · connect/next with failover · leak check · kill switch · proxy chains | ✓ | ✓ | ✓ | ✓ |
| Timed VPN rotation with jitter (`vpn auto`) | | ✓ | ✓ | ✓ |
| Apiary fleet (multi-node aggregation) | | ✓ | ✓ | ✓ |
| Threat intel enrichment · MITRE ATT&CK · IP watchlist | | ✓ | ✓ | ✓ |
| `ask` — natural-language queries over your intel | | ✓ | ✓ | ✓ |
| Camera Sentry — CCTV motion + person detection, `/cam` live feeds | | ✓ | ✓ | ✓ |
| Signed PDF incident reports · alerts (Slack/SMS/PagerDuty) | | ✓ | ✓ | ✓ |
| SIEM forwarding · webhooks | | | ✓ | ✓ |
| Compliance control-coverage reports | | | | ✓ |
| SSO (OpenID Connect) · MFA/TOTP · account lockout · scoped API keys | | | | ✓ |
| Nodes | 1 | 1 | 25 | negotiated |
| Price | $0 | $20/mo · $200/yr | $99/mo · $990/yr | custom |

For pricing or a license key, open an issue or use the contact in [SECURITY.md](SECURITY.md).
Already have a key:

```bash
netwatch activate <your-license-key>
netwatch license          # confirm the tier and expiry
```

## Upgrading to 1.6.2

- Python 3.11 or later is required. Check with `python3 --version` before you upgrade.
- Your own addresses (router, VPN peers) are no longer in the shipped whitelist. Add them: `sudo netwatch config set whitelist 192.0.2.1,100.64.0.5`.
- `subnet`, `sweep` and the start-up sweep now use the private subnet on your interface instead of `10.0.1.0/24`.
- New: `cve`, `config`, `help <word>`, `mesh connect`. See [CHANGELOG.md](CHANGELOG.md).

## Support

NetWatch is built and maintained solo. If it saves you time or protects your network, consider tipping — it keeps the lights on and pays for the tools that go into the next release.

[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-FFDD00?logo=buy-me-a-coffee&logoColor=black&style=for-the-badge)](https://buymeacoffee.com/pr0xy_22)

## License

AGPL-3.0 — see [LICENSE](LICENSE)
