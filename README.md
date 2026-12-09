# netmon

**English** · [Español](README.es.md)

![netmon: latency per segment, Mac to router to ISP to internet](docs/banner.png)

A home network monitor that runs on a Raspberry Pi, plus a macOS menu bar app. It tells you whether a slow connection is your Wi-Fi, your router or your ISP, and it watches the LAN for a few common attacks.

The Pi service is a single Python file with no dependencies beyond the standard library.

```mermaid
flowchart LR
    Mac["macOS menu bar app"] -- "live data, history" --> Pi
    Mac -- "speed tests, observed app servers" --> Pi
    Browser["Web dashboard"] -- "SSE stream" --> Pi
    Pi["netmon.py on a Raspberry Pi (wired)"] -- "UPnP WAN counters" --> Router
    Pi -- "ping / TCP handshake" --> Targets["router, ISP hop, internet, sites"]
    Pi -- "ARP, mDNS, DHCP" --> LAN
    Pi -- "alerts" --> ntfy["Phone (ntfy)"]
```

## What it does

**Connection quality**
- WAN throughput from the router's UPnP counters every 2 s, with 32-bit wraparound handled.
- Latency and loss every second to the router, the first ISP hop (found automatically) and internet targets, so a problem can be placed on the right segment.
- Latency to the sites you use, by ICMP or by TCP handshake for servers that drop pings.
- DNS lookup time, outage detection, data used per day and month.
- An A–F grade with a plain-language diagnosis, using the last speed test as the "latency under load" signal.

**LAN security**
- ARP spoofing of the router: brief claims are informational, repeated ones are critical.
- Sweeps (40+ IPs a minute from one device), IP conflicts and new devices.
- New UPnP port mappings and rogue DHCP servers (it sends a DHCP DISCOVER every 30 minutes).
- Decoy TCP ports (21, 23, 139, 445, 3389, 5900) that alert on any connection.

**Alerts** are pushed to your phone with [ntfy](https://ntfy.sh): outages, latency and loss, grade drops, new devices and security events. Each alert has a recovery message and a cooldown.

**macOS app ("Home Network")**
- Menu bar items for traffic and for the Mac → router → ISP → internet path, or a single compact item.
- A popover with per-hop latency, the grade and diagnosis, a local Wi-Fi diagnosis and expandable charts (3 min to 24 h).
- Speed tests with Apple's `networkQuality`, on demand or automatically when the network is quiet, uploaded to the Pi.
- An optional observer that reads `nettop` to find the servers Slack, WhatsApp, Claude, Zoom and Meet really connect to, so the Pi measures those servers and not the websites.

## Requirements

- **Pi:** Raspberry Pi OS or another Linux with iproute2 and systemd, Python 3.8+, Ethernet, and a router with UPnP IGD enabled.
- **Mac (optional):** macOS 14+ with Xcode or the Command Line Tools.

## Install

On the Pi:

```bash
git clone https://github.com/MarceloB10/netmon.git
sudo bash netmon/deploy/install.sh
```

The script installs the service in `/opt/netmon`, creates `/etc/netmon.json` from the sample if it doesn't exist, and enables a systemd unit with a watchdog. It also keeps the journal in RAM to save the SD card. Set `DISABLE_WIRELESS=1` to turn off the Pi's Wi-Fi and Bluetooth (wired setups only).

Open `http://<pi-address>/` for the dashboard.

On the Mac:

```bash
cd netmon/macbar
./build.sh            # builds, installs to ~/Applications and starts at login
./build.sh /tmp/out   # build only
defaults write local.netmon.homenetwork server http://<pi-address>
```

## Configuration

Edit `/etc/netmon.json` (or point `NETMON_CONFIG` to another file) and restart the service. Any key you leave out uses its default in `netmon.py`. The main ones:

| Key | Default | What it does |
|---|---|---|
| `iface` | `eth0` | Interface for the ARP sweep and DHCP checks |
| `gateway` | `192.168.1.1` | Router IP for UPnP and the ARP spoofing watch |
| `plan_down_mbps` | `600` | Your plan's download speed |
| `ping_targets` | router, 1.1.1.1, 8.8.8.8 | Hosts pinged every second |
| `services` | Google, YouTube, GitHub… | Sites to measure: `{id, name, host, tcp?, observe?}` |
| `ntfy_topic` | empty | ntfy topic for alerts (empty = off) |
| `alert_latency_ms`, `alert_loss_pct` | `100`, `2.0` | Alert thresholds |
| `observer_token` | unset | Shared secret for the Mac observer |

Mac app settings live in the `local.netmon.homenetwork` defaults domain: `server`, `observerToken` and `speedtestHours` (0 turns automatic tests off).

## API

| Endpoint | Description |
|---|---|
| `GET /api/now` | Current snapshot: rates, latency, grade, diagnosis |
| `GET /api/live?since=` | Snapshot plus the last 15 minutes of series (incremental) |
| `GET /api/history?range=1h…365d` | Aggregated history; add `services=1` for sites |
| `GET /api/devices` | Devices seen on the LAN |
| `GET /api/security` | UPnP mappings, DHCP servers, decoys and recent events |
| `GET /api/events`, `/api/usage`, `/api/speedtests`, `/api/servers` | Events, data used, speed tests, observed servers |
| `GET /api/stream` | Server-sent events every 2 s |
| `POST /api/speedtests`, `/api/observed`, `/api/devices/<mac>` | Used by the Mac app |

## Security notes

- The dashboard and API have no login. Run it only on a trusted LAN and don't expose it to the internet.
- `POST /api/speedtests` and `POST /api/devices/<mac>` accept writes from any device on the LAN. `/api/observed` requires the `X-Netmon-Token` header.
- The Pi only sees traffic addressed to it, so it cannot show per-device usage or the sites each device visits.

## Tests

```bash
python3 tests/test_netmon.py
python3 tests/test_upnp.py
```

## License

[MIT](LICENSE). The optional MAC vendor file that `install.sh` downloads (`nmap-mac-prefixes`) is Nmap's and has its own license.
