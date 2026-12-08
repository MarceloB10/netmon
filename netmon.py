#!/usr/bin/env python3
"""netmon: home network monitor for a Raspberry Pi.

Sources (all read-only):
  - Router WAN counters via UPnP IGD (bytes down/up, WAN status).
  - ICMP ping every second to the router and to internet targets.
  - ARP sweep of the LAN to discover devices.
  - Security alerts visible without being in the traffic path: ARP spoofing of the router,
    network scans, ports opened on the router via UPnP, rogue DHCP servers and decoy ports.
Stores data in SQLite and serves a web dashboard with live data (SSE).
Python standard library only.
"""
import hmac
import ipaddress
import json
import logging
import os
import re
import select
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

log = logging.getLogger("netmon")

DEFAULTS = {
    "iface": "eth0",
    "gateway": "192.168.1.1",
    "plan_down_mbps": 600,
    "plan_up_mbps": None,
    "wan_interval": 2.0,
    "ping_targets": [
        {"id": "router", "name": "Router", "host": "192.168.1.1", "internet": False},
        {"id": "cloudflare", "name": "Cloudflare 1.1.1.1", "host": "1.1.1.1", "internet": True},
        {"id": "google", "name": "Google 8.8.8.8", "host": "8.8.8.8", "internet": True},
    ],
    "isp_hop": True,            # discover the ISP's first hop and ping it
    "isp_name": "",
    "service_interval": 5,
    # Sites pinged every service_interval s. "tcp": measure the TCP handshake to that port instead of ping.
    # "observe": the Mac app reports the server the desktop app really uses, and that server is measured.
    # "tcp"/"observe" sites are measured every 10 s by their own thread.
    "services": [
        {"id": "google_search", "name": "Google", "host": "www.google.com"},  # "google" is the 8.8.8.8 target
        {"id": "youtube", "name": "YouTube", "host": "www.youtube.com"},
        {"id": "github", "name": "GitHub", "host": "github.com"},
        {"id": "slack_app", "name": "Slack", "host": "wss-primary.slack.com", "tcp": 443, "observe": True},
        {"id": "claude", "name": "Claude", "host": "claude.ai", "observe": True},
        {"id": "whatsapp", "name": "WhatsApp", "host": "g.whatsapp.net", "observe": True},
        {"id": "zoom_meetings", "name": "Zoom", "host": "zoom.us", "tcp": 443, "observe": True},
        {"id": "meet_media", "name": "Google Meet", "host": "meet.google.com", "observe": True},
    ],
    "ping_timeout": 2.0,
    "outage_after_s": 6,
    "dns_server": "192.168.1.1",
    "dns_name": "www.google.com",
    "dns_interval": 30,
    "scan_interval": 60,
    "online_window_s": 300,
    "db": "/var/lib/netmon/netmon.db",
    "static_dir": "/opt/netmon/static",
    "oui_file": "/usr/share/ieee-data/oui.csv",
    "oui_extra": "/opt/netmon/oui-extra.txt",  # optional Nmap-format prefix file; skipped if missing
    "http_host": "0.0.0.0",
    "http_port": 80,
    "ntfy_server": "https://ntfy.sh",
    "ntfy_topic": "",
    "alert_latency_ms": 100,
    "alert_loss_pct": 2.0,
    "alert_window_min": 5,
    "alert_cooldown_min": 30,
    "raw_retention_h": 48,
    "minute_retention_d": 90,
    "service_retention_d": 7,
}

MAX_PLAUSIBLE_BPS = 3e9  # above this, the delta is a counter reset
U32 = 2 ** 32


def load_config(path="/etc/netmon.json"):
    cfg = dict(DEFAULTS)
    if os.path.exists(path):
        with open(path) as f:
            cfg.update(json.load(f))
    return cfg


def is_ip(host):
    try:
        socket.inet_aton(host)
        return host.count(".") == 3
    except (OSError, TypeError):
        return False


def ip_literal(host):
    try:
        ipaddress.ip_address(host)
        return True
    except (ValueError, TypeError):
        return False


def use_server(t, ip, port, proto):
    """Point a service's measurement at the server the app really uses."""
    changed = t["ip"] != ip
    t.update(ip=ip, host=ip, pinned=True, port=port if proto == "tcp" else 443)
    if changed:
        t["method"], t["due"] = None, 0
        log.info("%s: server in use %s (%s/%s)", t["id"], ip, proto, port)


def build_targets(cfg):
    """Ping targets: configured ones (router and internet), the ISP hop and the services."""
    out = []
    for t in cfg["ping_targets"]:
        kind = t.get("kind") or ("internet" if t.get("internet") else "router")
        out.append({**t, "kind": kind, "internet": kind == "internet",
                    "ip": t["host"] if is_ip(t["host"]) else None, "every": 1, "store": True})
    if cfg.get("isp_hop"):
        out.append({"id": "isp", "name": cfg.get("isp_name") or "ISP", "host": None, "ip": None,
                    "kind": "isp", "internet": False, "every": 1, "store": True})
    for sv in cfg.get("services") or []:
        every = max(1, int(cfg["service_interval"]))
        own = bool(sv.get("tcp") or sv.get("observe"))  # measured by the "probe" thread, not the main pinger
        out.append({**sv, "kind": "service", "internet": False, "ip": sv["host"] if ip_literal(sv["host"]) else None,
                    "every": max(10, every) if own else every, "store": True, "own": own,
                    "method": "tcp" if sv.get("tcp") else None, "port": sv.get("tcp") or 443})
    # A duplicate id would mix measurements (e.g. "google" for both 8.8.8.8 and www.google.com).
    seen = set()
    for t in out:
        if t["id"] in seen:
            log.error("duplicate target id: %s; renamed to %s_2", t["id"], t["id"])
            t["id"] += "_2"
        seen.add(t["id"])
    return out


# ---------------------------------------------------------------- live state
class State:
    def __init__(self, cfg):
        self.cfg = cfg
        self.lock = threading.Lock()
        self.wan_live = deque(maxlen=1800)          # (ts, rx_bps, tx_bps) every ~2 s, 1 h
        self.wan_pending = []                       # (ts, dt, rx_bytes, tx_bytes) not yet written
        self.wan_min = {}                           # minute -> [rx, tx, rx_peak, tx_peak, secs]
        self.targets = build_targets(cfg)
        self.ping_live = {t["id"]: deque(maxlen=3600 // t["every"]) for t in self.targets}  # 1 h
        self.ping_min = {}                          # (minute, target) -> accumulator
        self.ping_prev_rtt = {}
        self.last_reply = {t["id"]: time.time() for t in self.targets}
        self.router_name = None
        self.wan_status = {"link": None, "conn": None, "uptime": None, "ok_at": None}
        self.dns_ms = None
        self.observed = {}                          # service -> server the Mac app really uses
        self.outage = None                          # dict while an outage is ongoing
        self.monitor_issue = None                   # dict when only the Pi lost connectivity (the home is fine)
        self.own_conflict = None                    # {"mac", "ts"}: another device answers for the Pi's IP
        self.heartbeat = {}
        self.events_changed = threading.Event()

    def beat(self, name):
        self.heartbeat[name] = time.monotonic()


def minute_of(ts):
    return int(ts // 60 * 60)


# ---------------------------------------------------------------- database
SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS wan_raw (ts REAL, dt REAL, rx INTEGER, tx INTEGER);
CREATE INDEX IF NOT EXISTS wan_raw_ts ON wan_raw(ts);
CREATE TABLE IF NOT EXISTS wan_min (ts INTEGER PRIMARY KEY, rx INTEGER, tx INTEGER,
    rx_peak REAL, tx_peak REAL, secs REAL);
CREATE TABLE IF NOT EXISTS wan_hour (ts INTEGER PRIMARY KEY, rx INTEGER, tx INTEGER,
    rx_peak REAL, tx_peak REAL, secs REAL);
CREATE TABLE IF NOT EXISTS ping_min (ts INTEGER, target TEXT, sent INTEGER, recv INTEGER,
    rtt_sum REAL, rtt_min REAL, rtt_max REAL, jit_sum REAL, jit_n INTEGER,
    PRIMARY KEY (ts, target));
CREATE TABLE IF NOT EXISTS ping_hour (ts INTEGER, target TEXT, sent INTEGER, recv INTEGER,
    rtt_sum REAL, rtt_min REAL, rtt_max REAL, jit_sum REAL, jit_n INTEGER,
    PRIMARY KEY (ts, target));
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, ts_end REAL,
    kind TEXT, severity TEXT, title TEXT, detail TEXT, notified INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS devices (mac TEXT PRIMARY KEY, ip TEXT, vendor TEXT, name TEXT,
    first_seen REAL, last_seen REAL);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS upnp_maps (key TEXT PRIMARY KEY, mac TEXT, ip TEXT, proto TEXT, int_port INTEGER,
    ext_port INTEGER, descr TEXT, lease INTEGER, first_seen REAL, last_seen REAL);
CREATE TABLE IF NOT EXISTS app_servers (service TEXT, ip TEXT, port INTEGER, proto TEXT, first_seen REAL,
    last_seen REAL, rtt_mac REAL, PRIMARY KEY (service, ip, port, proto));
CREATE TABLE IF NOT EXISTS speedtests (ts REAL PRIMARY KEY, dl_bps REAL, ul_bps REAL, rpm REAL,
    base_rtt REAL, loaded_rtt REAL, iface TEXT, wifi_rssi INTEGER, wifi_rate REAL, endpoint TEXT, source TEXT);
"""


class DB:
    def __init__(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.path = path
        self.lock = threading.Lock()
        self.conn = sqlite3.connect(path, check_same_thread=False, timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        if "hostname" not in {r[1] for r in self.conn.execute("PRAGMA table_info(devices)")}:
            self.conn.execute("ALTER TABLE devices ADD COLUMN hostname TEXT")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        # Manual checkpoint (in the per-minute flush) to batch writes to the SD card.
        self.conn.execute("PRAGMA wal_autocheckpoint=0")
        self.conn.commit()

    def q(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def x(self, sql, args=()):
        with self.lock:
            cur = self.conn.execute(sql, args)
            self.conn.commit()
            return cur

    def many(self, sql, rows):
        with self.lock:
            self.conn.executemany(sql, rows)
            self.conn.commit()

    def meta_get(self, k, default=None):
        r = self.q("SELECT v FROM meta WHERE k=?", (k,))
        return r[0]["v"] if r else default

    def meta_set(self, k, v):
        self.x("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))

    def alert_once(self, key, every, kind, severity, title, detail):
        """Record an event unless the same key already fired less than `every` s ago."""
        now = time.time()
        last = getattr(self, "_alerted", None)
        if last is None:
            last = self._alerted = {}
        if now - last.get(key, 0) < every:
            return False
        last[key] = now
        self.add_event(kind, severity, title, detail)
        return True

    def add_event(self, kind, severity, title, detail="", ts=None, ts_end=None):
        cur = self.x("INSERT INTO events(ts,ts_end,kind,severity,title,detail) VALUES(?,?,?,?,?,?)",
                     (ts or time.time(), ts_end, kind, severity, title, detail))
        log.info("event %s: %s %s", kind, title, detail)
        return cur.lastrowid


# ---------------------------------------------------------------- router UPnP
class UPnP:
    """Minimal UPnP IGD client. Read-only actions only."""

    COMMON = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1"
    IPCONN = "urn:schemas-upnp-org:service:WANIPConnection:1"
    READ_ONLY = {"GetTotalBytesReceived", "GetTotalBytesSent", "GetCommonLinkProperties",
                 "GetStatusInfo", "GetGenericPortMappingEntry", "GetExternalIPAddress"}

    def __init__(self, gateway):
        self.gateway = gateway
        self.urls = {}
        self.name = None

    def discover(self):
        msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
               "MX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n").encode()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        location = None
        try:
            s.sendto(msg, ("239.255.255.250", 1900))
            end = time.time() + 3
            while time.time() < end:
                data, addr = s.recvfrom(4096)
                if addr[0] != self.gateway:
                    continue
                m = re.search(rb"(?im)^location:\s*(\S+)", data)
                if m:
                    location = m.group(1).decode()
                    break
        except socket.timeout:
            pass
        finally:
            s.close()
        if not location:
            raise RuntimeError("router did not answer SSDP")
        xml = urllib.request.urlopen(location, timeout=5).read().decode(errors="replace")
        base = location
        m = re.search(r"<friendlyName>([^<]+)</friendlyName>", xml)
        self.name = m.group(1).strip() if m else None
        urls = {}
        for svc in re.findall(r"<service>(.*?)</service>", xml, re.S):
            st = re.search(r"<serviceType>([^<]+)</serviceType>", svc)
            cu = re.search(r"<controlURL>([^<]+)</controlURL>", svc)
            if st and cu:
                urls[st.group(1).strip()] = urllib.parse.urljoin(base, cu.group(1).strip())
        if self.COMMON not in urls:
            raise RuntimeError("router does not expose WANCommonInterfaceConfig")
        self.urls = urls
        log.info("UPnP: %s", {k.split(":")[-2]: v for k, v in urls.items()})

    def call(self, service, action, args=None):
        assert action in self.READ_ONLY, action
        if service not in self.urls:
            self.discover()
        inner = "".join(f"<{k}>{v}</{k}>" for k, v in (args or {}).items())
        body = (f'<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                f's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                f'<u:{action} xmlns:u="{service}">{inner}</u:{action}></s:Body></s:Envelope>')
        req = urllib.request.Request(self.urls[service], body.encode(), {
            "Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{service}#{action}"'})
        xml = urllib.request.urlopen(req, timeout=3).read().decode(errors="replace")
        return dict(re.findall(r"<(New\w+)>([^<]*)<", xml))


class WanCollector(threading.Thread):
    def __init__(self, st, db):
        super().__init__(daemon=True, name="wan")
        self.st, self.db = st, db
        self.upnp = UPnP(st.cfg["gateway"])

    def read(self):
        rx = int(self.upnp.call(UPnP.COMMON, "GetTotalBytesReceived")["NewTotalBytesReceived"])
        tx = int(self.upnp.call(UPnP.COMMON, "GetTotalBytesSent")["NewTotalBytesSent"])
        return time.time(), rx, tx

    def status(self):
        s = self.st.wan_status
        try:
            link = self.upnp.call(UPnP.COMMON, "GetCommonLinkProperties").get("NewPhysicalLinkStatus")
            info = self.upnp.call(UPnP.IPCONN, "GetStatusInfo") if UPnP.IPCONN in self.upnp.urls else {}
            uptime = int(info.get("NewUptime", 0) or 0)
            conn = info.get("NewConnectionStatus")
            if s["uptime"] is not None and uptime + 30 < s["uptime"]:
                self.db.add_event("wan_reconnect", "warning", "The router restarted the WAN connection",
                                  f"WAN uptime dropped from {s['uptime']} s to {uptime} s")
            if s["conn"] and conn and conn != s["conn"]:
                self.db.add_event("wan_state", "warning", f"WAN status: {conn}", f"Before: {s['conn']}")
            s.update(link=link, conn=conn, uptime=uptime, ok_at=time.time())
        except Exception as e:  # noqa: BLE001
            log.warning("UPnP status: %s", e)

    def run(self):
        interval = self.st.cfg["wan_interval"]
        prev = None
        next_status = 0
        while True:
            self.st.beat("wan")
            try:
                if not self.upnp.urls:
                    self.upnp.discover()
                    self.st.router_name = self.upnp.name
                cur = self.read()
                if prev:
                    dt = cur[0] - prev[0]
                    drx = (cur[1] - prev[1]) % U32
                    dtx = (cur[2] - prev[2]) % U32
                    rx_bps, tx_bps = drx * 8 / dt, dtx * 8 / dt
                    if 0 < dt < 30 and rx_bps < MAX_PLAUSIBLE_BPS and tx_bps < MAX_PLAUSIBLE_BPS:
                        self.record(cur[0], dt, drx, dtx, rx_bps, tx_bps)
                    else:
                        log.info("discarded WAN sample (dt=%.1f rx=%.0f tx=%.0f)", dt, rx_bps, tx_bps)
                prev = cur
                if time.time() >= next_status:
                    self.status()
                    next_status = time.time() + 10
            except Exception as e:  # noqa: BLE001
                log.warning("UPnP: %s", e)
                prev = None
                self.upnp.urls = {}
                time.sleep(5)
                continue
            time.sleep(max(0.2, interval - (time.time() - cur[0])))

    def record(self, ts, dt, drx, dtx, rx_bps, tx_bps):
        st = self.st
        with st.lock:
            st.wan_live.append((ts, rx_bps, tx_bps))
            st.wan_pending.append((ts, dt, drx, dtx))
            m = st.wan_min.setdefault(minute_of(ts), [0, 0, 0.0, 0.0, 0.0])
            m[0] += drx
            m[1] += dtx
            m[2] = max(m[2], rx_bps)
            m[3] = max(m[3], tx_bps)
            m[4] += dt


# ---------------------------------------------------------------- ICMP ping
def icmp_checksum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def first_isp_hop(gateway, dest="1.1.1.1", timeout=1.0):
    """First hop after the router (traceroute with TTL 2 and 3). None if nothing answers."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except PermissionError:
        return None
    ident = (os.getpid() + 1) & 0xFFFF
    payload = b"netmon-hop"
    try:
        for ttl in (2, 3):
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
            hdr = struct.pack("!BBHHH", 8, 0, 0, ident, ttl)
            s.sendto(struct.pack("!BBHHH", 8, 0, icmp_checksum(hdr + payload), ident, ttl) + payload, (dest, 0))
            end = time.monotonic() + timeout
            while (left := end - time.monotonic()) > 0:
                if not select.select([s], [], [], left)[0]:
                    break
                data, addr = s.recvfrom(2048)
                ihl = (data[0] & 0x0F) * 4
                if len(data) < ihl + 36 or data[ihl] != 11:  # 11 = time exceeded
                    continue
                inner = data[ihl + 8:]
                iihl = (inner[0] & 0x0F) * 4
                if len(inner) < iihl + 8:
                    continue
                _, _, _, iid, iseq = struct.unpack("!BBHHH", inner[iihl:iihl + 8])
                if iid == ident and iseq == ttl:
                    if addr[0] != gateway:
                        return addr[0]
                    break
    except OSError as e:
        log.warning("ISP hop: %s", e)
    finally:
        s.close()
    return None


class Pinger(threading.Thread):
    def __init__(self, st):
        super().__init__(daemon=True, name="ping")
        self.st = st
        self.targets = st.targets
        self.by_id = {t["id"]: t for t in self.targets}
        self.icmp_id = os.getpid() & 0xFFFF

    def packet(self, seq):
        payload = struct.pack("!d", time.time()) + b"netmon" * 4
        hdr = struct.pack("!BBHHH", 8, 0, 0, self.icmp_id, seq)
        return struct.pack("!BBHHH", 8, 0, icmp_checksum(hdr + payload), self.icmp_id, seq) + payload

    def resolve_loop(self):
        """Resolve service names every 10 min and look for the ISP hop every 30 min."""
        cfg = self.st.cfg
        next_names = next_hop = 0
        while True:
            now = time.time()
            if now >= next_names:
                for t in self.targets:
                    if t["kind"] != "isp" and t["host"] and not ip_literal(t["host"]) and not t.get("pinned"):
                        try:
                            t["ip"] = socket.getaddrinfo(t["host"], None, socket.AF_INET)[0][4][0]
                        except OSError:
                            pass  # keep the previous IP and retry next round
                next_names = now + (600 if all(t["ip"] for t in self.targets if t["kind"] != "isp") else 60)
            if cfg.get("isp_hop") and now >= next_hop:
                hop = first_isp_hop(cfg["gateway"])
                if hop:
                    isp = self.by_id["isp"]
                    if hop != isp["ip"]:
                        log.info("ISP hop: %s", hop)
                    isp["ip"] = isp["host"] = hop
                next_hop = now + (1800 if hop else 120)
            time.sleep(30)

    def probe_loop(self, own):
        """Own services (apps observed from the Mac, servers that ignore ping): ping or TCP handshake to the exact server."""
        timeout = self.st.cfg["ping_timeout"]
        for i, t in enumerate(own):
            t["due"] = time.monotonic() + 2 * i  # staggered
        while True:
            self.st.beat("probe")
            for t in own:
                ip = t["ip"]
                if not ip or time.monotonic() < t.get("due", 0):
                    continue
                t["due"] = time.monotonic() + t["every"]
                try:
                    if t["method"] is None:  # new server: ping if it answers, else TCP
                        t["method"] = "icmp" if self.echo(ip, timeout) is not None else "tcp"
                        log.info("%s: %s measured by %s", t["id"], ip,
                                 "ping" if t["method"] == "icmp" else f"TCP {t['port']}")
                    wall = time.time()
                    rtt = self.echo(ip, timeout) if t["method"] == "icmp" else self.handshake(ip, t["port"], timeout)
                    if ip == t["ip"]:  # server did not change mid-measurement
                        self.result(t, wall, rtt)
                except Exception:  # noqa: BLE001
                    log.exception("probe %s", t["id"])
            time.sleep(0.5)

    @staticmethod
    def handshake(ip, port, timeout):
        s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        t0 = time.monotonic()
        try:
            s.connect((ip, int(port)))
            return (time.monotonic() - t0) * 1000
        except OSError:
            return None
        finally:
            s.close()

    def echo(self, ip, timeout):
        """One synchronous ping (IPv4 or IPv6); None if no reply."""
        v6 = ":" in ip
        self.eseq = (getattr(self, "eseq", 0) + 1) & 0xFFFF
        ident, typ = (self.icmp_id ^ 0x5A5A) & 0xFFFF, 128 if v6 else 8
        payload = b"netmon-probe"
        hdr = struct.pack("!BBHHH", typ, 0, 0, ident, self.eseq)
        csum = 0 if v6 else icmp_checksum(hdr + payload)  # the kernel fills in the ICMPv6 checksum
        pkt = struct.pack("!BBHHH", typ, 0, csum, ident, self.eseq) + payload
        want = ipaddress.ip_address(ip)
        with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_RAW,
                           socket.IPPROTO_ICMPV6 if v6 else socket.IPPROTO_ICMP) as s:
            t0 = time.monotonic()
            s.sendto(pkt, (ip, 0))
            while True:
                left = t0 + timeout - time.monotonic()
                if left <= 0 or not select.select([s], [], [], left)[0]:
                    return None
                data, addr = s.recvfrom(2048)
                t1 = time.monotonic()
                off = 0 if v6 else (data[0] & 0x0F) * 4
                if len(data) < off + 8:
                    continue
                rt, _, _, rid, rseq = struct.unpack("!BBHHH", data[off:off + 8])
                if (rt == (129 if v6 else 0) and rid == ident and rseq == self.eseq
                        and ipaddress.ip_address(addr[0].split("%")[0]) == want):
                    return (t1 - t0) * 1000

    def run(self):
        threading.Thread(target=self.resolve_loop, daemon=True, name="resolve").start()
        own = [t for t in self.targets if t.get("own")]
        if own:
            threading.Thread(target=self.probe_loop, args=(own,), daemon=True, name="probe").start()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            check_ident = True
        except PermissionError:
            # Unprivileged ICMP: on Linux the kernel rewrites the ID and filters per socket.
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
            check_ident = not sys.platform.startswith("linux")
        timeout = self.st.cfg["ping_timeout"]
        pending = {}  # (ip, seq) -> (target, mono_sent, wall_sent)
        seq = n = 0
        tick = time.monotonic()
        while True:
            now = time.monotonic()
            if now >= tick:
                self.st.beat("ping")
                for i, t in enumerate(self.targets):
                    ip = t["ip"]
                    if not ip or t.get("own") or (n + i) % t["every"]:  # services are staggered
                        continue
                    seq = (seq + 1) & 0xFFFF
                    try:
                        sock.sendto(self.packet(seq), (ip, 0))
                        pending[(ip, seq)] = (t, time.monotonic(), time.time())
                    except OSError:
                        self.result(t, time.time(), None)
                n += 1
                tick += 1.0
                if tick < now:
                    tick = now + 1.0
            for k, (t, mono, wall) in list(pending.items()):
                if now - mono > timeout:
                    del pending[k]
                    self.result(t, wall, None)
            wait = max(0.0, min(tick - time.monotonic(), 0.25))
            r, _, _ = select.select([sock], [], [], wait)
            if not r:
                continue
            data, addr = sock.recvfrom(2048)
            recv_mono = time.monotonic()
            ihl = (data[0] & 0x0F) * 4 if data[0] >> 4 == 4 else 0
            if len(data) < ihl + 8:
                continue
            typ, code, _, ident, rseq = struct.unpack("!BBHHH", data[ihl:ihl + 8])
            if typ != 0 or (check_ident and ident != self.icmp_id):
                continue
            key = (addr[0], rseq)
            if key in pending:
                t, mono, wall = pending.pop(key)
                self.result(t, wall, (recv_mono - mono) * 1000)

    def result(self, t, ts, rtt):
        st, tid = self.st, t["id"]
        with st.lock:
            st.ping_live[tid].append((ts, rtt))
            if rtt is not None:
                st.last_reply[tid] = max(st.last_reply[tid], ts + rtt / 1000)
            # While only the Pi is offline, these pings don't measure the home network: don't store them.
            if not t["store"] or (st.monitor_issue and t["kind"] != "router"):
                return
            a = st.ping_min.setdefault((minute_of(ts), tid),
                                       {"sent": 0, "recv": 0, "sum": 0.0, "min": None, "max": None,
                                        "jit": 0.0, "jn": 0})
            a["sent"] += 1
            if rtt is not None:
                a["recv"] += 1
                a["sum"] += rtt
                a["min"] = rtt if a["min"] is None else min(a["min"], rtt)
                a["max"] = rtt if a["max"] is None else max(a["max"], rtt)
                prev = st.ping_prev_rtt.get(tid)
                if prev is not None:
                    a["jit"] += abs(rtt - prev)
                    a["jn"] += 1
                st.ping_prev_rtt[tid] = rtt


# ---------------------------------------------------------------- DNS
def dns_query_ms(server, name, timeout=2.0):
    qid = int(time.time() * 1000) & 0xFFFF
    q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    q += struct.pack("!HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        t0 = time.monotonic()
        s.sendto(q, (server, 53))
        while True:
            data, _ = s.recvfrom(1500)
            if len(data) >= 4 and struct.unpack("!H", data[:2])[0] == qid:
                rcode = data[3] & 0x0F
                return (time.monotonic() - t0) * 1000 if rcode == 0 else None
    except OSError:
        return None
    finally:
        s.close()


# ---------------------------------------------------------------- devices (ARP)
def iface_info(iface):
    out = json.loads(subprocess.run(["ip", "-j", "-4", "addr", "show", iface],
                                    capture_output=True, text=True, check=True).stdout)
    a = out[0]["addr_info"][0]
    with open(f"/sys/class/net/{iface}/address") as f:
        mac = f.read().strip()
    return a["local"], int(a["prefixlen"]), mac


def load_oui(paths):
    """MAC vendor by prefix. Reads the ieee-data CSV and, as a fallback, a "PREFIX Vendor"
    file (Nmap format) with newer registrations. Missing files are skipped."""
    table = {}
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    if path.endswith(".csv"):
                        parts = line.split(",", 3)
                        if len(parts) >= 3 and len(parts[1]) == 6:
                            table.setdefault(parts[1].upper(), parts[2].strip().strip('"'))
                    elif len(line) > 7 and line[6] == " " and not line.startswith("#"):
                        table.setdefault(line[:6].upper(), line[7:].strip())
        except OSError:
            log.warning("no OUI database at %s", path)
    return table


def vendor_for(mac, oui):
    first = int(mac.split(":")[0], 16)
    if first & 0x02:
        return "Private MAC"
    return oui.get(mac.replace(":", "")[:6].upper(), "Unknown")


def kernel_neighbors(iface):
    out = subprocess.run(["ip", "-j", "-4", "neigh", "show", "dev", iface],
                         capture_output=True, text=True).stdout or "[]"
    return {n["lladdr"]: n["dst"] for n in json.loads(out)
            if n.get("lladdr") and not set(n.get("state", [])) & {"FAILED", "INCOMPLETE"}}


def _dns_name(buf, off, depth=0):
    labels = []
    while off < len(buf):
        n = buf[off]
        if n == 0:
            return ".".join(labels), off + 1
        if n & 0xC0 == 0xC0:
            if depth > 8:
                break
            name, _ = _dns_name(buf, ((n & 0x3F) << 8) | buf[off + 1], depth + 1)
            labels.append(name)
            return ".".join(x for x in labels if x), off + 2
        labels.append(buf[off + 1:off + 1 + n].decode("utf-8", "replace"))
        off += 1 + n
    return ".".join(labels), off


def _ptr_answer(data):
    try:
        _, _, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
        off = 12
        for _ in range(qd):
            off = _dns_name(data, off)[1] + 4
        for _ in range(an + ns + ar):
            off = _dns_name(data, off)[1]
            typ, _, _, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            if typ == 12:
                name = _dns_name(data, off)[0]
                return name[:-6] if name.endswith(".local") else name
            off += rdlen
    except (struct.error, IndexError):
        pass
    return None


def mdns_names(ips, timeout=1.5):
    """Reverse PTR lookup via unicast mDNS to each IP. Returns {ip: name} for those that answer."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.2)
    out = {}
    try:
        for i, ip in enumerate(ips):
            name = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
            q = struct.pack("!HHHHHH", i & 0xFFFF, 0, 1, 0, 0, 0)
            q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 12, 1)
            try:
                s.sendto(q, (ip, 5353))
            except OSError:
                pass
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                data, addr = s.recvfrom(2048)
            except socket.timeout:
                continue
            n = _ptr_answer(data)
            if n and addr[0] in ips:
                out[addr[0]] = n[:60]
    finally:
        s.close()
    return out


class Scanner(threading.Thread):
    """Discovers LAN devices: active ARP sweep every scan_interval, passive listening to
    all ARP traffic (devices ask for the router often) and the kernel neighbor table."""

    def __init__(self, st, db):
        super().__init__(daemon=True, name="scan")
        self.st, self.db = st, db
        cfg = st.cfg
        self.oui = load_oui([cfg["oui_file"], cfg["oui_extra"]])
        self.seen = {}
        self.gw_mac = db.meta_get("gateway_mac")
        self.gw_seen = time.time()
        self.gw_claims = {}      # mac -> [ts] of ARP packets claiming to be the router
        self.claims = {}         # ip -> {mac: ts}: who claimed that IP in the last seconds
        self.conflicts = {}      # ip -> ts when two devices first claimed it
        self.dhcp_names = {}     # mac -> hostname sent in DHCP requests (option 12)
        self.my_ip = self.my_mac = None
        self.scan_min, self.scan_req = 0, {}
        for d in db.q("SELECT mac FROM devices WHERE vendor='Unknown'"):
            v = vendor_for(d["mac"], self.oui)
            if v != "Unknown":
                db.x("UPDATE devices SET vendor=? WHERE mac=?", (v, d["mac"]))

    def names_loop(self):
        """Every 10 min, ask active devices that have no name yet for it via mDNS."""
        time.sleep(90)
        while True:
            try:
                recent = self.db.q("SELECT mac, ip, hostname FROM devices WHERE ip IS NOT NULL AND last_seen>=?",
                                   (time.time() - 600,))
                per_ip = {}
                for r in recent:
                    per_ip[r["ip"]] = per_ip.get(r["ip"], 0) + 1
                # An IP shared by two devices (one with a stale IP) would get the other's name.
                rows = [r for r in recent if r["hostname"] is None and per_ip[r["ip"]] == 1 and r["ip"] != self.my_ip]
                found = mdns_names([r["ip"] for r in rows]) if rows else {}
                for r in rows:
                    if r["ip"] in found:
                        self.db.x("UPDATE devices SET hostname=? WHERE mac=?", (found[r["ip"]], r["mac"]))
                if found:
                    log.info("mDNS: %d new names", len(found))
            except Exception as e:  # noqa: BLE001
                log.warning("mDNS: %s", e)
            time.sleep(600)

    def dhcp_loop(self):
        """Listen to DHCP requests (broadcast to port 67) and record the hostname each device sends."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", 67))
        except OSError as e:
            log.warning("DHCP hostnames unavailable: %s", e)
            return
        while True:
            try:
                b, _ = s.recvfrom(2048)
                if len(b) < 240 or b[0] != 1 or b[236:240] != b"\x63\x82\x53\x63":
                    continue
                mac, i, name = b[28:34].hex(":"), 240, None
                while i + 1 < len(b) and b[i] != 255:
                    if b[i] == 0:
                        i += 1
                        continue
                    if b[i] == 12:
                        name = b[i + 2:i + 2 + b[i + 1]].decode("utf-8", "replace")
                    i += 2 + b[i + 1]
                name = "".join(c for c in (name or "") if c.isprintable()).strip()[:40]
                if name and self.dhcp_names.get(mac) != name:
                    self.dhcp_names[mac] = name
                    self.db.x("UPDATE devices SET hostname=? WHERE mac=? AND hostname IS NULL", (name, mac))
                    log.info("DHCP: %s is %s", mac, name)
            except Exception as e:  # noqa: BLE001
                log.warning("DHCP: %s", e)
                time.sleep(1)

    def run(self):
        iface = self.st.cfg["iface"]
        threading.Thread(target=self.names_loop, daemon=True, name="mdns").start()
        threading.Thread(target=self.dhcp_loop, daemon=True, name="dhcpnames").start()
        while True:
            try:
                self.loop(iface)
            except Exception as e:  # noqa: BLE001
                log.warning("device discovery: %s", e)
                self.st.beat("scan")
                time.sleep(30)

    def loop(self, iface):
        ip, plen, mymac = iface_info(iface)
        self.my_ip, self.my_mac = ip, mymac
        plen = max(plen, 22)  # don't sweep huge networks
        base = struct.unpack("!I", socket.inet_aton(ip))[0] & (0xFFFFFFFF << (32 - plen) & 0xFFFFFFFF)
        targets = [struct.pack("!I", base + i) for i in range(1, 2 ** (32 - plen) - 1)]
        mymac_b = bytes.fromhex(mymac.replace(":", ""))
        myip_b = socket.inet_aton(ip)
        targets = [t for t in targets if t != myip_b]
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
        s.bind((iface, 0))
        queue = []          # IPs left in the current sweep
        next_sweep = 0.0
        next_flush = time.time() + 20
        try:
            while True:
                self.st.beat("scan")
                now = time.time()
                if now >= next_sweep:
                    queue = targets * 2  # two rounds: some idle devices miss the first
                    next_sweep = now + self.st.cfg["scan_interval"]
                for _ in range(min(len(queue), 25)):  # ~25 requests every 0.1 s
                    tip = queue.pop(0)
                    s.send(b"\xff" * 6 + mymac_b + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
                           + mymac_b + myip_b + b"\0" * 6 + tip)
                r, _, _ = select.select([s], [], [], 0.1)
                while r:
                    pkt = s.recv(128)
                    if len(pkt) >= 42 and pkt[12:14] == b"\x08\x06":
                        smac = ":".join(f"{b:02x}" for b in pkt[22:28])
                        sip = socket.inet_ntoa(pkt[28:32])
                        if sip != "0.0.0.0" and smac != mymac and not pkt[22] & 0x01:
                            self.seen[smac] = sip
                            self.arp_watch(pkt[21], smac, sip, socket.inet_ntoa(pkt[38:42]), now)
                    r, _, _ = select.select([s], [], [], 0)
                if now >= next_flush:
                    self.seen.update(kernel_neighbors(iface))
                    self.seen[mymac] = ip
                    self.update(self.seen)
                    self.seen = {}
                    next_flush = now + 30
                    if iface_info(iface)[0] != ip:  # the Pi's IP changed: restart the sweep with the new one
                        return
        finally:
            s.close()

    def arp_watch(self, op, smac, sip, tip, now):
        """Router impersonation (the basis of a man-in-the-middle attack) and network scans."""
        gw = self.st.cfg["gateway"]
        if sip == gw:
            if self.gw_mac is None:
                self.gw_mac = smac
                self.db.meta_set("gateway_mac", smac)
            if smac == self.gw_mac:
                self.gw_seen = now
            elif now - self.gw_seen > 3600:  # the real router has been silent for 1 h: the hardware was replaced
                self.db.add_event("gateway_changed", "info", "The router hardware changed", f"{self.gw_mac} → {smac}")
                self.gw_mac, self.gw_seen = smac, now
                self.db.meta_set("gateway_mac", smac)
            else:
                self.gateway_claim(op, smac, sip, tip, now)
            return
        self.check_conflict(smac, sip, now)
        if op != 1 or smac == self.gw_mac:
            return
        m = minute_of(now)
        if m != self.scan_min:
            self.scan_min, self.scan_req = m, {}
        tips = self.scan_req.setdefault(smac, set())
        tips.add(tip)
        if len(tips) == SCAN_TARGETS and self.db.alert_once(
                f"scan:{smac}", 6 * 3600, "arp_scan", "warning", "A device is scanning the network",
                f"{device_label(self.db, mac=smac)} looked up {SCAN_TARGETS}+ addresses in one minute. Network scanner "
                "apps do this, and so does malware looking for other devices."):
            self.st.events_changed.set()

    def gateway_claim(self, op, smac, sip, tip, now):
        """Another device sent ARP with the router's IP. A single packet is usually a device joining with a stale
        config; an attack repeats it to keep ARP caches poisoned."""
        gw, iface = self.st.cfg["gateway"], self.st.cfg["iface"]
        hits = [t for t in self.gw_claims.get(smac, []) if now - t < 60] + [now]
        self.gw_claims[smac] = hits
        poisoned = False
        if len(hits) < 3:
            out = subprocess.run(["ip", "-j", "-4", "neigh", "show", gw, "dev", iface],
                                 capture_output=True, text=True).stdout or "[]"
            poisoned = any(n.get("lladdr") == smac for n in json.loads(out))
        who = device_label(self.db, mac=smac)
        if len(hits) >= 3 or poisoned:
            detail = (f"{who} answers as {gw} ({len(hits)} time(s) in 1 min"
                      + ("; this monitor's own ARP table already points to it" if poisoned else "")
                      + f"). The real router is {self.gw_mac}. This is how traffic from other devices gets intercepted.")
            if self.db.alert_once(f"spoof:{smac}", 1800, "arp_spoof", "critical",
                                  "A device is impersonating the router", detail):
                self.st.events_changed.set()
        elif len(hits) == 1:
            what = "an announcement" if op == 1 and tip == sip else "a reply" if op == 2 else "a request"
            self.db.alert_once(f"spoof1:{smac}", 6 * 3600, "arp_spoof_brief", "info",
                               "A device briefly claimed the router's address",
                               f"{who} sent {what} as {gw} once. Usually a device joining with an old setting; "
                               "if it repeats or takes over traffic, a critical alert follows.")

    def check_conflict(self, smac, sip, now):
        """Two devices answering for the same IP within seconds: one kept a stale IP."""
        if not self.my_mac or smac == self.my_mac:
            return
        own = sip == self.my_ip
        if own:
            self.st.own_conflict = {"mac": smac, "ts": now}  # Monitor uses it right away to explain an outage
            other = self.my_mac
        else:
            recent = {m: t for m, t in self.claims.get(sip, {}).items() if now - t < 10 and m != smac}
            self.claims[sip] = {**recent, smac: now}
            # Same middle bytes = one device with two MACs (some mesh repeaters add a locally administered one).
            other = next((m for m in recent if m.split(":")[1:5] != smac.split(":")[1:5]), None)
            if not other:
                return
        # A returning Apple device probes once with its previous IP (RFC 4436), then gets a new one: not a
        # conflict. A real one repeats every sweep (60 s); alert when it is seen again more than 20 s later.
        first = self.conflicts.get(sip)
        if first is None or now - first > 300:
            self.conflicts[sip] = now
            return
        if now - first < 20:
            return
        if own:
            ok = self.db.alert_once(f"ipconf:{sip}", 6 * 3600, "ip_conflict", "warning",
                                    "Another device is using this monitor's IP address",
                                    f"{device_label(self.db, mac=smac)} answers for {sip}, the Raspberry Pi's address. "
                                    "While it lasts, the measurements fail.")
        else:
            ok = self.db.alert_once(f"ipconf:{sip}", 6 * 3600, "ip_conflict", "warning",
                                    "Two devices are using the same IP address",
                                    f"{device_label(self.db, mac=other)} and {device_label(self.db, mac=smac)} both "
                                    f"answer for {sip}. One kept an old address; connections to it can fail. "
                                    "An address reservation in the router fixes it.")
        if ok:
            self.st.events_changed.set()

    def update(self, found):
        now = time.time()
        known = {d["mac"] for d in self.db.q("SELECT mac FROM devices")}
        started = float(self.db.meta_get("started_at", now))
        learning = now - started < 86400  # learn the network silently on the first day
        with self.db.lock:
            self.db.conn.executemany("UPDATE devices SET ip=?, last_seen=? WHERE mac=?",
                                     [(ip, now, mac) for mac, ip in found.items() if mac in known])
            self.db.conn.commit()
        for mac, ip in found.items():
            if mac in known:
                continue
            vendor = vendor_for(mac, self.oui)
            host = self.dhcp_names.get(mac)
            self.db.x("INSERT INTO devices(mac,ip,vendor,name,first_seen,last_seen,hostname) VALUES(?,?,?,?,?,?,?)",
                      (mac, ip, vendor, None, now, now, host))
            if not learning:
                self.db.add_event("new_device", "warning", "New device on the network",
                                  (f"{host} · " if host else "") + f"{vendor} · {ip}")
                self.st.events_changed.set()


# ---------------------------------------------------------------- security
SCAN_TARGETS = 40                              # distinct IPs per minute that count as a scan
CANARY_PORTS = (21, 23, 139, 445, 3389, 5900)  # FTP, Telnet, SMB, RDP and VNC: nothing should touch them on the Pi
SEC_KINDS = ("arp_spoof", "arp_scan", "canary", "upnp_new", "rogue_dhcp")


def device_label(db, ip=None, mac=None):
    """Readable name of a LAN device for alerts, with its MAC when looked up by MAC."""
    rows = db.q("SELECT ip, name, hostname, vendor FROM devices WHERE " + ("mac=?" if mac else "ip=?")
                + " ORDER BY last_seen DESC LIMIT 1", (mac or ip,))
    if not rows:
        return ip or mac
    r = rows[0]
    who = f"{r['name'] or r['hostname'] or r['vendor'] or 'Device'} ({r['ip'] or ip})"
    return f"{who} [{mac}]" if mac else who


class Guard(threading.Thread):
    """Ports devices open on the router via UPnP, DHCP servers other than the router and connections
    to the Pi's decoy ports. ARP is watched by the Scanner, which already listens to it."""

    def __init__(self, st, db):
        super().__init__(daemon=True, name="guard")
        self.st, self.db = st, db
        self.upnp = UPnP(st.cfg["gateway"])
        self.touches = {}  # ip -> (first attempt, ports)
        self.canaries = []
        self.upnp_maps, self.upnp_at = [], None
        self.dhcp_servers, self.dhcp_at = [], None

    def run(self):
        socks = {}
        for port in CANARY_PORTS:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("0.0.0.0", port))
                s.listen(8)
                s.setblocking(False)
                socks[s] = port
            except OSError as e:
                log.warning("decoy port :%d unavailable: %s", port, e)
                s.close()
        self.canaries = sorted(socks.values())
        next_upnp, next_dhcp = time.time() + 30, time.time() + 90
        while True:
            self.st.beat("guard")
            r, _, _ = select.select(list(socks), [], [], 5) if socks else ([], [], time.sleep(5))
            for s in r:
                try:
                    c, addr = s.accept()
                    c.close()
                except OSError:
                    continue
                t0, ports = self.touches.get(addr[0], (time.time(), set()))
                ports.add(socks[s])
                self.touches[addr[0]] = (t0, ports)
            now = time.time()
            for ip, (t0, ports) in list(self.touches.items()):
                if now - t0 >= 15:  # group ports from one scan into a single alert
                    del self.touches[ip]
                    if ip.startswith("127.") or ip == iface_info(self.st.cfg["iface"])[0]:
                        continue
                    if self.db.alert_once(f"canary:{ip}", 3600, "canary", "warning",
                                          "A device tried to get into the Raspberry Pi",
                                          f"{device_label(self.db, ip=ip)} tried ports "
                                          f"{', '.join(map(str, sorted(ports)))}, which no service at home uses."):
                        self.st.events_changed.set()
            for due, fn, every in ((next_upnp, self.check_upnp, 300), (next_dhcp, self.check_dhcp, 1800)):
                if now >= due:
                    try:
                        fn()
                    except Exception as e:  # noqa: BLE001
                        log.warning("security (%s): %s", fn.__name__, e)
                    if fn == self.check_upnp:
                        next_upnp = now + every
                    else:
                        next_dhcp = now + every

    def check_upnp(self):
        entries = []
        for i in range(64):
            try:
                entries.append(self.upnp.call(UPnP.IPCONN, "GetGenericPortMappingEntry", {"NewPortMappingIndex": i}))
            except urllib.error.HTTPError:  # 713 SpecifiedArrayIndexInvalid: no more entries
                break
        now = time.time()
        macs = {d["ip"]: d["mac"] for d in self.db.q("SELECT ip, mac FROM devices WHERE ip IS NOT NULL ORDER BY last_seen")}
        known = {r["key"] for r in self.db.q("SELECT key FROM upnp_maps")}
        baseline = self.db.meta_get("upnp_baseline") is None  # ports already open on the first run don't alert
        # Same mapping as last round (IP, protocol, ports): if the IP changed owner in the devices table,
        # the MAC differs, but it is not a new port.
        prev = {(m["ip"], m["proto"], m["int_port"], m["ext_port"]): m["key"] for m in self.upnp_maps}
        cgnat = None
        try:
            wan_ip = ipaddress.ip_address(self.upnp.call(UPnP.IPCONN, "GetExternalIPAddress").get("NewExternalIPAddress", ""))
            if wan_ip.is_private or wan_ip in ipaddress.ip_network("100.64.0.0/10"):
                cgnat = str(wan_ip)
        except (ValueError, OSError, RuntimeError, urllib.error.URLError):
            pass
        current = []
        for e in entries:
            ip, proto = e.get("NewInternalClient", ""), e.get("NewProtocol", "")
            iport, eport = int(e.get("NewInternalPort") or 0), int(e.get("NewExternalPort") or 0)
            lease, descr = int(e.get("NewLeaseDuration") or 0), (e.get("NewPortMappingDescription") or "")[:60]
            mac = macs.get(ip)
            key = prev.get((ip, proto, iport, eport)) or f"{mac or ip}/{proto}/{iport}"  # the external port changes on renewal
            current.append({"key": key, "ip": ip, "mac": mac, "proto": proto, "int_port": iport, "ext_port": eport,
                            "lease": lease, "descr": descr, "enabled": e.get("NewEnabled") == "1"})
            if key not in known:
                self.db.x("INSERT OR IGNORE INTO upnp_maps(key,mac,ip,proto,int_port,first_seen) VALUES(?,?,?,?,?,?)",
                          (key, mac, ip, proto, iport, now))
                known.add(key)
                if not baseline:
                    where = (f" · the ISP uses CGNAT (router WAN IP {cgnat}): reachable only from inside the ISP's "
                             "network, not from the internet" if cgnat else "")
                    self.db.add_event("upnp_new", "warning",
                                      "A device opened a port on the router" if cgnat else
                                      "A device opened a port to the internet",
                                      f"{device_label(self.db, ip=ip)} · {proto} {eport} → {iport}"
                                      + (" · permanent" if lease == 0 else "") + (f" · {descr}" if descr else "") + where)
                    self.st.events_changed.set()
        self.db.many("UPDATE upnp_maps SET ip=?, ext_port=?, descr=?, lease=?, last_seen=? WHERE key=?",
                     [(m["ip"], m["ext_port"], m["descr"], m["lease"], now, m["key"]) for m in current])
        if baseline:
            self.db.meta_set("upnp_baseline", now)
        self.upnp_maps, self.upnp_at = current, now

    def check_dhcp(self):
        """Send a DHCPDISCOVER (without requesting an address) and record who offers. Only the router should answer."""
        iface, gw = self.st.cfg["iface"], self.st.cfg["gateway"]
        _, _, mymac = iface_info(iface)
        mac_b, xid = bytes.fromhex(mymac.replace(":", "")), os.urandom(4)
        chaddr = bytes([mac_b[0] | 0x02]) + mac_b[1:]  # own MAC with the local bit set: leaves the Pi's lease alone
        bootp = (b"\x01\x01\x06\x00" + xid + b"\x00\x00\x80\x00" + b"\0" * 16 + chaddr + b"\0" * 202
                 + b"\x63\x82\x53\x63\x35\x01\x01\x37\x03\x01\x03\x06\xff").ljust(300, b"\0")  # some servers ignore messages under 300 bytes
        udp = struct.pack("!HHHH", 68, 67, 8 + len(bootp), 0) + bootp
        iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, b"\0" * 4, b"\xff" * 4)
        iph = iph[:10] + struct.pack("!H", icmp_checksum(iph)) + iph[12:]
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
        servers = {}
        try:
            s.bind((iface, 0))
            s.send(b"\xff" * 6 + mac_b + b"\x08\x00" + iph + udp)
            end = time.time() + 4
            while (left := end - time.time()) > 0:
                if not select.select([s], [], [], left)[0]:
                    break
                pkt = s.recv(2048)
                if len(pkt) < 34 or pkt[12:14] != b"\x08\x00" or pkt[23] != 17:
                    continue
                u = 14 + (pkt[14] & 0x0F) * 4
                b = pkt[u + 8:]
                if pkt[u:u + 4] != struct.pack("!HH", 67, 68) or len(b) < 240 or b[4:8] != xid:
                    continue
                sid, i = socket.inet_ntoa(pkt[26:30]), 240
                while i + 1 < len(b) and b[i] != 255:  # option 54: server identifier
                    if b[i] == 0:
                        i += 1
                        continue
                    if b[i] == 54 and b[i + 1] == 4:
                        sid = socket.inet_ntoa(b[i + 2:i + 6])
                    i += 2 + b[i + 1]
                servers[sid] = pkt[6:12].hex(":")
        finally:
            s.close()
        self.dhcp_servers, self.dhcp_at = [{"ip": k, "mac": v} for k, v in servers.items()], time.time()
        for sid, smac in servers.items():
            if sid != gw and self.db.alert_once(
                    f"dhcp:{sid}", 6 * 3600, "rogue_dhcp", "critical", "Another DHCP server is on the network",
                    f"{device_label(self.db, mac=smac)} hands out addresses as {sid}. It can redirect traffic from "
                    "devices that connect; it is usually a misconfigured second router or extender."):
                self.st.events_changed.set()


# ---------------------------------------------------------------- monitor (outages and alerts)
class Monitor(threading.Thread):
    def __init__(self, st, db):
        super().__init__(daemon=True, name="monitor")
        self.st, self.db = st, db
        self.alert_state = {}  # kind -> {"active": bool, "last": ts}
        self.next_eval = 0
        self.next_dns = 0
        self.last_outage_end = 0.0

    def monitor_side(self, now, gw_ok, grace):
        """If the Pi lost connectivity but the home did not, return why; otherwise None. Without this, a Pi-only
        problem would be recorded as an internet outage and packet loss."""
        st = self.st
        try:
            ip = iface_info(st.cfg["iface"])[0]
        except (IndexError, KeyError, OSError, ValueError, subprocess.CalledProcessError):
            return "this monitor has no IP address (cable or DHCP)"
        oc = st.own_conflict
        if oc and now - oc["ts"] < 300:
            return f"another device ({device_label(self.db, mac=oc['mac'])}) is answering for this monitor's IP {ip}"
        isp = next((t for t in st.targets if t["kind"] == "isp"), None)
        with st.lock:
            isp_silent = bool(isp and isp["ip"]) and now - st.last_reply[isp["id"]] > grace
            rx = [r for t, r, _ in st.wan_live if t >= now - 30]
        # All home traffic goes through the ISP's first hop: if traffic flows and the Pi cannot reach that hop,
        # the problem is between the Pi and the router, not the internet.
        # An idle home still moves some kbps; in a real outage download drops to ~0.
        if gw_ok and isp_silent and len(rx) >= 5 and sum(rx) / len(rx) > 10e3:
            return (f"the router answers and the home is still moving {sum(rx) / len(rx) / 1e6:.1f} Mbps, "
                    "but this monitor cannot reach the ISP")
        return None

    def run(self):
        cfg = self.st.cfg
        inet = [t["id"] for t in self.st.targets if t["kind"] == "internet"]
        gw = [t["id"] for t in self.st.targets if t["kind"] == "router"]
        next_side = 0.0
        while True:
            self.st.beat("monitor")
            now = time.time()
            # A ping result can arrive up to ping_timeout later; compensate for that delay.
            grace = cfg["outage_after_s"] + cfg["ping_timeout"]
            with self.st.lock:
                last_inet = max(self.st.last_reply[i] for i in inet)
                last_gw = max(self.st.last_reply[i] for i in gw) if gw else now
            down = now - last_inet > grace
            if down and now >= next_side:
                next_side = now + 5
                self.track_down(last_inet, self.monitor_side(now, now - last_gw <= grace, grace),
                                "The router is not responding (local network)" if now - last_gw > grace
                                else "No internet; the router is responding")
            elif not down:
                next_side = 0.0
                self.end_down(last_inet)
            if now >= self.next_dns:
                self.st.dns_ms = dns_query_ms(cfg["dns_server"], cfg["dns_name"])
                self.next_dns = now + cfg["dns_interval"]
            if now >= self.next_eval:
                self.evaluate_quality(inet)
                self.watch_grade()
                self.next_eval = now + 60
            time.sleep(1)

    def track_down(self, since, side, cause):
        """Open the outage event: internet, or Pi-only (side). A Pi-only issue stays open until connectivity
        returns: at night the home barely moves traffic and the signal would flap."""
        st = self.st
        o, mi = st.outage, st.monitor_issue
        if mi:
            return
        if side:
            text = side[0].upper() + side[1:]
            if o:  # started as an outage, turned out to be the Pi: fix the same event
                self.db.x("UPDATE events SET kind='monitor_issue', severity='warning', title=?, detail=? WHERE id=?",
                          ("This monitor lost its connection", text, o["id"]))
                st.monitor_issue, st.outage = {"id": o["id"], "since": o["since"], "cause": text}, None
            else:
                eid = self.db.add_event("monitor_issue", "warning", "This monitor lost its connection", text, ts=since)
                st.monitor_issue = {"id": eid, "since": since, "cause": text}
            st.events_changed.set()
        elif o is None:
            eid = self.db.add_event("outage", "critical", "Internet down", cause, ts=since)
            st.outage = {"id": eid, "since": since, "cause": cause}

    def end_down(self, last_inet):
        st = self.st
        for attr in ("outage", "monitor_issue"):
            o = getattr(st, attr)
            if o is None:
                continue
            self.db.x("UPDATE events SET ts_end=?, detail=? WHERE id=?",
                      (last_inet, f"{o['cause']} · lasted {fmt_dur(last_inet - o['since'])}", o["id"]))
            setattr(st, attr, None)
            self.last_outage_end = time.time()
            st.events_changed.set()

    def evaluate_quality(self, inet):
        cfg = self.st.cfg
        since = time.time() - cfg["alert_window_min"] * 60
        # An outage (or a Pi-only issue) has its own event: don't also count it as loss or latency.
        if self.st.outage or self.st.monitor_issue or self.last_outage_end > since:
            return
        sent = recv = 0
        rtt_sum = 0.0
        with self.st.lock:
            for tid in inet:
                for ts, rtt in self.st.ping_live[tid]:
                    if ts >= since:
                        sent += 1
                        if rtt is not None:
                            recv += 1
                            rtt_sum += rtt
        if sent < 60 * len(inet):
            return
        loss = 100 * (1 - recv / sent)
        avg = rtt_sum / recv if recv else None
        self.check("loss", loss > cfg["alert_loss_pct"], loss < cfg["alert_loss_pct"] * 0.5,
                   "High packet loss", f"{loss:.1f}% over the last {cfg['alert_window_min']} min")
        if avg is not None:
            self.check("latency", avg > cfg["alert_latency_ms"], avg < cfg["alert_latency_ms"] * 0.7,
                       "High latency", f"{avg:.0f} ms average over the last {cfg['alert_window_min']} min")

    def watch_grade(self):
        """Live grade (no tests or past outages): C or worse for 5 min alerts; A or B for 10 min clears it."""
        api = getattr(self, "api", None)
        s = self.alert_state.setdefault("grade", {"active": False, "last": 0, "bad": 0, "ok": 0})
        # After an outage, the 5-min window still holds the lost pings: it would alert on the same outage twice.
        if api is None or self.st.outage or self.st.monitor_issue or time.time() - self.last_outage_end < 300:
            s["bad"] = 0
            return
        try:
            g = api.grade(api.snapshot(), live_only=True)
        except Exception as e:  # noqa: BLE001
            log.warning("grade: %s", e)
            return
        if g["letter"] in "CDF":
            s["bad"] += 1
            s["ok"] = 0
        else:
            s["ok"] += 1
            s["bad"] = 0
        cooldown = self.st.cfg["alert_cooldown_min"] * 60
        if s["bad"] >= 5 and not s["active"] and time.time() - s["last"] > cooldown:
            self.db.add_event("grade", "warning", f"Connection degraded: grade {g['letter']}", " · ".join(g["reasons"]))
            s.update(active=True, last=time.time())
            self.st.events_changed.set()
        elif s["active"] and s["ok"] >= 10:
            self.db.add_event("grade_ok", "good", "Connection back to normal", f"Grade {g['letter']}")
            s["active"] = False
            self.st.events_changed.set()

    def check(self, kind, bad, good, title, detail):
        s = self.alert_state.setdefault(kind, {"active": False, "last": 0})
        cooldown = self.st.cfg["alert_cooldown_min"] * 60
        if bad and not s["active"] and time.time() - s["last"] > cooldown:
            self.db.add_event(kind, "warning", title, detail)
            s.update(active=True, last=time.time())
        elif good and s["active"]:
            s["active"] = False
            self.db.add_event(kind + "_ok", "good", title.replace("High ", "").capitalize() + " back to normal", detail)


def fmt_dur(s):
    s = int(round(s))
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min {s % 60} s"
    return f"{s // 3600} h {s % 3600 // 60} min"


# ---------------------------------------------------------------- writer and rollups
class Writer(threading.Thread):
    def __init__(self, st, db):
        super().__init__(daemon=True, name="writer")
        self.st, self.db = st, db

    def run(self):
        last_hour = last_clean = 0
        while True:
            time.sleep(60 - time.time() % 60 + 5)  # 5 s after each minute
            self.st.beat("writer")
            try:
                self.flush()
                now = time.time()
                if now - last_hour >= 290:
                    self.rollup_hours()
                    last_hour = now
                if now - last_clean > 6 * 3600:
                    self.cleanup()
                    last_clean = now
            except Exception:  # noqa: BLE001
                log.exception("writer")

    def flush(self, final=False):
        st = self.st
        # Each minute is closed 5 s after it ends (pings wait up to 2 s for a reply).
        cutoff = minute_of(time.time()) + (60 if final else 0)
        with st.lock:
            raw, st.wan_pending = st.wan_pending, []
            wmins = {m: v for m, v in st.wan_min.items() if m < cutoff}
            for m in wmins:
                del st.wan_min[m]
            pmins = {k: v for k, v in st.ping_min.items() if k[0] < cutoff}
            for k in pmins:
                del st.ping_min[k]
        with self.db.lock:
            c = self.db.conn
            c.executemany("INSERT INTO wan_raw(ts,dt,rx,tx) VALUES(?,?,?,?)", raw)
            c.executemany(
                "INSERT INTO wan_min(ts,rx,tx,rx_peak,tx_peak,secs) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(ts) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx, "
                "rx_peak=max(rx_peak,excluded.rx_peak), tx_peak=max(tx_peak,excluded.tx_peak), "
                "secs=secs+excluded.secs",
                [(m, *v) for m, v in wmins.items()])
            c.executemany(
                "INSERT INTO ping_min(ts,target,sent,recv,rtt_sum,rtt_min,rtt_max,jit_sum,jit_n) "
                "VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(ts,target) DO UPDATE SET "
                "sent=sent+excluded.sent, recv=recv+excluded.recv, rtt_sum=rtt_sum+excluded.rtt_sum, "
                "rtt_min=min(coalesce(rtt_min,excluded.rtt_min),coalesce(excluded.rtt_min,rtt_min)), "
                "rtt_max=max(coalesce(rtt_max,excluded.rtt_max),coalesce(excluded.rtt_max,rtt_max)), "
                "jit_sum=jit_sum+excluded.jit_sum, jit_n=jit_n+excluded.jit_n",
                [(k[0], k[1], a["sent"], a["recv"], a["sum"], a["min"], a["max"], a["jit"], a["jn"])
                 for k, a in pmins.items()])
            c.commit()
            c.execute("PRAGMA wal_checkpoint(PASSIVE)")

    def rollup_hours(self):
        start = int(time.time() // 3600 * 3600) - 3 * 3600  # recompute the last 3 h
        with self.db.lock:
            c = self.db.conn
            c.execute("DELETE FROM wan_hour WHERE ts>=?", (start,))
            c.execute("INSERT INTO wan_hour SELECT ts/3600*3600, sum(rx), sum(tx), max(rx_peak), "
                      "max(tx_peak), sum(secs) FROM wan_min WHERE ts>=? GROUP BY ts/3600", (start,))
            c.execute("DELETE FROM ping_hour WHERE ts>=?", (start,))
            c.execute("INSERT INTO ping_hour SELECT ts/3600*3600, target, sum(sent), sum(recv), "
                      "sum(rtt_sum), min(rtt_min), max(rtt_max), sum(jit_sum), sum(jit_n) FROM ping_min "
                      "WHERE ts>=? GROUP BY ts/3600, target", (start,))
            c.commit()

    def cleanup(self):
        cfg = self.st.cfg
        now = time.time()
        with self.db.lock:
            c = self.db.conn
            c.execute("DELETE FROM wan_raw WHERE ts<?", (now - cfg["raw_retention_h"] * 3600,))
            c.execute("DELETE FROM wan_min WHERE ts<?", (now - cfg["minute_retention_d"] * 86400,))
            c.execute("DELETE FROM ping_min WHERE ts<?", (now - cfg["minute_retention_d"] * 86400,))
            svc = [t["id"] for t in self.st.targets if t["kind"] == "service"]
            if svc:
                c.execute(f"DELETE FROM ping_min WHERE ts<? AND target IN ({','.join('?' * len(svc))})",
                          (now - cfg["service_retention_d"] * 86400, *svc))
            c.execute("DELETE FROM events WHERE ts<?", (now - 365 * 86400,))
            c.commit()
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")


# ---------------------------------------------------------------- notifications (ntfy)
class Notifier(threading.Thread):
    KINDS = {"outage", "monitor_issue", "ip_conflict", "new_device", "loss", "latency", "loss_ok", "latency_ok",
             "wan_reconnect", "grade", "grade_ok", *SEC_KINDS}
    SPANS = ("outage", "monitor_issue")  # sent when they end, with their duration

    def __init__(self, st, db):
        super().__init__(daemon=True, name="notify")
        self.st, self.db = st, db

    def run(self):
        while True:
            self.st.beat("notify")
            topic = self.st.cfg.get("ntfy_topic")
            if topic:
                try:
                    self.send_pending(topic)
                except Exception as e:  # noqa: BLE001
                    log.info("ntfy pending: %s", e)
            self.st.events_changed.wait(15)
            self.st.events_changed.clear()

    def send_pending(self, topic):
        old = time.time() - 6 * 3600
        self.db.x("UPDATE events SET notified=2 WHERE notified=0 AND ts<?", (old,))
        rows = self.db.q("SELECT * FROM events WHERE notified=0 ORDER BY ts LIMIT 20")
        for e in rows:
            if e["kind"] not in self.KINDS or (e["kind"] in self.SPANS and e["ts_end"] is None):
                if e["kind"] not in self.KINDS:
                    self.db.x("UPDATE events SET notified=2 WHERE id=?", (e["id"],))
                continue
            when = datetime.fromtimestamp(e["ts"]).strftime("%H:%M")
            if e["kind"] in self.SPANS:
                end = datetime.fromtimestamp(e["ts_end"]).strftime("%H:%M")
                msg = f"From {when} to {end}. {e['detail']}"
            else:
                msg = f"{when} · {e['detail']}"
            prio = {"critical": "high", "warning": "default", "good": "low"}.get(e["severity"], "default")
            req = urllib.request.Request(
                f"{self.st.cfg['ntfy_server'].rstrip('/')}/{topic}", msg.encode(),
                {"Title": _hdr(e["title"]), "Priority": prio, "Tags": "satellite"})
            urllib.request.urlopen(req, timeout=10).read()
            self.db.x("UPDATE events SET notified=1 WHERE id=?", (e["id"],))


def _hdr(s):
    # HTTP headers are latin-1; ntfy accepts UTF-8 encoded per RFC 2047.
    try:
        s.encode("latin-1")
        return s
    except UnicodeEncodeError:
        import base64
        return "=?UTF-8?B?" + base64.b64encode(s.encode()).decode() + "?="


# ---------------------------------------------------------------- web API
GRADE_LIMITS = {"loss": (0.3, 1, 2, 5), "lat": (20, 50, 100), "jit": (6, 15, 30), "bloat": (30, 75, 150),
                "router": (5, 10), "outage_s": (0, 1800)}


def grade_of(m):
    """A-F grade: the worst across criteria. Thresholds in GRADE_LIMITS (B, C, D and F). Returns (letter, reasons)."""
    f1 = lambda v: f"{v:.1f}"
    worst, why = 0, []

    def rate(key, value, text):
        nonlocal worst
        if value is None:
            return
        lvl = sum(value > x for x in GRADE_LIMITS[key])
        if lvl:
            worst = max(worst, lvl)
            why.append(text(value))
    if m.get("outage_now"):
        worst = 4
        why.append("No internet right now")
    rate("loss", m.get("loss"), lambda v: f"Packet loss {f1(v)}%")
    rate("lat", m.get("lat_over"), lambda v: f"Latency {v:.0f} ms above normal")
    rate("jit", m.get("jit"), lambda v: f"Jitter {f1(v)} ms")
    src = " (speed test)" if m.get("bloat_src") == "test" else ""
    rate("bloat", m.get("bloat"), lambda v: f"Latency rises {v:.0f} ms under load{src}")
    rate("router", m.get("router"), lambda v: f"Slow router ({v:.0f} ms)")
    if m.get("outages"):
        rate("outage_s", m.get("outage_s"), lambda v: f"{m['outages']} outage(s), {fmt_dur(v)}")
    return "ABCDF"[worst], why


RANGES = {  # range -> (seconds, bucket size in s, table)
    "1h": (3600, 60, "min"),
    "6h": (6 * 3600, 60, "min"),
    "24h": (86400, 120, "min"),
    "7d": (7 * 86400, 900, "min"),
    "30d": (30 * 86400, 3600, "hour"),
    "365d": (365 * 86400, 43200, "hour"),
}


class Api:
    def __init__(self, st, db):
        self.st, self.db = st, db
        self._ctx = (0.0, None)  # (ts, history context), cached 60 s

    def _history_ctx(self):
        """History context (cached 60 s): normal latency, outages, load, 24 h averages and daily grades."""
        ts, ctx = self._ctx
        if ctx is not None and time.time() - ts < 60:
            return ctx
        now = time.time()
        inet = [t["id"] for t in self.st.targets if t["kind"] == "internet"]
        marks = ",".join("?" * len(inet))
        avgs = sorted(r["a"] for r in self.db.q(
            f"SELECT sum(rtt_sum)/sum(recv) a FROM ping_min WHERE ts>=? AND target IN ({marks}) "
            f"AND recv>0 GROUP BY ts", (now - 7 * 86400, *inet)))
        baseline = avgs[len(avgs) // 10] if len(avgs) >= 30 else None  # 10th percentile of the last 7 days
        outs = self.db.q("SELECT ts, ts_end FROM events WHERE kind='outage' AND ts>=? AND ts_end IS NOT NULL",
                         (now - 86400,))
        rec = self.db.q("SELECT max(ts) t FROM events WHERE kind='wan_reconnect' AND ts>=?", (now - 86400,))
        # Latency under load (bufferbloat): minutes with average download > 30% of the plan.
        plan = (self.st.cfg["plan_down_mbps"] or 0) * 1e6
        loaded = sorted(r["a"] for r in self.db.q(
            f"SELECT sum(p.rtt_sum)/sum(p.recv) a, max(w.rx*8.0/w.secs) bps FROM ping_min p "
            f"JOIN wan_min w ON w.ts=p.ts WHERE p.ts>=? AND p.target IN ({marks}) AND p.recv>0 "
            f"AND w.secs>0 GROUP BY p.ts", (now - 86400, *inet)) if plan and r["bps"] > 0.3 * plan)
        bloat = (loaded[len(loaded) // 2] - baseline) if baseline is not None and len(loaded) >= 3 else None
        t24 = {r["target"]: (r["a"], r["l"]) for r in self.db.q(
            "SELECT target, sum(rtt_sum)/nullif(sum(recv),0) a, 100.0*(1-1.0*sum(recv)/sum(sent)) l "
            "FROM ping_min WHERE ts>=? GROUP BY target", (now - 86400,))}
        ctx = {"baseline": baseline, "bloat": bloat, "loaded_min": len(loaded), "outages": len(outs),
               "outage_s": sum(o["ts_end"] - o["ts"] for o in outs), "reconnect": rec[0]["t"], "t24": t24}
        ctx["days"] = self.daily_grades(baseline, inet)
        self._ctx = (now, ctx)
        return ctx

    def daily_grades(self, baseline, inet):
        """Grade for each of the last 7 days from the hourly rollups."""
        day0 = datetime.now().astimezone().replace(hour=0, minute=0, second=0, microsecond=0)
        start = (day0 - timedelta(days=6)).timestamp()
        marks = ",".join("?" * len(inet))
        q = ("SELECT date(ts,'unixepoch','localtime') d, sum(sent) s, sum(recv) r, sum(rtt_sum) rs, "
             "sum(jit_sum) js, sum(jit_n) jn FROM ping_hour WHERE ts>=? AND target IN ({}) GROUP BY d")
        net = {r["d"]: r for r in self.db.q(q.format(marks), (start, *inet))}
        gw = {r["d"]: r for r in self.db.q(q.format("?"), (start, "router"))}
        outs, speed = {}, {}
        for o in self.db.q("SELECT ts, ts_end FROM events WHERE kind='outage' AND ts>=? AND ts_end IS NOT NULL", (start,)):
            d = datetime.fromtimestamp(o["ts"]).strftime("%Y-%m-%d")
            n, secs = outs.get(d, (0, 0))
            outs[d] = (n + 1, secs + o["ts_end"] - o["ts"])
        for t in self.db.q("SELECT ts, loaded_rtt-base_rtt x FROM speedtests WHERE ts>=? AND x IS NOT NULL", (start,)):
            speed.setdefault(datetime.fromtimestamp(t["ts"]).strftime("%Y-%m-%d"), []).append(t["x"])
        days = []
        for d, r in sorted(net.items()):
            if not r["s"] or not r["r"]:
                continue
            g = gw.get(d)
            xs = sorted(speed.get(d, []))
            n, secs = outs.get(d, (0, 0))
            letter, why = grade_of({
                "loss": 100 * (1 - r["r"] / r["s"]),
                "lat_over": r["rs"] / r["r"] - baseline if baseline is not None else None,
                "jit": r["js"] / r["jn"] if r["jn"] else None,
                "bloat": xs[len(xs) // 2] if xs else None, "bloat_src": "test",
                "router": g["rs"] / g["r"] if g and g["r"] else None,
                "outages": n, "outage_s": secs})
            days.append({"date": d, "letter": letter, "reasons": why})
        return days

    def diagnosis(self, snap):
        """Explain the connection state in plain words. Returns [{level, text}], most severe first."""
        cfg = self.st.cfg
        p = snap["ping"]
        inet = [v for v in p.values() if v["kind"] == "internet"]
        gw = next((v for v in p.values() if v["kind"] == "router"), None)
        avg = lambda k: (lambda xs: sum(xs) / len(xs) if xs else None)([v[k] for v in inet if v[k] is not None])
        lat, jit, loss = avg("avg5"), avg("jitter5"), avg("loss5")
        ctx = self._history_ctx()
        hm = lambda t: datetime.fromtimestamp(t).strftime("%H:%M")
        f1 = lambda v: f"{v:.1f}"
        out = []
        o = snap["outage"]
        mi = snap.get("monitor_issue")
        if mi:
            out.append(("warning", f"This monitor lost its connection at {hm(mi['since'])}: {mi['cause'][0].lower()}"
                                   f"{mi['cause'][1:]}. The home connection is not affected; measurements are paused."))
            o = o or mi  # the checks below rely on pings that are invalid now: skip them
        if snap["outage"]:
            if o["cause"].startswith("The router"):
                out.append(("critical", f"The router has not responded since {hm(o['since'])}. Check that it is "
                                        "on and that the Raspberry Pi's cable is still plugged in."))
            else:
                out.append(("critical", f"No internet since {hm(o['since'])}. The router is responding, so "
                                        "the outage is on the ISP side."))
        if gw and gw["avg5"] is not None and (gw["avg5"] > 5 or (gw["loss5"] or 0) > 1):
            out.append(("warning", f"The home network is slow: the router takes {gw['avg5']:.0f} ms to respond "
                                   "over cable (normal is under 2 ms). It may be overloaded."))
        if not o and loss is not None and loss > 1 and (gw is None or (gw["loss5"] or 0) <= 0.5):
            out.append(("warning", f"{f1(loss)}% of packets to the internet are lost, but none inside "
                                   "the home: the problem is with the ISP."))
        base = ctx["baseline"]
        if not o and lat is not None and base is not None and lat > base + 30:
            plan = (cfg["plan_down_mbps"] or 0) * 1e6
            with self.st.lock:
                peak = max((r for t, r, _ in self.st.wan_live if t >= time.time() - 300), default=0)
            load = (" It matches heavy network use: downloads fill the router's queue "
                    "(bufferbloat), which hurts calls and games." if plan and peak > 0.7 * plan else "")
            out.append(("warning", f"Latency is {lat:.0f} ms, {lat - base:.0f} ms above "
                                   f"normal ({base:.0f} ms).{load}"))
        if not o and jit is not None and jit > 10:
            out.append(("warning", f"High jitter ({jit:.0f} ms): video calls may break up."))
        dns = snap["dns_ms"]
        if not o and (dns is None or dns > 150):
            out.append(("warning", "The router's DNS is not responding." if dns is None else
                        f"The router's DNS takes {dns:.0f} ms: pages may be slow to start loading."))
        plan = cfg["plan_down_mbps"]
        if snap["rx_bps"] and plan and snap["rx_bps"] > 0.9 * plan * 1e6:
            out.append(("info", "Download is close to the plan's maximum right now."))
        if ctx["outages"]:
            out.append(("info", f"{ctx['outages']} internet outage(s) in the last 24 h, "
                                f"{fmt_dur(ctx['outage_s'])} in total."))
        if ctx["reconnect"]:
            out.append(("info", f"The router restarted its WAN connection at {hm(ctx['reconnect'])}."))
        if not any(lv in ("critical", "warning") for lv, _ in out) and lat is not None:
            out.insert(0, ("good", f"All good: {lat:.0f} ms latency, {f1(jit or 0)} ms jitter and "
                                   f"{f1(loss or 0)}% packet loss."))
        order = {"critical": 0, "warning": 1, "good": 2, "info": 3}
        return [{"level": lv, "text": tx} for lv, tx in sorted(out, key=lambda x: order[x[0]])]

    def grade(self, snap, live_only=False):
        """A to F grade. live_only: only what happens now (for alerts), without tests or past outages."""
        p = snap["ping"]
        inet = [v for v in p.values() if v["kind"] == "internet"]
        gw = next((v for v in p.values() if v["kind"] == "router"), None)
        avg = lambda k: (lambda xs: sum(xs) / len(xs) if xs else None)([v[k] for v in inet if v[k] is not None])
        lat = avg("avg5")
        ctx = self._history_ctx()
        m = {"outage_now": bool(snap["outage"]), "loss": avg("loss5"), "jit": avg("jitter5"),
             "lat_over": lat - ctx["baseline"] if lat is not None and ctx["baseline"] is not None else None,
             "router": gw and gw["avg5"]}
        if snap.get("monitor_issue"):  # the Pi's pings don't measure the network while it is offline
            m.update(loss=None, jit=None, lat_over=None, router=None)
        st = snap.get("speedtest")
        if not live_only:
            if st and st["loaded_rtt"] and st["base_rtt"] and time.time() - st["ts"] < 86400:
                m.update(bloat=st["loaded_rtt"] - st["base_rtt"], bloat_src="test")
            else:
                m.update(bloat=ctx["bloat"], bloat_src="network")
            m.update(outages=ctx["outages"], outage_s=ctx["outage_s"])
        letter, why = grade_of(m)
        return {"letter": letter, "reasons": why, "bloat_ms": m.get("bloat"), "bloat_src": m.get("bloat_src"),
                "loaded_min": ctx["loaded_min"], "days": [] if live_only else ctx["days"]}

    def observe(self, body):
        """Servers the Mac's apps really use (sent by the menu bar app every 15 s)."""
        now = time.time()
        by_id = {t["id"]: t for t in self.st.targets if t.get("observe")}
        n = 0
        for o in (body.get("obs") or [])[:20]:
            t = by_id.get(o.get("id"))
            ip = ipaddress.ip_address(o.get("ip"))  # ValueError if not an IP
            port = int(o.get("port") or 0)
            if not t or not ip.is_global or not 0 < port < 65536:
                continue
            proto = o.get("proto") if o.get("proto") in ("tcp", "udp", "quic") else "udp"
            rtt = o.get("rtt")
            rtt = float(rtt) if isinstance(rtt, (int, float)) and 0 < rtt < 10000 else None
            ip = str(ip)
            self.db.x("INSERT INTO app_servers(service,ip,port,proto,first_seen,last_seen,rtt_mac) "
                      "VALUES(?,?,?,?,?,?,?) ON CONFLICT(service,ip,port,proto) DO UPDATE SET "
                      "last_seen=excluded.last_seen, rtt_mac=coalesce(excluded.rtt_mac, rtt_mac)",
                      (t["id"], ip, port, proto, now, now, rtt))
            with self.st.lock:
                self.st.observed[t["id"]] = {"ip": ip, "port": port, "proto": proto, "seen": now, "rtt_mac": rtt}
                use_server(t, ip, port, proto)
            n += 1
        return n

    def servers(self):
        return self.db.q("SELECT * FROM app_servers ORDER BY last_seen DESC LIMIT 200")

    def snapshot(self):
        st, cfg = self.st, self.st.cfg
        now = time.time()
        with st.lock:
            last = st.wan_live[-1] if st.wan_live else None
            pings = {}
            t24 = self._ctx[1]["t24"] if self._ctx[1] else {}
            for t in st.targets:
                vals = [v for v in st.ping_live[t["id"]] if v[0] >= now - 300]
                ok = [r for _, r in vals if r is not None]
                jit = [abs(a - b) for a, b in zip(ok, ok[1:])]
                lastv = next((r for _, r in reversed(st.ping_live[t["id"]]) if r is not None), None)
                pings[t["id"]] = {
                    "name": t["name"], "internet": t["internet"], "kind": t["kind"], "host": t["host"],
                    "last": lastv,
                    "avg5": sum(ok) / len(ok) if ok else None,
                    "jitter5": sum(jit) / len(jit) if jit else None,
                    "loss5": 100 * (1 - len(ok) / len(vals)) if vals else None,
                    "avg24": (t24.get(t["id"]) or (None, None))[0], "loss24": (t24.get(t["id"]) or (None, None))[1],
                }
                if t.get("own"):
                    pings[t["id"]]["observed"] = st.observed.get(t["id"])
                    pings[t["id"]]["via"] = {"icmp": "ping", "tcp": f"TCP {t['port']}"}.get(t["method"])
            pend_rx = sum(v[0] for v in st.wan_min.values())
            pend_tx = sum(v[1] for v in st.wan_min.values())
            outage = dict(st.outage) if st.outage else None
            monitor_issue = dict(st.monitor_issue) if st.monitor_issue else None
            wan = dict(st.wan_status)
        day0 = datetime.now().astimezone().replace(hour=0, minute=0, second=0, microsecond=0)
        month0 = day0.replace(day=1)
        today = self.db.q("SELECT coalesce(sum(rx),0) rx, coalesce(sum(tx),0) tx FROM wan_min WHERE ts>=?",
                          (day0.timestamp(),))[0]
        month = self.db.q("SELECT coalesce(sum(rx),0) rx, coalesce(sum(tx),0) tx FROM wan_min WHERE ts>=?",
                          (month0.timestamp(),))[0]
        online = self.db.q("SELECT count(*) n FROM devices WHERE last_seen>=?",
                           (now - cfg["online_window_s"],))[0]["n"]
        since = self.db.meta_get("started_at")
        snap = {
            "ts": now,
            "rx_bps": last[1] if last else None, "tx_bps": last[2] if last else None,
            "sample_ts": last[0] if last else None,
            "plan_down_mbps": cfg["plan_down_mbps"], "plan_up_mbps": cfg["plan_up_mbps"],
            "ping": pings, "dns_ms": st.dns_ms, "outage": outage, "monitor_issue": monitor_issue, "wan": wan,
            "today": {"rx": today["rx"] + pend_rx, "tx": today["tx"] + pend_tx},
            "month": {"rx": month["rx"] + pend_rx, "tx": month["tx"] + pend_tx},
            "devices_online": online, "collecting_since": float(since) if since else None,
            "router_name": st.router_name,
            "speedtest": (self.db.q("SELECT * FROM speedtests ORDER BY ts DESC LIMIT 1") or [None])[0],
        }
        snap["diagnosis"] = self.diagnosis(snap)
        snap["grade"] = self.grade(snap)
        return snap

    def live_series(self, since=None):
        """Last 15 min; with since, only points newer than that."""
        since = max(since or 0, time.time() - 900)
        with self.st.lock:
            wan = [v for v in self.st.wan_live if v[0] > since]
            ping = {k: [x for x in v if x[0] > since] for k, v in self.st.ping_live.items()}
        return {"wan": [[round(t, 1), round(r), round(x)] for t, r, x in wan],
                "ping": {k: [[round(t, 1), None if r is None else round(r, 2)] for t, r in v]
                         for k, v in ping.items()}}

    def history(self, rng, services=False):
        span, bucket, table = RANGES[rng]
        skip = set() if services else {t["id"] for t in self.st.targets if t["kind"] == "service"}
        since = time.time() - span
        wt, pt = f"wan_{table}", f"ping_{table}"
        wan = self.db.q(
            f"SELECT ts/{bucket}*{bucket} AS t, sum(rx) rx, sum(tx) tx, max(rx_peak) rxp, max(tx_peak) txp, "
            f"sum(secs) secs FROM {wt} WHERE ts>=? GROUP BY ts/{bucket} ORDER BY t", (since,))
        ping = self.db.q(
            f"SELECT ts/{bucket}*{bucket} AS t, target, sum(sent) sent, sum(recv) recv, sum(rtt_sum) rs, "
            f"min(rtt_min) mn, max(rtt_max) mx, sum(jit_sum) js, sum(jit_n) jn FROM {pt} WHERE ts>=? "
            f"GROUP BY ts/{bucket}, target ORDER BY t", (since,))
        out_p = {}
        for r in ping:
            if r["target"] in skip:
                continue
            out_p.setdefault(r["target"], []).append([
                r["t"], round(r["rs"] / r["recv"], 2) if r["recv"] else None,
                r["mn"], r["mx"], round(r["js"] / r["jn"], 2) if r["jn"] else None,
                round(100 * (1 - r["recv"] / r["sent"]), 2) if r["sent"] else None])
        return {"range": rng, "bucket": bucket,
                "wan": [[r["t"], round(r["rx"] * 8 / r["secs"]) if r["secs"] else None,
                         round(r["tx"] * 8 / r["secs"]) if r["secs"] else None,
                         round(r["rxp"] or 0), round(r["txp"] or 0), r["rx"], r["tx"]] for r in wan],
                "ping": out_p}

    def usage(self, days):
        since = (datetime.now().astimezone().replace(hour=0, minute=0, second=0, microsecond=0)
                 - timedelta(days=days - 1)).timestamp()
        hour0 = int(time.time() // 3600 * 3600)
        rows = self.db.q(
            "SELECT date(ts,'unixepoch','localtime') d, sum(rx) rx, sum(tx) tx FROM ("
            "SELECT ts, rx, tx FROM wan_hour WHERE ts>=? AND ts<? "
            "UNION ALL SELECT ts, rx, tx FROM wan_min WHERE ts>=?) GROUP BY d ORDER BY d",
            (since, hour0, hour0))
        return [[r["d"], r["rx"], r["tx"]] for r in rows]

    def devices(self):
        now = time.time()
        rows = self.db.q("SELECT * FROM devices ORDER BY (last_seen>=?) DESC, coalesce(name,vendor), ip",
                         (now - self.st.cfg["online_window_s"],))
        started = float(self.db.meta_get("started_at", now))
        for r in rows:
            r["online"] = r["last_seen"] >= now - self.st.cfg["online_window_s"]
            # "New": first seen in the last 24 h, after the first learning day.
            r["new"] = r["first_seen"] >= max(now - 86400, started + 86400)
            r["unknown"] = not r["name"] and not r["hostname"] and r["vendor"] in (None, "Unknown", "Private MAC")
        return rows

    def speedtests(self, limit):
        return self.db.q("SELECT * FROM speedtests ORDER BY ts DESC LIMIT ?", (limit,))

    def add_speedtest(self, d):
        num = lambda k, lo, hi: (lambda v: v if isinstance(v, (int, float)) and lo <= v <= hi else None)(d.get(k))
        dl, ul, rpm = num("dl_bps", 0, 1e11), num("ul_bps", 0, 1e11), num("rpm", 1, 1e6)
        if dl is None or ul is None:
            raise ValueError("missing dl_bps/ul_bps")
        ts = num("ts", time.time() - 86400 * 30, time.time() + 60) or time.time()
        text = lambda k: str(d.get(k) or "")[:80] or None
        # CoreWLAN reports 0 when it has no value: store NULL, not 0 dBm or 0 Mbps.
        self.db.x("INSERT OR REPLACE INTO speedtests VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                  (ts, dl, ul, rpm, num("base_rtt", 0, 10000), 60000 / rpm if rpm else None, text("iface"),
                   num("wifi_rssi", -120, -1), num("wifi_rate", 1, 1e5), text("endpoint"), text("source")))
        self._ctx = (0.0, None)  # the grade picks up the new test
        return ts

    def security(self):
        g = self.guard
        label = lambda m: device_label(self.db, ip=m["ip"])
        maps = self.db.q("SELECT key, first_seen FROM upnp_maps")
        first = {r["key"]: r["first_seen"] for r in maps}
        return {
            "upnp": [{**m, "device": label(m), "first_seen": first.get(m["key"])} for m in g.upnp_maps],
            "upnp_at": g.upnp_at,
            "dhcp": [{**d, "device": device_label(self.db, mac=d["mac"])} for d in g.dhcp_servers],
            "dhcp_at": g.dhcp_at,
            "gateway": self.st.cfg["gateway"],
            "canaries": g.canaries,
            "events": self.db.q("SELECT ts, kind, severity, title, detail FROM events WHERE kind IN (%s) "
                                "ORDER BY ts DESC LIMIT 20" % ",".join("?" * len(SEC_KINDS)), SEC_KINDS),
        }

    def events(self, limit):
        return self.db.q("SELECT id,ts,ts_end,kind,severity,title,detail FROM events "
                         "ORDER BY ts DESC LIMIT ?", (limit,))


MIME = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml",
        ".webmanifest": "application/manifest+json", ".png": "image/png"}


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], ConnectionError):  # a client hanging up is not an error
            super().handle_error(request, client_address)


def make_handler(api, static_dir):
    class H(BaseHTTPRequestHandler):
        server_version = "netmon"
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def send_json(self, obj, code=200):
            body = json.dumps(obj, separators=(",", ":")).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            u = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(u.query)
            try:
                if u.path == "/api/now":
                    return self.send_json(api.snapshot())
                if u.path == "/api/live":
                    since = float(qs.get("since", ["0"])[0] or 0)
                    return self.send_json({**api.snapshot(), "series": api.live_series(since)})
                if u.path == "/api/history":
                    rng = qs.get("range", ["24h"])[0]
                    if rng not in RANGES:
                        return self.send_json({"error": "bad range"}, 400)
                    return self.send_json(api.history(rng, qs.get("services", ["0"])[0] == "1"))
                if u.path == "/api/speedtests":
                    return self.send_json(api.speedtests(max(1, min(200, int(qs.get("limit", ["20"])[0])))))
                if u.path == "/api/usage":
                    days = max(1, min(366, int(qs.get("days", ["30"])[0])))
                    return self.send_json(api.usage(days))
                if u.path == "/api/devices":
                    return self.send_json(api.devices())
                if u.path == "/api/security":
                    return self.send_json(api.security())
                if u.path == "/api/servers":
                    return self.send_json(api.servers())
                if u.path == "/api/events":
                    return self.send_json(api.events(max(1, min(500, int(qs.get("limit", ["50"])[0])))))
                if u.path == "/api/stream":
                    return self.stream()
                if u.path == "/healthz":
                    return self.send_json({"ok": True})
                return self.static(u.path)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception:  # noqa: BLE001
                log.exception("GET %s", self.path)
                self.send_json({"error": "internal"}, 500)

        def do_POST(self):
            if self.path == "/api/observed":
                tok = api.st.cfg.get("observer_token")
                if not tok or not hmac.compare_digest(self.headers.get("X-Netmon-Token", ""), tok):
                    return self.send_json({"error": "forbidden"}, 403)
                n = int(self.headers.get("Content-Length", 0))
                if n > 16384:
                    return self.send_json({"error": "too large"}, 413)
                try:
                    return self.send_json({"ok": True, "n": api.observe(json.loads(self.rfile.read(n) or b"{}"))})
                except (ValueError, TypeError, AttributeError):
                    return self.send_json({"error": "bad request"}, 400)
            if self.path == "/api/speedtests":
                n = int(self.headers.get("Content-Length", 0))
                if n > 4096:
                    return self.send_json({"error": "too large"}, 413)
                try:
                    return self.send_json({"ok": True, "ts": api.add_speedtest(json.loads(self.rfile.read(n) or b"{}"))})
                except (ValueError, AttributeError) as e:
                    return self.send_json({"error": str(e)}, 400)
            m = re.fullmatch(r"/api/devices/([0-9a-f:]{17})", self.path)
            if not m:
                return self.send_json({"error": "not found"}, 404)
            n = int(self.headers.get("Content-Length", 0))
            if n > 2048:
                return self.send_json({"error": "too large"}, 413)
            try:
                name = (json.loads(self.rfile.read(n) or b"{}").get("name") or "").strip()[:40] or None
            except ValueError:
                return self.send_json({"error": "json"}, 400)
            api.db.x("UPDATE devices SET name=? WHERE mac=?", (name, m.group(1)))
            self.send_json({"ok": True, "name": name})

        def stream(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            while True:
                snap = api.snapshot()
                with api.st.lock:
                    pl = {k: (v[-1] if v else None) for k, v in api.st.ping_live.items()}
                snap["ping_last"] = {k: v[1] if v else None for k, v in pl.items()}
                snap["ping_last_ts"] = max((v[0] for v in pl.values() if v), default=None)
                self.wfile.write(b"data: " + json.dumps(snap, separators=(",", ":")).encode() + b"\n\n")
                self.wfile.flush()
                time.sleep(2)

        def static(self, path):
            if path in ("/", ""):
                path = "/index.html"
            full = os.path.realpath(os.path.join(static_dir, path.lstrip("/")))
            if not full.startswith(os.path.realpath(static_dir) + os.sep) or not os.path.isfile(full):
                return self.send_json({"error": "not found"}, 404)
            with open(full, "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", MIME.get(os.path.splitext(full)[1], "application/octet-stream"))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return H


# ---------------------------------------------------------------- systemd
def sd_notify(msg):
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.connect(addr)
        s.sendall(msg.encode())


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(threadName)s: %(message)s")
    cfg = load_config(os.environ.get("NETMON_CONFIG", "/etc/netmon.json"))
    db = DB(cfg["db"])
    if db.meta_get("started_at") is None:
        db.meta_set("started_at", time.time())
    st = State(cfg)
    for t in st.targets:
        r = db.q("SELECT * FROM app_servers WHERE service=? ORDER BY last_seen DESC LIMIT 1", (t["id"],)) \
            if t.get("observe") else None
        if r:
            r = r[0]
            use_server(t, r["ip"], r["port"], r["proto"])
            st.observed[t["id"]] = {"ip": r["ip"], "port": r["port"], "proto": r["proto"],
                                    "seen": r["last_seen"], "rtt_mac": r["rtt_mac"]}
    writer = Writer(st, db)
    monitor = Monitor(st, db)
    guard = Guard(st, db)
    threads = [WanCollector(st, db), Pinger(st), Scanner(st, db), monitor, writer, Notifier(st, db), guard]
    for t in threads:
        t.start()
    api = Api(st, db)
    monitor.api = api
    api.guard = guard
    srv = Server((cfg["http_host"], cfg["http_port"]), make_handler(api, cfg["static_dir"]))
    threading.Thread(target=srv.serve_forever, daemon=True, name="http").start()
    log.info("netmon listening on :%s", cfg["http_port"])
    sd_notify("READY=1")
    limits = {"wan": 60, "ping": 30, "scan": 120, "monitor": 30,
              "writer": 200, "notify": 120, "guard": 120, "probe": 60}
    import signal
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    while not stop.is_set():
        now = time.monotonic()
        stale = [n for n, lim in limits.items() if now - st.heartbeat.get(n, now) > lim]
        dead = [t.name for t in threads if not t.is_alive()]
        if dead or stale:
            log.error("dead threads=%s stale=%s; systemd will restart the service", dead, stale)
        else:
            sd_notify("WATCHDOG=1")
        stop.wait(10)
    log.info("stopping: flushing pending data")
    try:
        writer.flush(final=True)
    except Exception:  # noqa: BLE001
        log.exception("final flush")


if __name__ == "__main__":
    main()
