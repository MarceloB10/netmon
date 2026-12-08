import sys, time, types, importlib.util, tempfile, os, json, threading, urllib.request, urllib.error
spec = importlib.util.spec_from_file_location("netmon", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "netmon.py"))
nm = importlib.util.module_from_spec(spec); spec.loader.exec_module(nm)
fails = []
def check(name, cond):
    print(("OK  " if cond else "FAIL"), name); cond or fails.append(name)

# Fake, locally administered MACs. Pairs that must count as different devices differ in bytes 1-4.
PI_IP, PI_MAC = "192.168.1.10", "02:00:00:00:0a:01"
ROUTER_MAC = "02:00:00:00:0b:01"
DEV_A, DEV_B = "02:00:00:00:01:01", "02:00:00:00:02:01"           # two devices fighting over one IP
REP_1, REP_2 = "02:00:00:00:03:01", "06:00:00:00:03:02"           # one repeater, two MACs (same middle bytes)
INTRUDER = "02:00:00:00:04:01"                                     # takes the Pi's IP
OLD_HOLDER, NEW_HOLDER = "02:00:00:00:05:01", "02:00:00:00:06:01"  # IP handed over to another device
SPOOF_1, SPOOF_2 = "02:00:00:00:07:01", "02:00:00:00:08:01"

cfg = dict(nm.DEFAULTS); cfg["db"] = os.path.join(tempfile.mkdtemp(), "t.db")
# 1) unique ids
st = nm.State(cfg)
ids = [t["id"] for t in st.targets]
check("unique ids", len(ids) == len(set(ids)))
check("google = internet 8.8.8.8", next(t for t in st.targets if t["id"] == "google")["kind"] == "internet")
check("google_search = service", next(t for t in st.targets if t["id"] == "google_search")["kind"] == "service")
dup = dict(cfg); dup["services"] = cfg["services"] + [{"id": "google", "name": "x", "host": "x.com"}]
check("duplicate id is renamed", "google_2" in [t["id"] for t in nm.build_targets(dup)])

db = nm.DB(cfg["db"])
# 2) monitor: classification
mon = nm.Monitor(st, db)
now = time.time()
isp = next(t for t in st.targets if t["kind"] == "isp"); isp["ip"] = "100.64.0.1"
st.last_reply["isp"] = now - 60
nm.iface_info = lambda iface: (PI_IP, 24, PI_MAC)
st.wan_live.extend((now - i * 2, 2e6, 1e5) for i in range(10))   # home downloads 2 Mbps
side = mon.monitor_side(now, True, 8)
check("home traffic + silent ISP hop → Pi problem", side and "moving" in side)
st.wan_live.clear(); st.wan_live.extend((now - i * 2, 500, 0) for i in range(10))   # ~0: real outage
check("no home traffic → real outage", mon.monitor_side(now, True, 8) is None)
st.last_reply["isp"] = now
st.wan_live.clear(); st.wan_live.extend((now - i * 2, 2e6, 1e5) for i in range(10))
check("ISP hop answers → not the Pi (outage further up)", mon.monitor_side(now, True, 8) is None)
st.own_conflict = {"mac": INTRUDER, "ts": now}
check("conflict on own IP → Pi problem", "answering for this monitor" in (mon.monitor_side(now, False, 8) or ""))
st.own_conflict = None
def noip(iface): raise IndexError
nm.iface_info = noip
check("no IP → Pi problem", "no IP" in (mon.monitor_side(now, False, 8) or ""))
nm.iface_info = lambda iface: (PI_IP, 24, PI_MAC)

# transitions
mon.track_down(now - 10, None, "No internet; the router is responding")
check("opens outage", st.outage and not st.monitor_issue)
eid = st.outage["id"]
mon.track_down(now - 10, "the router answers and the home is still moving 2.0 Mbps, but this monitor cannot reach the ISP", "x")
ev = db.q("SELECT kind, severity, title, detail FROM events WHERE id=?", (eid,))[0]
check("outage is corrected to monitor_issue (same event)", ev["kind"] == "monitor_issue" and st.monitor_issue and not st.outage)
mon.track_down(now - 10, None, "No internet")
check("monitor_issue stays even if the signal goes away", st.monitor_issue and not st.outage)
mon.end_down(now)
ev = db.q("SELECT ts_end, detail FROM events WHERE id=?", (eid,))[0]
check("closes with duration", ev["ts_end"] and "lasted" in ev["detail"] and not st.monitor_issue)

# pings are not stored during monitor_issue (except the router)
p = nm.Pinger(st)
st.monitor_issue = {"id": 1, "since": now, "cause": "x"}
p.result(next(t for t in st.targets if t["id"] == "cloudflare"), now, None)
p.result(next(t for t in st.targets if t["id"] == "router"), now, 1.0)
keys = {k[1] for k in st.ping_min}
check("internet pings not stored during monitor_issue", "cloudflare" not in keys and "router" in keys)

# grade and diagnosis during monitor_issue
api = nm.Api(st, db)
st.ping_live["cloudflare"].extend((now - i, None) for i in range(100))
snap = api.snapshot()
check("grade not penalized for the Pi", snap["grade"]["letter"] in "AB" and "Packet loss" not in " ".join(snap["grade"]["reasons"]))
check("diagnosis explains it", any("This monitor lost its connection" in d["text"] for d in snap["diagnosis"]))
st.monitor_issue = None

# 3) IP conflict and spoofing
sc = nm.Scanner.__new__(nm.Scanner)
sc.st, sc.db = st, db
sc.gw_mac, sc.gw_seen, sc.gw_claims, sc.claims, sc.dhcp_names, sc.conflicts = ROUTER_MAC, now, {}, {}, {}, {}
sc.my_ip, sc.my_mac = PI_IP, PI_MAC
sc.scan_min, sc.scan_req = 0, {}
nm.subprocess = types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(stdout="[]"), CalledProcessError=Exception)
sc.check_conflict(DEV_A, "192.168.1.23", now)
sc.check_conflict(DEV_B, "192.168.1.23", now + 1)
check("single occurrence (e.g. RFC 4436) → no alert", db.q("SELECT count(*) n FROM events WHERE kind='ip_conflict'")[0]["n"] == 0)
sc.check_conflict(DEV_A, "192.168.1.23", now + 60)
sc.check_conflict(DEV_B, "192.168.1.23", now + 61)
check("repeats on the next sweep → ip_conflict", db.q("SELECT count(*) n FROM events WHERE kind='ip_conflict'")[0]["n"] == 1)
for k in (0, 60):
    sc.check_conflict(REP_1, "192.168.1.5", now + k)
    sc.check_conflict(REP_2, "192.168.1.5", now + k + 1)
check("repeater with 2 MACs is not a conflict", db.q("SELECT count(*) n FROM events WHERE kind='ip_conflict'")[0]["n"] == 1)
sc.check_conflict(INTRUDER, PI_IP, now)
check("another device with the Pi's IP → own_conflict immediately", st.own_conflict and st.own_conflict["mac"] == INTRUDER)
sc.check_conflict(INTRUDER, PI_IP, now + 60)
check("and alert when it repeats", db.q("SELECT count(*) n FROM events WHERE kind='ip_conflict' AND title LIKE '%this monitor%'")[0]["n"] == 1)
sc.check_conflict(OLD_HOLDER, "192.168.1.60", now)
sc.check_conflict(NEW_HOLDER, "192.168.1.60", now + 30)
check("IP reassigned 30 s later is not a conflict", db.q("SELECT count(*) n FROM events WHERE kind='ip_conflict' AND detail LIKE '%192.168.1.60%'")[0]["n"] == 0)

sc.arp_watch(2, SPOOF_1, "192.168.1.1", PI_IP, now)
check("1 packet → info, not critical", db.q("SELECT count(*) n FROM events WHERE kind='arp_spoof'")[0]["n"] == 0
      and db.q("SELECT count(*) n FROM events WHERE kind='arp_spoof_brief'")[0]["n"] == 1)
sc.arp_watch(2, SPOOF_1, "192.168.1.1", PI_IP, now + 5)
sc.arp_watch(2, SPOOF_1, "192.168.1.1", PI_IP, now + 10)
check("3 in 1 min → critical", db.q("SELECT count(*) n FROM events WHERE kind='arp_spoof'")[0]["n"] == 1)
nm.subprocess = types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(stdout=json.dumps([{"dst": "192.168.1.1", "lladdr": SPOOF_2}])), CalledProcessError=Exception)
sc.arp_watch(2, SPOOF_2, "192.168.1.1", PI_IP, now)
check("1 packet but the Pi's ARP table already points to it → critical", db.q("SELECT count(*) n FROM events WHERE kind='arp_spoof'")[0]["n"] == 2)

# 4) speed test: 0 = no value
ts = api.add_speedtest({"dl_bps": 1e8, "ul_bps": 5e7, "wifi_rssi": 0, "wifi_rate": 0.0, "source": "x"})
r = db.q("SELECT wifi_rssi, wifi_rate FROM speedtests WHERE ts=?", (ts,))[0]
check("rssi/rate 0 → NULL", r["wifi_rssi"] is None and r["wifi_rate"] is None)

# 5) Notifier: monitor_issue waits until it ends
check("monitor_issue and ip_conflict are notified", {"monitor_issue", "ip_conflict"} <= nm.Notifier.KINDS)

# 6) optional files: missing OUI file and missing site logos
check("missing OUI file is skipped", nm.load_oui(["/nonexistent/oui-extra.txt"]) == {})
static = tempfile.mkdtemp()
open(os.path.join(static, "index.html"), "w").write("ok")
srv = nm.Server(("127.0.0.1", 0), nm.make_handler(api, static))
threading.Thread(target=srv.serve_forever, daemon=True).start()
def status(path):
    try:
        return urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}{path}", timeout=5).status
    except urllib.error.HTTPError as e:
        return e.code
check("missing logo → 404", status("/logos/google_search.png") == 404)
check("static file → 200", status("/") == 200)
srv.shutdown()

print("\nFAILURES:", fails or "none")
sys.exit(1 if fails else 0)
