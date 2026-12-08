import os, sys, time, tempfile, importlib.util, urllib.error
spec = importlib.util.spec_from_file_location("netmon", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "netmon.py"))
nm = importlib.util.module_from_spec(spec); spec.loader.exec_module(nm)
cfg = dict(nm.DEFAULTS); cfg["db"] = os.path.join(tempfile.mkdtemp(), "t.db")
st, db = nm.State(cfg), nm.DB(cfg["db"])
g = nm.Guard(st, db)
fails = []
maps = [{"NewInternalClient": "192.168.1.23", "NewProtocol": "UDP", "NewInternalPort": "40000", "NewExternalPort": "43374",
         "NewLeaseDuration": "7200", "NewPortMappingDescription": "", "NewEnabled": "1"}]
def call(service, action, args=None):
    if action == "GetExternalIPAddress": return {"NewExternalIPAddress": "100.64.12.34"}  # CGNAT
    i = args["NewPortMappingIndex"]
    if i < len(maps): return maps[i]
    raise urllib.error.HTTPError("u", 500, "713", {}, None)
g.upnp.call = call
now = time.time()
db.x("INSERT INTO devices(mac,ip,vendor,first_seen,last_seen) VALUES(?,?,?,?,?)", ("02:00:00:00:02:01", "192.168.1.23", "Private MAC", now, now - 10))
g.check_upnp()                       # first round: baseline, no alert
db.x("INSERT INTO devices(mac,ip,vendor,hostname,first_seen,last_seen) VALUES(?,?,?,?,?,?)", ("02:00:00:00:01:01", "192.168.1.23", "Unknown", "media-player", now, now))
g.check_upnp()                       # .23 now maps to another device's MAC: same mapping
n1 = db.q("SELECT count(*) n FROM events WHERE kind='upnp_new'")[0]["n"]
print("OK  " if n1 == 0 else "FAIL", "same mapping with another MAC in the table → no alert", n1)
n1 == 0 or fails.append("same mapping")
maps.append({"NewInternalClient": "192.168.1.12", "NewProtocol": "UDP", "NewInternalPort": "40001", "NewExternalPort": "5555",
             "NewLeaseDuration": "0", "NewPortMappingDescription": "", "NewEnabled": "1"})
g.check_upnp()
e = db.q("SELECT title, detail FROM events WHERE kind='upnp_new'")
ok = len(e) == 1 and "CGNAT" in e[0]["detail"] and "on the router" in e[0]["title"]
print("OK  " if ok else "FAIL", "new port behind CGNAT:", e)
ok or fails.append("new port behind CGNAT")
sys.exit(1 if fails else 0)
