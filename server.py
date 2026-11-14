"""HostelPulse server: step 2 (standard library only, no pip install needed).

    python server.py --map "YourWiFiName=hostel-a" --simulate
    then open http://localhost:5000 in a browser (this laptop) or http://<this-laptop-ip>:5000

What it does:
  * receives readings from probe.py at POST /ingest
  * decides each zone's state: green / amber / red (or "waiting" if nothing has reported yet)
  * detects heartbeat timeouts (a zone that goes silent is a possible blackout)
  * writes an incident ticket whenever a zone changes state
  * serves the dashboard (dashboard.html) and a JSON API at /api/state
"""
import argparse, json, os, random, re, sqlite3, threading, time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))

ZONES = {
    "academic": {"name": "Academic Block", "label": "Zone 1"},
    "library": {"name": "Central Library", "label": "Zone 2"},
    "hostel-a": {"name": "Hostel Block A", "label": "Zone 3"},
    "hostel-b": {"name": "Hostel Block B", "label": "Zone 4"},
}
# Which Wi-Fi network (SSID) or router (BSSID) belongs to which zone. Extend with --map.
SSID_MAP = {"IIMS-Hostel-A": "hostel-a", "IIMS-Hostel-B": "hostel-b"}
BSSID_MAP = {}   # e.g. {"84:d8:1b:4a:90:2e": "hostel-b"}  (use this on the real campus)

# Thresholds (the slides say: green under 50 ms and 0% loss; tune these on your real network)
AMBER_GATEWAY_MS = 50
AMBER_EXTERNAL_MS = 150
RED_LOSS_PCT = 15

lock = threading.Lock()
nodes = {}           # node name -> {"zone", "reading", "seen", "sim"}
unmapped = {}        # node name -> ssid (nodes we could not place on the map)
zone_prev = {}       # zone -> (state, diagnosis)
incidents = []       # newest first
snapshot = {}        # latest computed state, served to the dashboard
sim_modes = {}       # simulated zone -> mode
next_incident_id = [1]
args = None
db = None


# ---------------------------------------------------------------- storage
def init_db():
    global db
    db = sqlite3.connect(os.path.join(HERE, "hostelpulse.db"), check_same_thread=False)
    db.execute("""CREATE TABLE IF NOT EXISTS telemetry(
        ts TEXT, node TEXT, zone TEXT, ssid TEXT, bssid TEXT, gateway_ms REAL, gateway_loss REAL,
        external_ms REAL, external_loss REAL, portal_ok INTEGER, simulated INTEGER)""")
    db.execute("""CREATE TABLE IF NOT EXISTS incidents(
        id INTEGER, ts TEXT, zone TEXT, severity TEXT, diagnosis TEXT, bssid TEXT, ssid TEXT)""")
    db.commit()


def log_reading(r, zone, simulated):
    portal = r.get("portal_ok")
    db.execute("INSERT INTO telemetry VALUES (?,?,?,?,?,?,?,?,?,?,?)", (
        r.get("timestamp"), r.get("node"), zone, r.get("ssid"), r.get("bssid"), r.get("gateway_ms"),
        r.get("gateway_loss"), r.get("external_ms"), r.get("external_loss"),
        None if portal is None else int(bool(portal)), int(simulated)))
    db.commit()


# ---------------------------------------------------------------- logic
def zone_for(r):
    b = (r.get("bssid") or "").lower()
    if b in BSSID_MAP:
        return BSSID_MAP[b]
    return SSID_MAP.get(r.get("ssid")) or SSID_MAP.get("*")   # "*" = any network (handy for testing at home)


def classify(r):
    """One node's reading -> (state, diagnosis)."""
    gl, el = r.get("gateway_loss"), r.get("external_loss")
    gm, em = r.get("gateway_ms"), r.get("external_ms")
    if r.get("gateway_ip") is None or gl is None or gl >= 100:
        return "red", "Local Wi-Fi / access point failure: router not responding. Check the wing access point."
    if el is not None and el >= 100:
        return "red", "Router active, upstream backhaul dead. Check the wing switch / ISP line."
    if max(gl or 0, el or 0) > RED_LOSS_PCT:
        return "red", "Severe packet loss (%d%%). Network unusable for most work." % max(gl or 0, el or 0)
    if r.get("portal_ok") is False and not args.ignore_portal:
        return "amber", "Captive-portal session may have dropped (internet check failed, ping works)."
    if (gl or 0) > 0 or (el or 0) > 0:
        return "amber", "Packet loss (%d%%) with a working link: congestion or weak signal." % max(gl or 0, el or 0)
    if (gm or 0) > AMBER_GATEWAY_MS or (em or 0) > AMBER_EXTERNAL_MS:
        return "amber", "Peak-hour congestion: high latency (%d ms)." % max(gm or 0, em or 0)
    return "green", "Healthy"


RANK = {"green": 0, "amber": 1, "red": 2}


def evaluate(now):
    """Compute every zone's state and raise tickets on changes. Caller holds the lock."""
    zones = {}
    for zid, meta in ZONES.items():
        members = [n for n in nodes.values() if n["zone"] == zid]
        z = {"name": meta["name"], "label": meta["label"], "state": "waiting", "diagnosis": "No node has reported yet",
             "nodes_active": 0, "nodes_total": len(members), "gateway_ms": None, "external_ms": None,
             "loss": None, "ssid": None, "bssid": None, "simulated": bool(members) and all(n["sim"] for n in members),
             "age": None}
        if members:
            alive = [n for n in members if now - n["seen"] <= args.timeout]
            silent = len(members) - len(alive)
            newest = max(members, key=lambda n: n["seen"])
            z["nodes_active"] = len(alive)
            z["age"] = round(now - newest["seen"], 1)
            # With 3+ nodes a few sleeping laptops are not an outage; with 1-2 nodes, all must be silent.
            blackout = not alive or (len(members) >= 3 and silent / len(members) >= 0.5)
            if blackout:
                z["state"] = "red"
                z["diagnosis"] = "Heartbeat timeout: no telemetry for over %ds. Possible total blackout." % args.timeout
                r = newest["reading"]
            else:
                scored = [(classify(n["reading"]), n["reading"]) for n in alive]
                (state, diag), r = max(scored, key=lambda s: RANK[s[0][0]])
                z["state"], z["diagnosis"] = state, diag
            gl, el = r.get("gateway_loss"), r.get("external_loss")
            z.update(gateway_ms=r.get("gateway_ms"), external_ms=r.get("external_ms"),
                     loss=max(gl or 0, el or 0), ssid=r.get("ssid"), bssid=r.get("bssid"))
        zones[zid] = z

        prev = zone_prev.get(zid)
        cur = (z["state"], re.sub(r"\d+", "#", z["diagnosis"]))   # digits ignored so a changing loss % doesn't spam tickets
        if prev != cur and z["state"] != "waiting":
            zone_prev[zid] = cur
            if z["state"] in ("amber", "red") or (prev and prev[0] in ("amber", "red")):
                sev = {"red": "critical", "amber": "warning", "green": "resolved"}[z["state"]]
                diag = z["diagnosis"] if sev != "resolved" else "Back to healthy"
                if prev is None and sev == "resolved":
                    continue
                ticket = {"id": next_incident_id[0], "time": datetime.now().strftime("%I:%M:%S %p"), "zone": zid,
                          "zone_name": z["name"], "severity": sev, "diagnosis": diag, "bssid": z["bssid"],
                          "ssid": z["ssid"], "gateway_ms": z["gateway_ms"], "external_ms": z["external_ms"],
                          "loss": z["loss"], "simulated": z["simulated"]}
                next_incident_id[0] += 1
                incidents.insert(0, ticket)
                del incidents[40:]
                db.execute("INSERT INTO incidents VALUES (?,?,?,?,?,?,?)", (
                    ticket["id"], datetime.now().isoformat(timespec="seconds"), zid, sev, diag, z["bssid"], z["ssid"]))
                db.commit()
                print("[%s] %-15s %-8s %s" % (ticket["time"], z["name"], sev.upper(), diag))
    return zones


def monitor():
    while True:
        with lock:
            zones = evaluate(time.time())
            snapshot.clear()
            snapshot.update({"zones": zones, "incidents": list(incidents), "timeout": args.timeout,
                             "sim": sorted(sim_modes), "sim_modes": dict(sim_modes),
                             "unmapped": [{"node": k, "ssid": v} for k, v in unmapped.items()],
                             "server_time": datetime.now().strftime("%I:%M:%S %p")})
        time.sleep(1)


def ingest(r, simulated=False):
    node = r.get("node") or "unknown"
    zone = zone_for(r)
    with lock:
        if zone is None:
            if node not in unmapped:
                print("Unmapped network %r from node %r. Add:  --map \"%s=hostel-a\"" % (r.get("ssid"), node, r.get("ssid")))
            unmapped[node] = r.get("ssid")
            return
        unmapped.pop(node, None)
        nodes[node] = {"zone": zone, "reading": r, "seen": time.time(), "sim": simulated}
        log_reading(r, zone, simulated)


# ---------------------------------------------------------------- simulation (so one real laptop can show 4 zones)
def sim_reading(zone, mode):
    j = random.uniform
    base = {"timestamp": datetime.now().isoformat(timespec="seconds"), "node": "sim-" + zone,
            "ssid": "SIM-" + zone, "bssid": None, "gateway_ip": "10.0.0.1", "portal_ok": True}
    if mode == "degraded":
        base.update(gateway_ms=round(j(10, 14), 1), gateway_loss=0.0, external_ms=round(j(160, 200), 1), external_loss=8.0)
    elif mode == "down":
        base.update(gateway_ms=round(j(5, 8), 1), gateway_loss=0.0, external_ms=None, external_loss=100.0, portal_ok=False)
    elif mode == "apfail":
        base.update(gateway_ip=None, gateway_ms=None, gateway_loss=100.0, external_ms=None, external_loss=100.0, portal_ok=False)
    else:
        base.update(gateway_ms=round(j(3, 8), 1), gateway_loss=0.0, external_ms=round(j(20, 40), 1), external_loss=0.0)
    return base


def simulator(interval):
    while True:
        for zone, mode in list(sim_modes.items()):
            if mode == "blackout":
                continue                       # silence = heartbeat timeout
            r = sim_reading(zone, mode)
            with lock:
                nodes["sim-" + zone] = {"zone": zone, "reading": r, "seen": time.time(), "sim": True}
        time.sleep(interval)


# ---------------------------------------------------------------- http
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "dashboard.html"), "rb") as f:
                self._send(200, f.read(), "text/html; charset=utf-8")
        elif u.path == "/api/state":
            with lock:
                self._send(200, json.dumps(snapshot))
        elif u.path == "/api/sim":
            q = parse_qs(u.query)
            zone, mode = q.get("zone", [""])[0], q.get("mode", [""])[0]
            if zone in sim_modes and mode in ("ok", "degraded", "down", "apfail", "blackout"):
                sim_modes[zone] = mode
                self._send(200, json.dumps({"ok": True, "zone": zone, "mode": mode}))
            else:
                self._send(400, json.dumps({"ok": False}))
        else:
            self._send(404, "not found", "text/plain")

    def do_POST(self):
        if urlparse(self.path).path != "/ingest":
            return self._send(404, "not found", "text/plain")
        try:
            r = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            ingest(r)
            self._send(200, '{"ok": true}')
        except Exception as e:
            self._send(400, json.dumps({"ok": False, "error": str(e)}))


def main():
    global args
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--timeout", type=float, default=15, help="heartbeat timeout in seconds (15 for demo, 120 for real use)")
    ap.add_argument("--map", action="append", default=[], metavar="SSID=zone",
                    help="map a Wi-Fi name to a zone id: academic, library, hostel-a, hostel-b (repeatable). "
                         "Use \"*=hostel-a\" to map any network, e.g. while testing at home")
    ap.add_argument("--simulate", nargs="?", const="academic,library,hostel-b", metavar="ZONES",
                    help="fake nodes for these zones (comma separated); default: academic,library,hostel-b")
    ap.add_argument("--ignore-portal", action="store_true", help="ignore the HTTP 204 check (if campus blocks it)")
    args = ap.parse_args()
    for m in args.map:
        ssid, zone = m.rsplit("=", 1)
        if zone not in ZONES:
            raise SystemExit("Unknown zone %r. Choose from: %s" % (zone, ", ".join(ZONES)))
        SSID_MAP[ssid] = zone
    init_db()
    if args.simulate:
        for z in args.simulate.split(","):
            if z.strip() in ZONES:
                sim_modes[z.strip()] = "ok"
        threading.Thread(target=simulator, args=(3,), daemon=True).start()
    threading.Thread(target=monitor, daemon=True).start()
    print("HostelPulse server on http://0.0.0.0:%d   (timeout %ds)" % (args.port, args.timeout))
    print("Mapped networks:", ", ".join("%s -> %s" % kv for kv in SSID_MAP.items()))
    if sim_modes:
        print("Simulated zones:", ", ".join(sim_modes))
    ThreadingHTTPServer(("0.0.0.0", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
