"""HostelPulse server: step 2 (standard library only, no pip install needed).

    python server.py --map "YourWiFiName=hostel-a" --simulate
    then open http://localhost:5000 in a browser (this laptop) or http://<this-laptop-ip>:5000

What it does:
  * receives readings from probe.py at POST /ingest
  * decides each building's state, and each FLOOR's state: green / amber / red (or "waiting" if no node there)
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
    "academic": {"name": "Academic Block", "label": "Zone 1", "floors": 2},
    "library": {"name": "Central Library", "label": "Zone 2", "floors": 3},
    "hostel-a": {"name": "Hostel Block A", "label": "Zone 3", "floors": 0},   # 0 = the live building: one real laptop, no floor breakdown
    "hostel-b": {"name": "Hostel Block B", "label": "Zone 4", "floors": 3},
}
# Where is a node? The Wi-Fi network name (SSID) or router (BSSID) gives the building. Extend with --map.
# Only the simulated buildings have floors for now (floors > 0). The live building (floors = 0) reports as one unit.
# Values are (zone, floor) where floor is None.
SSID_MAP = {"IIMS-Hostel-A": ("hostel-a", None), "IIMS-Hostel-B": ("hostel-b", None)}
BSSID_MAP = {}   # e.g. {"84:d8:1b:4a:90:2e": ("hostel-b", 2)}

# Thresholds (the slides say: green under 50 ms and 0% loss; tune these on your real network)
AMBER_GATEWAY_MS = 50
AMBER_EXTERNAL_MS = 150
RED_LOSS_PCT = 15
# Throughput (what makes videos buffer). Per-device speeds from the probe's small download tests.
AMBER_INTERNET_MBPS = 5      # below this, HD video starts to stall
RED_INTERNET_MBPS = 1        # below this, nearly unusable
AMBER_LAN_MBPS = 10          # speed between the laptop and this server over Wi-Fi (tests the Wi-Fi itself)
RED_LAN_MBPS = 2
AMBER_SIGNAL_PCT = 40        # weak Wi-Fi signal (Windows "Signal" %)
AMBER_JITTER_MS = 40
SPEED_VALID_SECS = 600       # ignore speed results older than this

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
    for tbl, col in (("telemetry", "jitter_ms REAL"), ("telemetry", "signal_pct REAL"), ("telemetry", "link_mbps REAL"),
                     ("telemetry", "internet_mbps REAL"), ("telemetry", "lan_mbps REAL"),
                     ("telemetry", "floor INTEGER"), ("incidents", "floor INTEGER")):
        try:                      # older database files get the new columns added
            db.execute("ALTER TABLE %s ADD COLUMN %s" % (tbl, col))
        except sqlite3.OperationalError:
            pass
    db.commit()


def log_reading(r, zone, simulated, floor=None):
    portal = r.get("portal_ok")
    db.execute("INSERT INTO telemetry (ts,node,zone,ssid,bssid,gateway_ms,gateway_loss,external_ms,external_loss,"
               "portal_ok,simulated,jitter_ms,signal_pct,link_mbps,internet_mbps,lan_mbps,floor) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
        r.get("timestamp"), r.get("node"), zone, r.get("ssid"), r.get("bssid"), r.get("gateway_ms"),
        r.get("gateway_loss"), r.get("external_ms"), r.get("external_loss"),
        None if portal is None else int(bool(portal)), int(simulated), r.get("external_jitter_ms"),
        r.get("signal_pct"), r.get("link_mbps"), r.get("internet_mbps"), r.get("lan_mbps"), floor))
    db.commit()


# ---------------------------------------------------------------- logic
def locate(r):
    """Reading -> (zone, floor). Floor is None when the node hasn't told us (or the router isn't mapped to one)."""
    zone = floor = None
    b = (r.get("bssid") or "").lower()
    if b in BSSID_MAP:
        zone, floor = BSSID_MAP[b]
    else:
        zone, floor = SSID_MAP.get(r.get("ssid")) or SSID_MAP.get("*") or (None, None)
    if floor is None:
        try:
            floor = int(r.get("floor")) if r.get("floor") is not None else None   # probe.py --floor N
        except (TypeError, ValueError):
            floor = None
    if zone in ZONES and floor is not None and not 1 <= floor <= ZONES[zone]["floors"]:
        floor = None
    return zone, floor


def classify(r):
    """One node's reading -> (state, diagnosis)."""
    gl, el = r.get("gateway_loss"), r.get("external_loss")
    gm, em = r.get("gateway_ms"), r.get("external_ms")
    net, lan = r.get("internet_mbps"), r.get("lan_mbps")
    sig, jit = r.get("signal_pct"), r.get("external_jitter_ms")
    loss = max(gl or 0, el or 0)
    if r.get("gateway_ip") is None or gl is None or gl >= 100:
        return "red", "Local Wi-Fi / access point failure: router not responding. Check the wing access point."
    if el is not None and el >= 100:
        return "red", "Router active, upstream backhaul dead. Check the wing switch / ISP line."
    if loss > RED_LOSS_PCT:
        return "red", "Severe packet loss (%d%%). Network unusable for most work." % loss

    # Speed: only trust fresh results, so a stale number can't keep a zone slow forever.
    fresh = (r.get("speed_age") or 0) <= SPEED_VALID_SECS
    if not fresh:
        net = lan = None
    if net is not None and net < RED_INTERNET_MBPS:
        return "red", "Throughput collapse: only %.1f Mbps. Video and uploads will fail." % net + _where(net, lan)
    if lan is not None and lan < RED_LAN_MBPS:
        return "red", "Wi-Fi throughput collapse: only %.1f Mbps to the local server. Access point overloaded or signal very weak." % lan

    if r.get("portal_ok") is False and not args.ignore_portal:
        return "amber", "Captive-portal session may have dropped (internet check failed, ping works)."
    if net is not None and net < AMBER_INTERNET_MBPS:
        return "amber", "Slow connection: %.1f Mbps. Video will buffer." % net + _where(net, lan)
    if lan is not None and lan < AMBER_LAN_MBPS:
        return "amber", "Slow Wi-Fi: %.1f Mbps to the local server. Likely access point congestion." % lan
    if sig is not None and sig < AMBER_SIGNAL_PCT:
        return "amber", "Weak Wi-Fi signal (%d%%): coverage gap near this access point." % sig + (" Packet loss %d%%." % loss if loss > 0 else "")
    if loss > 0:
        return "amber", "Packet loss (%d%%) with a working link: congestion or weak signal." % loss
    if (gm or 0) > AMBER_GATEWAY_MS or (em or 0) > AMBER_EXTERNAL_MS:
        return "amber", "Peak-hour congestion: high latency (%d ms)." % max(gm or 0, em or 0)
    if jit is not None and jit > AMBER_JITTER_MS:
        return "amber", "Unstable connection: latency jumps by about %d ms (jitter)." % jit
    return "green", "Healthy"


def _where(net, lan):
    """Say whether the slowness is the Wi-Fi or the uplink, by comparing internet speed to local Wi-Fi speed."""
    if lan is None:
        return ""
    if lan >= AMBER_LAN_MBPS:
        return " Local Wi-Fi is fine (%.0f Mbps), so the bottleneck is the uplink / ISP / bandwidth limit." % lan
    return " Local Wi-Fi is also slow (%.1f Mbps), so the bottleneck is the Wi-Fi itself (congestion or weak signal)." % lan


RANK = {"green": 0, "amber": 1, "red": 2}
SIM_MODES = ("ok", "degraded", "weak", "down", "apfail", "blackout")


def group_state(members, now):
    """State of one group of nodes (all nodes on one floor, or all nodes with no floor). Caller holds the lock."""
    g = {"state": "waiting", "diagnosis": "No node on this floor: blind spot", "nodes_active": 0, "nodes_total": len(members),
         "gateway_ms": None, "external_ms": None, "loss": None, "signal_pct": None, "ssid": None, "bssid": None,
         "internet_mbps": None, "lan_mbps": None, "simulated": bool(members) and all(n["sim"] for n in members), "age": None}
    if not members:
        return g
    alive = [n for n in members if now - n["seen"] <= args.timeout]
    silent = len(members) - len(alive)
    newest = max(members, key=lambda n: n["seen"])
    g["nodes_active"] = len(alive)
    g["age"] = round(now - newest["seen"], 1)
    # With 3+ nodes a few sleeping laptops are not an outage; with 1-2 nodes, all must be silent.
    blackout = not alive or (len(members) >= 3 and silent / len(members) >= 0.5)
    if blackout:
        g["state"] = "red"
        g["diagnosis"] = "Heartbeat timeout: no telemetry for over %ds. Possible total blackout." % args.timeout
        r = newest["reading"]
    else:
        for n in alive:
            n["reading"]["speed_age"] = now - n["reading"].get("_speed_ts", now)
        scored = [(classify(n["reading"]), n["reading"]) for n in alive]
        (state, diag), r = max(scored, key=lambda sc: RANK[sc[0][0]])
        g["state"], g["diagnosis"] = state, diag
    gl, el = r.get("gateway_loss"), r.get("external_loss")
    g.update(gateway_ms=r.get("gateway_ms"), external_ms=r.get("external_ms"), loss=max(gl or 0, el or 0),
             signal_pct=r.get("signal_pct"), ssid=r.get("ssid"), bssid=r.get("bssid"),
             internet_mbps=r.get("internet_mbps"), lan_mbps=r.get("lan_mbps"))
    return g


def raise_ticket(zid, floor, meta, g, prev):
    """Open a ticket when a floor (or building) changes state. Returns nothing; caller holds the lock."""
    sev = {"red": "critical", "amber": "warning", "green": "resolved"}[g["state"]]
    if prev is None and sev == "resolved":
        return
    diag = g["diagnosis"] if sev != "resolved" else "Back to healthy"
    where = meta["name"] + (" | Floor %d" % floor if floor else "")
    ticket = {"id": next_incident_id[0], "time": datetime.now().strftime("%I:%M:%S %p"), "zone": zid, "floor": floor,
              "zone_name": meta["name"], "where": where, "severity": sev, "diagnosis": diag, "bssid": g["bssid"],
              "ssid": g["ssid"], "gateway_ms": g["gateway_ms"], "external_ms": g["external_ms"], "loss": g["loss"],
              "simulated": g["simulated"], "internet_mbps": g["internet_mbps"], "lan_mbps": g["lan_mbps"]}
    next_incident_id[0] += 1
    incidents.insert(0, ticket)
    del incidents[40:]
    db.execute("INSERT INTO incidents (id,ts,zone,severity,diagnosis,bssid,ssid,floor) VALUES (?,?,?,?,?,?,?,?)", (
        ticket["id"], datetime.now().isoformat(timespec="seconds"), zid, sev, diag, g["bssid"], g["ssid"], floor))
    db.commit()
    print("[%s] %-26s %-8s %s" % (ticket["time"], where, sev.upper(), diag))


def evaluate(now):
    """Compute every zone (building) and every floor, and raise tickets on changes. Caller holds the lock."""
    zones = {}
    for zid, meta in ZONES.items():
        members = [n for n in nodes.values() if n["zone"] == zid]
        by_floor = {}
        for n in members:
            by_floor.setdefault(n["floor"], []).append(n)
        floors = []
        for f in range(1, meta["floors"] + 1):
            g = group_state(by_floor.get(f, []), now)
            g["floor"] = f
            floors.append(g)
        unassigned = group_state(by_floor[None], now) if None in by_floor else None

        groups = [(g["floor"], g) for g in floors if g["state"] != "waiting"]
        if unassigned:
            groups.append((0, unassigned))        # 0 = node that hasn't said which floor it is on
        z = {"name": meta["name"], "label": meta["label"], "floors_count": meta["floors"], "state": "waiting",
             "diagnosis": "No node has reported yet", "nodes_active": sum(g["nodes_active"] for _, g in groups),
             "nodes_total": len(members), "gateway_ms": None, "external_ms": None, "loss": None, "ssid": None,
             "bssid": None, "signal_pct": None, "internet_mbps": None, "lan_mbps": None,
             "simulated": bool(members) and all(n["sim"] for n in members), "age": None,
             "floors": floors, "unassigned": unassigned, "affected_floors": []}
        if groups:
            f, worst = max(groups, key=lambda fg: RANK[fg[1]["state"]])
            z.update({k: worst[k] for k in ("state", "gateway_ms", "external_ms", "loss", "ssid", "bssid", "signal_pct",
                                            "internet_mbps", "lan_mbps")})
            z["diagnosis"] = ("Floor %d: " % f if f else "") + worst["diagnosis"]
            z["age"] = min(g["age"] for _, g in groups)
            z["affected_floors"] = [fl for fl, g in groups if fl and g["state"] in ("amber", "red")]
        zones[zid] = z

        for f, g in groups:                                  # tickets per floor
            prev = zone_prev.get((zid, f))
            cur = (g["state"], re.sub(r"\d+", "#", g["diagnosis"]))   # digits ignored so a changing loss % doesn't spam tickets
            if prev != cur:
                zone_prev[(zid, f)] = cur
                if g["state"] in ("amber", "red") or (prev and prev[0] in ("amber", "red")):
                    raise_ticket(zid, f or None, meta, g, prev)
    return zones


def monitor():
    while True:
        with lock:
            zones = evaluate(time.time())
            snapshot.clear()
            snapshot.update({"zones": zones, "incidents": list(incidents), "timeout": args.timeout,
                             "sim": {z: ZONES[z]["floors"] for z in sorted({k.split(":")[0] for k in sim_modes})},
                             "sim_modes": dict(sim_modes),
                             "unmapped": [{"node": k, "ssid": v} for k, v in unmapped.items()],
                             "server_time": datetime.now().strftime("%I:%M:%S %p")})
        time.sleep(1)


def ingest(r):
    node = r.get("node") or "unknown"
    zone, floor = locate(r)
    with lock:
        if zone is None:
            if node not in unmapped:
                print("Unmapped network %r from node %r. Add:  --map \"%s=hostel-a\"" % (r.get("ssid"), node, r.get("ssid")))
            unmapped[node] = r.get("ssid")
            return
        unmapped.pop(node, None)
        old = nodes.get(node, {}).get("reading", {})
        sp = (r.get("internet_mbps"), r.get("lan_mbps"), r.get("speed_seq"))
        if sp != (old.get("internet_mbps"), old.get("lan_mbps"), old.get("speed_seq")) or "_speed_ts" not in old:
            r["_speed_ts"] = time.time()            # a new speed result just arrived
        else:
            r["_speed_ts"] = old["_speed_ts"]
        nodes[node] = {"zone": zone, "floor": floor, "reading": r, "seen": time.time(), "sim": False}
        log_reading(r, zone, False, floor)


# ---------------------------------------------------------------- simulation (so one real laptop can show 4 buildings)
def sim_reading(zone, floor, k, mode):
    j = random.uniform
    base = {"timestamp": datetime.now().isoformat(timespec="seconds"), "node": "sim-%s-f%d-%d" % (zone, floor, k),
            "ssid": "SIM-" + zone, "bssid": "sim:%s:f%d:ap" % (zone, floor), "gateway_ip": "10.0.0.1", "portal_ok": True,
            "floor": floor, "signal_pct": int(j(82, 95))}
    if mode == "degraded":
        base.update(gateway_ms=round(j(10, 14), 1), gateway_loss=0.0, external_ms=round(j(160, 200), 1), external_loss=8.0,
                    signal_pct=int(j(62, 75)))
    elif mode == "weak":      # far from the access point: weak signal, slow replies, some loss
        base.update(gateway_ms=round(j(35, 60), 1), gateway_loss=0.0, external_ms=round(j(140, 220), 1),
                    external_loss=float(random.choice([4.0, 6.0, 8.0])), signal_pct=int(j(14, 28)))
    elif mode == "down":      # router fine, uplink dead
        base.update(gateway_ms=round(j(5, 8), 1), gateway_loss=0.0, external_ms=None, external_loss=100.0, portal_ok=False)
    elif mode == "apfail":    # access point itself not answering
        base.update(gateway_ip=None, gateway_ms=None, gateway_loss=100.0, external_ms=None, external_loss=100.0,
                    portal_ok=False, signal_pct=int(j(5, 12)))
    else:
        base.update(gateway_ms=round(j(3, 8), 1), gateway_loss=0.0, external_ms=round(j(20, 40), 1), external_loss=0.0)
    return base


def simulator(interval):
    while True:
        for key, mode in list(sim_modes.items()):
            zone, floor = key.split(":")
            floor = int(floor)
            if mode == "blackout":
                continue                       # silence = heartbeat timeout
            for k in (1, 2):                   # two simulated nodes per floor
                r = sim_reading(zone, floor, k, mode)
                with lock:
                    nodes[r["node"]] = {"zone": zone, "floor": floor, "reading": r, "seen": time.time(), "sim": True}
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
        elif u.path == "/speedtest":
            n = min(int(parse_qs(u.query).get("bytes", ["2000000"])[0]), 5_000_000)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(n))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            chunk = b"\0" * 65536
            try:
                while n > 0:
                    self.wfile.write(chunk[:min(n, len(chunk))])
                    n -= min(n, len(chunk))
            except (BrokenPipeError, ConnectionResetError):
                pass
        elif u.path == "/api/sim":
            q = parse_qs(u.query)
            zone, mode = q.get("zone", [""])[0], q.get("mode", [""])[0]
            floor = q.get("floor", ["all"])[0]
            keys = [k for k in sim_modes if k.split(":")[0] == zone and floor in ("all", k.split(":")[1])]
            if keys and mode in SIM_MODES:
                for k in keys:
                    sim_modes[k] = mode
                self._send(200, json.dumps({"ok": True, "zone": zone, "floor": floor, "mode": mode}))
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
    def parse_loc(text):
        zone, _, fl = text.partition(":")
        if zone not in ZONES:
            raise SystemExit("Unknown zone %r. Choose from: %s" % (zone, ", ".join(ZONES)))
        floor = int(fl) if fl else None
        if floor is not None and not 1 <= floor <= ZONES[zone]["floors"]:
            raise SystemExit("%s has floors 1-%d" % (zone, ZONES[zone]["floors"]))
        return zone, floor
    for m in args.map:
        ssid, loc = m.rsplit("=", 1)
        SSID_MAP[ssid] = parse_loc(loc)
    init_db()
    if args.simulate:
        for z in args.simulate.split(","):
            z = z.strip()
            if z in ZONES:
                for f in range(1, ZONES[z]["floors"] + 1):
                    sim_modes["%s:%d" % (z, f)] = "ok"
        threading.Thread(target=simulator, args=(3,), daemon=True).start()
    threading.Thread(target=monitor, daemon=True).start()
    print("HostelPulse server on http://0.0.0.0:%d   (timeout %ds)" % (args.port, args.timeout))
    print("Mapped networks:", ", ".join("%s -> %s%s" % (k, v[0], (" floor %d" % v[1]) if v[1] else "") for k, v in SSID_MAP.items()))
    if sim_modes:
        print("Simulated floors:", ", ".join(sorted(sim_modes)))
    ThreadingHTTPServer(("0.0.0.0", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
