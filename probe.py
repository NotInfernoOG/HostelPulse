"""HostelPulse probe: step 1 (standard library only, no pip install needed).

Run it on a laptop connected to Wi-Fi:
    python probe.py                      # prints a reading every 5 s
    python probe.py --once               # one reading, then exit
    python probe.py --interval 60        # real-world interval
    python probe.py --server http://192.168.137.1:5000   # also send to the server (step 2)

What it measures every cycle:
  * gateway  : can we reach the local router?        (local Wi-Fi health)
  * external : can we reach 8.8.8.8 (Google DNS)?    (ISP / backhaul health)
  * portal   : does an HTTP check return the expected 204? (catches captive-portal drops)
  * SSID/BSSID of the Wi-Fi network we are connected to (which hostel/zone we are in)
"""
import argparse, json, platform, re, socket, subprocess, time, urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

ATTEMPTS = 4            # "4-packet test"
EXT_TIMEOUT = 1.5       # seconds per external attempt
WIN = platform.system() == "Windows"
NO_WINDOW = {"creationflags": 0x08000000} if WIN else {}   # no console flash when packaged as .exe


def run(cmd, timeout=5):
    return subprocess.run(cmd, capture_output=True, text=True, errors="ignore", timeout=timeout, **NO_WINDOW).stdout


def tcp_time(host, port, timeout, refused_ok):
    """Connect time in ms, or None on failure.
    refused_ok=True: a refused connection still proves the host is alive (use for the router).
    refused_ok=False: a refusal counts as failure (use for the internet: firewalls reject with RST)."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except ConnectionRefusedError:
        if not refused_ok:
            return None
    except OSError:
        return None
    return (time.perf_counter() - start) * 1000


def parse_ping(out):
    """Return latency in ms from ping output, or None if there was no real reply.
    A real reply contains 'TTL=' (Windows) or 'ttl=' (Linux). 'Destination host unreachable' has none."""
    if not re.search(r"ttl=", out, re.I):
        return None
    m = re.search(r"[=<]\s*(\d+(?:\.\d+)?)\s*ms", out)
    return float(m.group(1)) if m else 1.0


def ping_once(host):
    """One ICMP ping. Returns ms, None (no reply), or 'n/a' if ping isn't available."""
    cmd = ["ping", "-n", "1", "-w", "1000", host] if WIN else ["ping", "-c", "1", "-W", "1", host]
    try:
        t0 = time.perf_counter()
        ms = parse_ping(run(cmd, timeout=4))
        return ms if ms is None else (ms if ms > 0 else (time.perf_counter() - t0) * 1000)
    except Exception:
        return "n/a"


def gateway_attempt(gw):
    """ICMP first; if the router ignores ping, fall back to a TCP touch (Windows takes ~2 s to report 'refused')."""
    r = ping_once(gw)
    if isinstance(r, float):
        return r
    return tcp_time(gw, 80, timeout=2.5, refused_ok=True)


def external_attempt(i):
    return tcp_time("8.8.8.8", (53, 443)[i % 2], timeout=EXT_TIMEOUT, refused_ok=False)


def summarize(results):
    ok = [r for r in results if r is not None]
    loss = 100 * (len(results) - len(ok)) / len(results)
    return (round(sum(ok) / len(ok), 1) if ok else None), loss


def parse_gateway(out):
    """Pick the default route with the LOWEST metric (Windows 'route print' or Linux 'ip route')."""
    best = None
    for m in re.finditer(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+\S+\s+(\d+)", out, re.M):
        gw, metric = m.group(1), int(m.group(2))
        if best is None or metric < best[1]:
            best = (gw, metric)
    if best:
        return best[0]
    m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
    return m.group(1) if m else None


def get_gateway():
    try:
        return parse_gateway(run(["route", "print", "-4", "0.0.0.0"]) if WIN else run(["ip", "route", "show", "default"]))
    except Exception:
        return None


def parse_wifi(out):
    ssid = re.search(r"^\s*SSID\s*:\s*(.+)$", out, re.M)
    bssid = re.search(r"^\s*(?:AP\s+)?BSSID\s*:\s*(.+)$", out, re.M)   # newer Windows 11 prints "AP BSSID"
    return {"ssid": ssid.group(1).strip() if ssid else None, "bssid": bssid.group(1).strip() if bssid else None}


def get_wifi():
    if not WIN:
        return {"ssid": None, "bssid": None}
    try:
        return parse_wifi(run(["netsh", "wlan", "show", "interfaces"]))
    except Exception:
        return {"ssid": None, "bssid": None}


def portal_ok():
    """Captive-portal / real-internet check: expect HTTP 204. A redirect to a login page gives 200 -> False."""
    try:
        with urllib.request.urlopen("http://connectivitycheck.gstatic.com/generate_204", timeout=3) as r:
            return r.status == 204
    except Exception:
        return False


def reading(check_portal=True):
    gw = get_gateway()
    with ThreadPoolExecutor(max_workers=12) as pool:     # all checks run at the same time
        gw_f = [pool.submit(gateway_attempt, gw) for _ in range(ATTEMPTS)] if gw else []
        ex_f = [pool.submit(external_attempt, i) for i in range(ATTEMPTS)]
        portal_f = pool.submit(portal_ok) if check_portal else None
        wifi_f = pool.submit(get_wifi)
        gw_ms, gw_loss = summarize([f.result() for f in gw_f]) if gw else (None, 100.0)
        ex_ms, ex_loss = summarize([f.result() for f in ex_f])
        wifi = wifi_f.result()
        portal = portal_f.result() if portal_f else None
    return {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "node": socket.gethostname(),
        "ssid": wifi["ssid"], "bssid": wifi["bssid"],
        "gateway_ip": gw, "gateway_ms": gw_ms, "gateway_loss": gw_loss,
        "external_ms": ex_ms, "external_loss": ex_loss,
        "portal_ok": portal,
    }


def send(server, payload):
    req = urllib.request.Request(server.rstrip("/") + "/ingest", data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=3):
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--interval", type=float, default=5, help="seconds between readings (5 for demo, 60 for real use)")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--server", help="e.g. http://192.168.137.1:5000")
    ap.add_argument("--no-portal", action="store_true", help="skip the HTTP 204 check")
    args = ap.parse_args()

    buffer = deque(maxlen=500)   # the "last-gasp" buffer: unsent readings wait here
    while True:
        started = time.time()
        r = reading(check_portal=not args.no_portal)
        print(json.dumps(r))
        if args.server:
            buffer.append(r)
            while buffer:
                try:
                    send(args.server, buffer[0])
                    buffer.popleft()
                except Exception:
                    print(f"  (server unreachable, {len(buffer)} reading(s) buffered)")
                    break
        if args.once:
            break
        time.sleep(max(0.0, args.interval - (time.time() - started)))   # keep a steady rhythm


if __name__ == "__main__":
    main()
