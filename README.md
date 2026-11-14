HostelPulse prototype 

Files: probe.py (runs on each laptop node), server.py (runs on the IT laptop), dashboard.html (served by server.py).

Quick start on one laptop (testing)
Terminal 1: python server.py --map "*=hostel-a" --simulate
Terminal 2: python probe.py --server http://localhost:5000 --no-portal
Browser: http://localhost:5000 "*=hostel-a" maps whatever Wi-Fi you are on to Hostel Block A. --simulate fakes the other three zones (they are labelled SIMULATED on the map and in tickets) and shows demo buttons at the bottom.
Real demo (two laptops, phone hotspots)
Phone 1 hotspot named IIMS-Hostel-A. Put BOTH laptops on it.
IT laptop (projector): python server.py --simulate (Wi-Fi name IIMS-Hostel-A is already mapped to Hostel Block A)
Node laptop: python probe.py --server http://<IT-laptop-IP>:5000 Find the IT laptop's IP with: ipconfig (look for the IPv4 address on the Wi-Fi adapter)
Allow Python through Windows Firewall (Private networks) when prompted on the IT laptop.
Fault: switch OFF mobile data on the phone (keep the hotspot on). Hostel Block A turns red within about 10 s.
Useful options

server.py --timeout 120 heartbeat timeout for real use (default 15 s for demos) server.py --ignore-portal ignore the HTTP 204 check if campus blocks it probe.py --interval 60 real-use probe interval (default 5 s for demos) Data is stored in hostelpulse.db (SQLite) next to the scripts.
