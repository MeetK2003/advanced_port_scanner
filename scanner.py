import socket
import threading
from queue import Queue
import json
import datetime
import os
import sys
import requests
import time

# =========================
# COLORS
# =========================
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[0m"

# =========================
# COMMON PORTS
# =========================
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP"
}

# =========================
# INPUT
# =========================
target = input(f"{CYAN}Enter target IP/domain: {RESET}")

try:
    target_ip = socket.gethostbyname(target)
except:
    print(f"{RED}Invalid target!{RESET}")
    sys.exit()

choice = input(f"{CYAN}Scan (1) Custom Range or (2) Top Ports? [1/2]: {RESET}")

if choice == "1":
    start_port = int(input("Start port: "))
    end_port = int(input("End port: "))
    ports = range(start_port, end_port + 1)
else:
    ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389]

print(f"\n{YELLOW}[+] Scanning Target: {target_ip}{RESET}\n")

# =========================
# GLOBALS
# =========================
queue = Queue()
open_ports = []
lock = threading.Lock()

# =========================
# LIVE CVE FETCH (NVD API)
# =========================
def fetch_cves(service_name):
    try:
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={service_name}&resultsPerPage=2"
        response = requests.get(url, timeout=5)

        if response.status_code == 200:
            data = response.json()
            cve_list = []

            for item in data.get("vulnerabilities", []):
                cve_id = item["cve"]["id"]
                cve_list.append(cve_id)

            return cve_list

        return []

    except:
        return []

# =========================
# BANNER GRABBING
# =========================
def grab_banner(sock, port):
    try:
        if port in [80, 8080]:
            sock.send(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        else:
            sock.send(b"\r\n")

        banner = sock.recv(1024).decode(errors="ignore").strip()
        return banner.split("\n")[0]
    except:
        return "No Banner"

# =========================
# SCAN FUNCTION
# =========================
def scan_port(port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)

        result = sock.connect_ex((target_ip, port))

        if result == 0:
            banner = grab_banner(sock, port)
            service = COMMON_PORTS.get(port, "Unknown")

            # Fetch live CVEs
            cves = fetch_cves(service)
            time.sleep(1)  # avoid rate limit

            with lock:
                print(f"{GREEN}[OPEN]{RESET} Port {port} ({service}) → {banner}", flush=True)

                if cves:
                    print(f"{RED}   ⚠ CVEs: {', '.join(cves)}{RESET}", flush=True)

            open_ports.append({
                "port": port,
                "service": service,
                "banner": banner,
                "cves": cves
            })

        sock.close()

    except:
        pass

# =========================
# THREAD WORKER
# =========================
def worker():
    while True:
        try:
            port = queue.get_nowait()
        except:
            break
        scan_port(port)
        queue.task_done()

# =========================
# LOAD QUEUE
# =========================
for port in ports:
    queue.put(port)

# =========================
# START THREADS
# =========================
for _ in range(20):  # reduced threads for API safety
    t = threading.Thread(target=worker)
    t.daemon = True
    t.start()

queue.join()

# =========================
# SAVE REPORT
# =========================
output_dir = "reports"
os.makedirs(output_dir, exist_ok=True)

results = {
    "target": target,
    "ip": target_ip,
    "scan_time": str(datetime.datetime.now()),
    "open_ports": open_ports
}

file_path = os.path.join(output_dir, "scan_results.json")

with open(file_path, "w") as f:
    json.dump(results, f, indent=4)

# =========================
# SUMMARY
# =========================
print(f"\n{CYAN}===== SCAN SUMMARY ====={RESET}\n")

for p in open_ports:
    print(f"{GREEN}Port {p['port']} ({p['service']}) → {p['banner']}{RESET}")
    if p["cves"]:
        print(f"{RED}   ⚠ CVEs: {', '.join(p['cves'])}{RESET}")

print(f"\n{YELLOW}Report saved at: {file_path}{RESET}")
