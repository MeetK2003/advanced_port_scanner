# 🔎 Advanced Port Scanner with Live CVE Detection

## 📌 Overview
This project is a Python-based advanced port scanner that performs network reconnaissance and basic vulnerability assessment.

It scans open ports, identifies running services, grabs banners, and fetches real-time CVE (Common Vulnerabilities and Exposures) data using the NVD API.

---

## 🚀 Features
- ✅ Multi-threaded TCP Port Scanning
- ✅ Service Detection (common ports mapping)
- ✅ Banner Grabbing (service identification)
- ✅ Live CVE Detection using NVD API
- ✅ JSON Report Generation
- ✅ Colored CLI output (Kali-style)
- ✅ Custom port range or top ports scan

---

## 🛠 Tech Stack
- Python
- Socket Programming
- Threading
- Requests (for API integration)
- JSON

---

## 🎯 Use Case (VAPT)
This tool simulates real-world **Reconnaissance & Vulnerability Assessment** phases in penetration testing:
- Identifies open ports
- Detects services running on ports
- Maps services to known vulnerabilities (CVEs)

---

## ⚙️ Installation

```bash
git clone https://github.com/YOUR_USERNAME/advanced-port-scanner.git
cd advanced-port-scanner
pip install -r requirements.txt
python scanner.py
