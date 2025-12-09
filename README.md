TCP Packet Capture Tool (with Search Query Detection)
=====================================================

A lightweight Python-based TCP packet capture tool using Scapy.
It shows real-time TCP traffic, detects search queries, extracts basic 
form data, and displays HTTP details in verbose mode.

Useful for:
- Network debugging
- Security analysis
- Learning TCP/IP
- Monitoring HTTP searches
- Traffic inspection demonstrations


-----------------------------------------------------
FEATURES
-----------------------------------------------------
- TCP-only capture (forced TCP filter)
- Detects search queries from:
  Google, Bing, Yahoo, DuckDuckGo, Baidu, Yandex
- Extracts form fields like:
  username, email, login, user (passwords are masked)
- Displays:
  - Timestamp
  - Source/Destination IP & Port
  - Service name
  - TCP Flags (SYN, ACK, FIN, PSH, etc.)
  - Packet size
- Shows HTTP request details (GET, POST, Host, User-Agent) in verbose mode
- Allows BPF-style filters (port 80, host example.com)
- Optional: disable search query detection
- Lists available network interfaces
- Works on Windows, Linux, macOS


-----------------------------------------------------
INSTALLATION
-----------------------------------------------------
Install dependencies:
    pip install scapy

Run with administrator/root:

Linux/macOS:
    sudo python3 capture.py

Windows (PowerShell Administrator):
    python capture.py


-----------------------------------------------------
USAGE
-----------------------------------------------------

Capture all TCP packets:
    python capture.py

Capture on specific interface:
    python capture.py -i eth0

Capture HTTP only:
    python capture.py -f "port 80"

Capture 100 HTTPS packets:
    python capture.py -f "port 443" -c 100

Disable search query detection:
    python capture.py --no-search

Verbose HTTP mode:
    python capture.py -v

List interfaces:
    python capture.py -l


-----------------------------------------------------
OUTPUT EXAMPLE
-----------------------------------------------------
[12:45:10.123] #   1  192.168.1.5  :51234 HTTP  → 172.217.22.14 :80 HTTP | SYN ACK | Size: 54
      SEARCH: Google: how to learn networking
      GET /search?q=how+to+learn+networking HTTP/1.1
      Host: google.com


-----------------------------------------------------
WHAT IT DETECTS
-----------------------------------------------------
Search queries:
- q=, p=, wd=, text=

Form data:
- username=
- user=
- email=
- login=
- password= (masked)
- pass= (masked)

HTTP details:
- GET, POST, PUT, DELETE
- Host
- User-Agent
- Referer
- Cookie (truncated)
- Authorization (masked)


-----------------------------------------------------
LEGAL NOTICE
-----------------------------------------------------
This tool is for educational and debugging purposes only.
Do NOT capture traffic on networks you do not own or have permission for.
Unauthorized packet sniffing is illegal in many regions.


-----------------------------------------------------
PROJECT STRUCTURE
-----------------------------------------------------
capture.py     - main script
README.txt      - documentation
