# NetGuard — Network Port Scanner & Security Monitor

A web-based TCP Network Port Scanner built with **Python, Flask, Socket + ThreadPoolExecutor, SQLite, and HTML5/CSS3/JavaScript** according to the project specification in `Project.docx`.

## Features

- **IPv4 & Hostname Scanning**: Validates IPv4 addresses, resolves hostnames to IPv4, and displays both.
- **Flexible Port Ranges**: Presets for Single Port (`80`), Common Ports, Standard Range (`1-1000`), Full TCP (`1-65535`), and custom expressions (`22,80,443,8000-8080`).
- **Port Status & Service Detection**: Detects `Open`, `Closed`, `Filtered`, and `Unknown` TCP ports with response time (ms), service identification, and quick banner capture when available.
- **Speed Profiles & Live Progress**: `Slow`, `Normal`, and `Fast` profiles with configurable timeout and concurrency limits, live progress bar, and graceful **Stop Scan**.
- **Security Insights**: Non-alarmist observations and hardening recommendations for exposed services (e.g., Telnet, FTP, RDP, SMB, MySQL, Redis).
- **SQLite Scan History & Exports**: Save, search, inspect, delete scans, and export results as **CSV, TXT, JSON, or PDF**.
- **Safety & Guardrails**: Input validation, concurrency caps, authorization confirmation, activity logs, and a default **Local & Private Networks Only** target policy toggle in Settings.

## Quick Start

```powershell
# 1. Create virtual environment & install Flask
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. Run tests
python -m unittest discover -s tests -v

# 3. Start the web server
python app.py
```

Open **http://127.0.0.1:5000** in your browser.

> **Authorization Notice**: Only scan hosts and networks you own or have explicit permission to test.
