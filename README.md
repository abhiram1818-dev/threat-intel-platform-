
 Threat Intelligence Platform (TIP)

 Project Overview

The Threat Intelligence Platform (TIP) is an automated cybersecurity system that collects malicious IP addresses from public OSINT feeds, enriches them with VirusTotal reputation data, stores them in MongoDB, forwards high‑risk indicators to a Splunk SIEM dashboard, and dynamically blocks those IPs using Linux iptables.

Built as part of the Infotact Technical Internship Program (Cybersecurity Project 1 – FinTech sector), this project demonstrates an end‑to‑end pipeline for proactive threat intelligence and automated network defence.


Key Features

| Week | Feature |
|------|---------|
| Week 1 | OSINT collector (Spydi, IPsum), MongoDB storage, VirusTotal enrichment |
| Week 2 | Dynamic risk scoring, Splunk HTTP Event Collector (HEC) integration |
| Week 3 | iptables dynamic enforcer, whitelist, rollback script |
| Week 4 | Splunk dashboard, real‑time alerting, final report |

Additional capabilities:
- Shuffling of IPs to avoid repetitive blocking.
- Configurable limit (default 30 IPs per feed) to respect VirusTotal free tier (500 req/day).
- Cron automation for hourly collection and 5‑minute blocking.
- Rollback mechanism to unblock false positives.



 Architecture Diagram


[OSINT Feeds]   →   [Python Collector]   →   [MongoDB]   →   [Risk Score]   →   [Splunk]
     ↓                       ↓                                            ↓
[Spydi/IPsum]         [VirusTotal]                               [Dashboard/Alerts]
                                                               
                            ↓
                   [iptables Enforcer] → [Blocked IPs]
```

Components explained:
- OSINT Feeds: Spydi (high confidence) and IPsum (community blacklist).
- Python Collector: Fetches IPs, calls VirusTotal API, stores in MongoDB.
- MongoDB: Stores IPs with risk scores, timestamps, sources, and block status.
- Splunk SIEM: Receives high‑risk IPs via HEC; provides visualisation and alerts.
- iptables: Linux firewall that blocks incoming traffic from malicious IPs.
- Cron jobs: Automates collection (hourly) and blocking (every 5 minutes).

---

Technology Stack

| Component       | Technology                      |
|----------------|----------------------------------|
| OSINT Feeds     | Spydi, IPsum                     |
| Enrichment      | VirusTotal API (v3)              |
| Database        | MongoDB (NoSQL)                  |
| SIEM            | Splunk Enterprise (HTTP Event Collector) |
| Firewall        | Linux iptables                   |
| Automation      | Cron, Python 3                   |
| Virtualisation  | VMware (Ubuntu + Windows 10)     |
| Version Control | Git + GitHub                     |

---

 Setup Instructions (for Ubuntu VM)
 Prerequisites
- Ubuntu 22.04 / 24.04
- MongoDB (installed and running)
- Python 3.10+ and pip
- Splunk Enterprise on separate Windows VM (free license)

 Step 1: Install System Dependencies

sudo apt update && sudo apt upgrade -y
sudo apt install mongodb python3-pip -y
sudo systemctl start mongodb && sudo systemctl enable mongodb
```

 Step 2: Create Project Directory and Virtual Environment

mkdir -p ~/threat_intel_project
cd ~/threat_intel_project
python3 -m venv venv
source venv/bin/activate
pip install requests pymongo python-dotenv
mkdir logs
```

 Step 3: Clone or Download the Repository

git clone https://github.com/your-username/threat-intel-platform.git .


 Step 4: Configure Environment Variables
Create a `.env` file (do NOT commit this):

cat > .env << EOF
VT_API_KEY=your_virustotal_api_key
SPLUNK_HEC_URL=http://your_windows_ip:8088/services/collector
SPLUNK_HEC_TOKEN=your_splunk_token
EOF
```
 Step 5: Run the Collectors
- Week 1 (basic collector):**  
  `python3 osint_collector.py`
- Week 2 (enhanced collector with Splunk):**  
  `python3 enhanced_collector.py`

Step 6: Run the Enforcer (iptables blocking)

sudo ./enforcer.py

Check blocked IPs:

sudo iptables -L INPUT -n

Step 7: Automate with Cron
-Hourly collection:`crontab -e` and add:
  ```
  0 cd /home/youruser/threat_intel_project && source venv/bin/activate && python3 enhanced_collector.py >> logs/collector.log 2>&1
  ```
- 5‑minute blocking: `sudo crontab -e` and add:
  ```
  /5  cd /home/youruser/threat_intel_project && /home/youruser/threat_intel_project/venv/bin/python enforcer.py >> logs/enforcer.log 2>&1
  ```

Step 8: Splunk Configuration (on Windows 10)
1. Enable HTTP Event Collector (Settings → Data inputs → HTTP Event Collector).
2. Create a token with source type `_json` and index `main`.
3. Disable SSL (Global Settings) and open firewall port 8088.
4. Search in Splunk: `index=main sourcetype=_json` to see events.

---
 Project Results

MongoDB Statistics
```
Total IPs: 9622
Spydi Feed IPs: 9605
IPsum Feed IPs: 17
IPs with VirusTotal enrichment: 273
```

 Splunk Events
- High‑risk IPs (risk > 75) appear with fields: `ip`, `risk_score`, `sources`, `vt_boost`.
 iptables Blocking
After running the enforcer, `iptables -L INPUT -n` shows DROP rules for malicious IPs.

Dashboard
A Splunk dashboard displays the top 10 attacking IPs and a time trend of risk scores.

---

 Challenges & Solutions

| Challenge | Solution |
|-----------|----------|
| AbuseIPDB returned 403 Forbidden | Switched to Spydi + IPsum feeds with proper User‑Agent. |
| VirusTotal API rate limit (500/day) | Added `time.sleep(1)` and limited to 30 IPs per feed; shuffled to spread load. |
| MongoDB `update_many` errors | Used loop‑based update with `find()` and `update_one()`. |
| Splunk HEC connection refused | Opened Windows Firewall port 8088, disabled SSL, used correct VM IP. |
| iptables requires sudo & venv Python | Used shebang `#!/path/to/venv/bin/python` and ran with `sudo ./enforcer.py`. |
| Enforcer blocked same IPs repeatedly | Shuffled IP lists and increased `MAX_IPS_PER_FEED` to 30. |

---

Future Enhancements

- ipset integration – block thousands of IPs with a single iptables rule (performance).
- Geolocation map in Splunk using `iplookup` command.
- Email alerts for critical threats (risk > 90).
- Web interface (Flask) for manual whitelist/blacklist management.
- Additional OSINT feeds (AlienVault OTX, MISP, Feodo Tracker).



Acknowledgements

- Infotact Solutions for the internship opportunity and project guidance.
- SpydiSec for the high‑confidence threat feed.
- Stamparm for the IPsum blacklist.
- VirusTotal for the free API tier.
- Splunk for the free developer license.


Repository Structure


threat_intel_project/
├── osint_collector.py         # Week 1: basic collector
├── enhanced_collector.py      # Week 2: Splunk integration
├── enforcer.py                # Week 3: iptables blocker
├── rollback.py                # Unblock a specific IP
├── query_db.py                # MongoDB statistics
├── unblock_all.py             # Reset all IPs' blocked flag
├── .env.example               # Template for secrets
├── .gitignore                 # Excludes venv, logs, .env
├── FINAL_REPORT.md            # Detailed final report
├── README.md                  # This file
└── logs/                      # Cron job logs (ignored by Git)
