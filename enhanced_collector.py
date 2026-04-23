
#!/usr/bin/env python3
"""
Week 2 - Enhanced Threat Collector with Splunk Integration
Fetches IPs from Spydi and IPsum (limited to 5 per feed),
enriches with VirusTotal, and sends high-risk IPs (risk > 75) to Splunk.
"""

import requests
import re
import time
from datetime import datetime, timezone
from pymongo import MongoClient, errors

# ================= CONFIGURATION =================
# CORRECT VirusTotal API key (do not change)
VT_API_KEY = "9962aeb77d00336f2bef79c3b17f929500b1ae6faf795d2d80bbbd1ad1e66748"

# --- YOU MUST CHANGE THESE TWO LINES ---
SPLUNK_HEC_URL = "http://192.168.78.131:8088/services/collector"   # replace with your Windows IP
SPLUNK_HEC_TOKEN = "860486b1-6e56-4801-9fdd-0398bf6dec0e"           # replace with your Splunk token
# ==================================================

MAX_IPS_PER_FEED = 5   # keep small for quick testing

MONGO_URI = "mongodb://localhost:27017/"
DB_NAME = "threat_intel"
COLLECTION_NAME = "threat_ips"

client = MongoClient(MONGO_URI)
db = client[DB_NAME]
collection = db[COLLECTION_NAME]

VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/{}"
HEADERS = {"User-Agent": "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0"}

def fetch_spydi_feed():
    url = "https://spydisec.com/high_confidence_unlimited.txt"
    try:
        r = requests.get(url, timeout=10, headers=HEADERS)
        r.raise_for_status()
        ips = []
        for line in r.text.splitlines():
            line = line.strip()
            if line and not line.startswith("#") and re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", line):
                ips.append(line)
                if len(ips) >= MAX_IPS_PER_FEED:
                    break
        print(f"Fetched {len(ips)} IPs from Spydi Feed")
        return ips
    except Exception as e:
        print(f"Spydi error: {e}")
        return []

def fetch_ipsum_feed():
    url = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"
    try:
        r = requests.get(url, timeout=10, headers=HEADERS)
        r.raise_for_status()
        ips = []
        for line in r.text.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                parts = line.split()
                if parts and re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", parts[0]):
                    ips.append(parts[0])
                    if len(ips) >= MAX_IPS_PER_FEED:
                        break
        print(f"Fetched {len(ips)} IPs from IPsum Feed")
        return ips
    except Exception as e:
        print(f"IPsum error: {e}")
        return []

def get_virustotal_boost(ip):
    if not VT_API_KEY:
        return 0
    headers = {"x-apikey": VT_API_KEY}
    try:
        resp = requests.get(VT_URL.format(ip), headers=headers, timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            return min(30, (malicious * 5) + (suspicious * 2))
        return 0
    except Exception as e:
        print(f"VT request failed for {ip}: {e}")
        return 0

def calculate_risk_score(ip, base_risk, sources_list, vt_boost):
    num_sources = len(set(sources_list))
    multiplier = 1.0
    if num_sources >= 2:
        multiplier = 1.5
    if num_sources >= 3:
        multiplier = 1.8
    risk = base_risk * multiplier + vt_boost
    return min(100, int(risk))

def send_to_splunk(ip, risk, sources, vt_boost):
    if not SPLUNK_HEC_TOKEN:
        return
    event = {
        "time": datetime.now(timezone.utc).timestamp(),
        "host": "ubuntu-threat-intel",
        "source": "enhanced_collector",
        "sourcetype": "_json",
        "event": {
            "ip": ip,
            "risk_score": risk,
            "sources": sources,
            "vt_boost": vt_boost,
            "action": "high_risk_detected"
        }
    }
    headers = {"Authorization": f"Splunk {SPLUNK_HEC_TOKEN}"}
    try:
        resp = requests.post(SPLUNK_HEC_URL, json=event, headers=headers, timeout=5, verify=False)
        if resp.status_code == 200:
            print(f"  Sent {ip} to Splunk")
        else:
            print(f"  Splunk error {resp.status_code}: {resp.text}")
    except Exception as e:
        print(f"  Splunk connection failed: {e}")

def store_and_enrich(ips, source_name, base_risk):
    if not ips:
        return
    now = datetime.now(timezone.utc)
    for ip in ips:
        existing = collection.find_one({"ip": ip})
        sources = [source_name]
        if existing and "sources" in existing:
            sources = list(set(existing["sources"] + [source_name]))
        vt_boost = get_virustotal_boost(ip)
        final_risk = calculate_risk_score(ip, base_risk, sources, vt_boost)

        collection.update_one(
            {"ip": ip},
            {
                "$setOnInsert": {"ip": ip, "first_seen": now, "blocked": False},
                "$addToSet": {"sources": source_name},
                "$set": {"last_seen": now, "risk_score": final_risk, "vt_boost": vt_boost}
            },
            upsert=True
        )
        if final_risk > 75:
            send_to_splunk(ip, final_risk, sources, vt_boost)
        time.sleep(1)

def main():
    print(f"[{datetime.now(timezone.utc)}] Starting enhanced collection...")
    spydi_ips = fetch_spydi_feed()
    if spydi_ips:
        store_and_enrich(spydi_ips, "spydi_feed", base_risk=75)
    ipsum_ips = fetch_ipsum_feed()
    if ipsum_ips:
        store_and_enrich(ipsum_ips, "ipsum_feed", base_risk=65)
    total = collection.count_documents({})
    print(f"[{datetime.now(timezone.utc)}] Done. Total IPs in DB: {total}")

if __name__ == "__main__":
    main()
