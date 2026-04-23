#!/usr/bin/env python3
"""
Week 1 - OSINT Threat Collector with VirusTotal Enrichment (LIMITED to 5 IPs)
Fetches malicious IPs from Spydi ThreatIntel Feed and IPsum.
Enriches only the first 5 IPs from each feed using VirusTotal.
"""

import requests
import re
import time
from datetime import datetime, timezone
from pymongo import MongoClient, errors

# ==============================================
# YOUR VIRUSTOTAL API KEY
# ==============================================
VT_API_KEY = "9962aeb77d00336f2bef79c3b17f929500b1ae6faf795d2d80bbbd1ad1e66748"
# ==============================================

# LIMIT: only process first N IPs per feed
MAX_IPS_PER_FEED = 5

MONGO_URI = "mongodb://localhost:27017/"
DB_NAME = "threat_intel"
COLLECTION_NAME = "threat_ips"

client = MongoClient(MONGO_URI)
db = client[DB_NAME]
collection = db[COLLECTION_NAME]

# Create unique index on IP
collection.create_index("ip", unique=True)

VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/{}"

HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0"
}

def fetch_spydi_feed():
    """Fetch IPs from Spydi ThreatIntel Feed (High Confidence Unlimited)."""
    url = "https://spydisec.com/high_confidence_unlimited.txt"
    try:
        response = requests.get(url, timeout=10, headers=HEADERS)
        response.raise_for_status()
        ips = []
        for line in response.text.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", line):
                    ips.append(line)
                    if len(ips) >= MAX_IPS_PER_FEED:
                        break
        print(f"Fetched {len(ips)} IPs from Spydi Feed (limited to {MAX_IPS_PER_FEED})")
        return ips
    except Exception as e:
        print(f"Error fetching Spydi Feed: {e}")
        return []

def fetch_ipsum_feed():
    """Fetch IPs from StamparM's IPsum blacklist."""
    url = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"
    try:
        response = requests.get(url, timeout=10, headers=HEADERS)
        response.raise_for_status()
        ips = []
        for line in response.text.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                parts = line.split()
                if parts and re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", parts[0]):
                    ips.append(parts[0])
                    if len(ips) >= MAX_IPS_PER_FEED:
                        break
        print(f"Fetched {len(ips)} IPs from IPsum Feed (limited to {MAX_IPS_PER_FEED})")
        return ips
    except Exception as e:
        print(f"Error fetching IPsum Feed: {e}")
        return []

def get_virustotal_reputation(ip):
    """Query VirusTotal API for IP reputation. Returns risk boost (0-30)."""
    if not VT_API_KEY:
        return 0
    headers = {"x-apikey": VT_API_KEY}
    try:
        response = requests.get(VT_URL.format(ip), headers=headers, timeout=10)
        if response.status_code == 200:
            data = response.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            boost = min(30, (malicious * 5) + (suspicious * 2))
            return boost
        elif response.status_code == 404:
            return 0
        else:
            print(f"  VT error for {ip}: HTTP {response.status_code}")
            return 0
    except Exception as e:
        print(f"  VT request failed for {ip}: {e}")
        return 0

def store_ips(ips, source_name, default_risk=50):
    """Store IPs in MongoDB, then enrich with VirusTotal."""
    if not ips:
        return
    now = datetime.now(timezone.utc)
    count = 0
    for ip in ips:
        try:
            collection.update_one(
                {"ip": ip},
                {
                    "$setOnInsert": {
                        "ip": ip,
                        "first_seen": now,
                        "risk_score": default_risk,
                        "sources": [source_name],
                        "blocked": False
                    },
                    "$addToSet": {"sources": source_name},
                    "$set": {"last_seen": now}
                },
                upsert=True
            )
            count += 1
        except errors.DuplicateKeyError:
            pass
        except errors.WriteError as e:
            if "conflict" in str(e):
                collection.update_one(
                    {"ip": ip},
                    {
                        "$setOnInsert": {
                            "ip": ip,
                            "first_seen": now,
                            "risk_score": default_risk,
                            "blocked": False
                        },
                        "$addToSet": {"sources": source_name},
                        "$set": {"last_seen": now}
                    },
                    upsert=True
                )
                count += 1
            else:
                print(f"MongoDB error for {ip}: {e}")
    print(f"Stored/updated {count} IPs from {source_name}")

    # Enrich with VirusTotal
    if VT_API_KEY:
        print(f"Enriching {len(ips)} IPs with VirusTotal (rate-limited)...")
        for ip in ips:
            boost = get_virustotal_reputation(ip)
            if boost > 0:
                collection.update_one(
                    {"ip": ip},
                    {"$inc": {"risk_score": boost}, "$set": {"vt_boost": boost}}
                )
                print(f"  {ip}: risk +{boost}")
            time.sleep(1)  # Respect free tier
    else:
        print("No VirusTotal API key. Skipping enrichment.")

def main():
    now = datetime.now(timezone.utc)
    print(f"[{now}] Starting OSINT collection (limited to {MAX_IPS_PER_FEED} IPs per feed)...")

    spydi_ips = fetch_spydi_feed()
    if spydi_ips:
        store_ips(spydi_ips, "spydi_feed", default_risk=75)

    ipsum_ips = fetch_ipsum_feed()
    if ipsum_ips:
        store_ips(ipsum_ips, "ipsum_feed", default_risk=65)

    total = collection.count_documents({})
    print(f"[{datetime.now(timezone.utc)}] Collection finished. Total IPs in DB: {total}")

if __name__ == "__main__":
    main()
