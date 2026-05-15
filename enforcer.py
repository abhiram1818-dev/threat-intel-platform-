#!/home/abhiram/threat_intel_project/venv/bin/python
"""
Week 3 - Dynamic Policy Enforcer
Reads high-risk IPs (risk > 75) from MongoDB and blocks them via iptables.
Includes whitelist and rollback.
"""

import subprocess
import time
from datetime import datetime, timezone
from pymongo import MongoClient

MONGO_URI = "mongodb://localhost:27017/"
DB_NAME = "threat_intel"
COLLECTION_NAME = "threat_ips"

client = MongoClient(MONGO_URI)
db = client[DB_NAME]
collection = db[COLLECTION_NAME]

# ========== WHITELIST (never block these) ==========
WHITELIST = [
    "127.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
]

def is_whitelisted(ip):
    return ip in WHITELIST

def is_already_blocked(ip):
    result = subprocess.run(
        ["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"],
        capture_output=True
    )
    return result.returncode == 0

def block_ip(ip):
    if is_whitelisted(ip):
        print(f"Skipping whitelisted IP: {ip}")
        return False
    if is_already_blocked(ip):
        print(f"IP {ip} already blocked")
        return False
    try:
        subprocess.run(["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"], check=True)
        print(f"Blocked {ip}")
        collection.update_one(
            {"ip": ip},
            {"$set": {"blocked": True, "blocked_at": datetime.now(timezone.utc)}}
        )
        return True
    except subprocess.CalledProcessError as e:
        print(f"Failed to block {ip}: {e}")
        return False

def main():
    print(f"[{datetime.now(timezone.utc)}] Starting Dynamic Policy Enforcer...")
    high_risk_ips = collection.find({"risk_score": {"$gt": 75}, "blocked": {"$ne": True}})
    count = 0
    for doc in high_risk_ips:
        ip = doc["ip"]
        if block_ip(ip):
            count += 1
        time.sleep(0.5)
    print(f"[{datetime.now(timezone.utc)}] Blocked {count} new IPs")

if __name__ == "__main__":
    main()
    
    
    
    
    
    
    
