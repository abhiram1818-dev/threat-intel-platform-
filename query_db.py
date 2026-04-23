#!/usr/bin/env python3
from pymongo import MongoClient

db = MongoClient()["threat_intel"]
collection = db["threat_ips"]

print("=== Threat Intelligence Stats ===")
print(f"Total IPs: {collection.count_documents({})}")
print(f"Spydi Feed IPs: {collection.count_documents({'sources': 'spydi_feed'})}")
print(f"IPsum Feed IPs: {collection.count_documents({'sources': 'ipsum_feed'})}")

# Optional: Show IPs that have VirusTotal boost
vt_boost_count = collection.count_documents({"vt_boost": {"$exists": True}})
print(f"IPs with VirusTotal enrichment: {vt_boost_count}")

print("\nSample high-risk IPs (risk > 70):")
for doc in collection.find({"risk_score": {"$gt": 70}}).limit(5):
    vt_info = f", VT boost: {doc.get('vt_boost', 0)}" if 'vt_boost' in doc else ""
    print(f"  {doc['ip']} - risk {doc['risk_score']}{vt_info} - sources: {doc['sources']}")

# If no high-risk IPs, show any IPs with their risk scores
if collection.count_documents({"risk_score": {"$gt": 70}}) == 0:
    print("\nNo IPs with risk > 70. Showing first 5 IPs with any risk:")
    for doc in collection.find().limit(5):
        print(f"  {doc['ip']} - risk {doc['risk_score']} - sources: {doc['sources']}")
