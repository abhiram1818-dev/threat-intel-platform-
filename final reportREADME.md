# Final Report – Threat Intelligence Platform

## Project Overview
Automated system that collects malicious IPs, enriches with VirusTotal, stores in MongoDB, forwards to Splunk, and blocks via iptables.

## Architecture
- **OSINT Feeds**: Spydi, IPsum
- **Enrichment**: VirusTotal API (boost up to +30)
- **Database**: MongoDB
- **SIEM**: Splunk Enterprise via HEC
- **Enforcement**: iptables with whitelist & rollback
- **Automation**: Cron jobs

## Features Completed
- Week 1: OSINT collector, MongoDB storage, VirusTotal enrichment
- Week 2: Dynamic risk scoring, Splunk HEC integration
- Week 3: iptables enforcer, whitelist, rollback script
- Week 4: Splunk dashboard, alerting, final report

## Risk Score Formula
- Base risk: Spydi=75, IPsum=65
- Multiplier: 1.5x if IP in multiple feeds
- VirusTotal boost: +5 per malicious engine (cap +30)
- Final = min(100, base * multiplier + boost)

## Challenges & Solutions
| Challenge | Solution |
|-----------|----------|
| AbuseIPDB 403 | Switched to Spydi + IPsum with proper User‑Agent |
| VirusTotal rate limit | Added delays, limited IPs per run |
| Splunk connectivity | Opened firewall, disabled SSL, used correct IP |
| iptables & venv Python | Used full path to venv/python in sudo and crontab |

## Testing Results
- Collector fetches IPs → MongoDB stores with risk scores.
- High‑risk IPs appear in Splunk dashboard.
- iptables blocks those IPs automatically.
- Rollback script successfully removes blocks.

## Repository
[GitHub link]
