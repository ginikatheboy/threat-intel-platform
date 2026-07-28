# Threat Intelligence & Attacker Profiling System

A live threat intelligence platform that deploys SSH honeypots 
to collect real attacker data, enriches it with threat feeds, 
and generates automated intelligence reports.

## Architecture
- **Layer 1:** Cowrie SSH honeypot (Google Cloud VM)
- **Layer 2:** ELK Stack SIEM (local Docker)
- **Layer 3:** Python enrichment pipeline (AbuseIPDB + Shodan + MITRE ATT&CK)
- **Layer 4:** Automated weekly PDF threat report

## Status
- [x] Honeypot deployed and capturing live attack data
- [ ] ELK Stack integration
- [ ] Enrichment pipeline
- [ ] Automated reporting

## Tech Stack
Python · Cowrie · ELK Stack · Docker · AbuseIPDB API · 
Shodan API · MITRE ATT&CK · Google Cloud
