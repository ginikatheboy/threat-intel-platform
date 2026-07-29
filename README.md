# 🛡️ Threat Intelligence & Attacker Profiling System

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)
![ELK Stack](https://img.shields.io/badge/ELK-8.13.0-005571?style=flat-square&logo=elastic&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker&logoColor=white)
![Google Cloud](https://img.shields.io/badge/Google_Cloud-VM-4285F4?style=flat-square&logo=googlecloud&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-FF0000?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-1D9E75?style=flat-square)
![Status](https://img.shields.io/badge/Status-Live%20in%20Production-brightgreen?style=flat-square)

> **A production-grade threat intelligence platform that deploys live SSH honeypots, enriches real attacker data with global threat feeds, maps behaviour to MITRE ATT&CK, and auto-generates PDF intelligence reports — fully automated.**

---

## 📌 The Problem This Solves

Most security teams detect threats reactively — after damage is done. Traditional perimeter defences log connection attempts but provide no intelligence about the attacker: who they are, where they come from, what tools they use, or what they intend to do.

This platform takes a proactive approach. By deploying deception infrastructure (honeypots) that mimics real SSH servers, it attracts real attackers, captures their behaviour in granular detail, enriches each event with global threat intelligence, and surfaces actionable findings through a SIEM dashboard and automated reports — all without any manual intervention.

**Built to demonstrate real-world security engineering skills: detection engineering, threat intelligence, SIEM integration, and security automation.**

---

##  Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/ginikatheboy/threat-intel-platform.git
cd threat-intel-platform

# 2. Configure environment variables
cp .env.example .env
# Edit .env with your API keys and VM details

# 3. Start the ELK Stack
docker-compose up -d

# 4. Verify Elasticsearch is healthy
curl http://localhost:9200

# 5. Start the enrichment pipeline
python3 log_shipper.py

# 6. Generate a threat intelligence report
python3 report_generator.py

# 7. Open Kibana dashboard
open http://localhost:5601
```

---

## System Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        INTERNET (Real Attackers)                     │
└──────────────────────────────┬──────────────────────────────────────┘
                               │ SSH brute force / probing
                               ▼
┌─────────────────────────────────────────────────────────────────────┐
│                    Google Cloud VM (Ubuntu 22.04)                    │
│                                                                       │
│   ┌─────────────────────┐      ┌──────────────────────────────────┐  │
│   │   Cowrie SSH        │      │  Cron Job (every 60s)            │  │
│   │   Honeypot          │─────▶│  cp cowrie.json → /tmp/          │  │
│   │   Port: 2222        │      │  (makes logs world-readable)     │  │
│   └─────────────────────┘      └──────────────────────────────────┘  │
│                                                                       │
│   Captures: credentials, commands, session fingerprints, TTPs         │
└──────────────────────────────┬──────────────────────────────────────┘
                               │ SSH (paramiko) — pull logs every 60s
                               ▼
┌─────────────────────────────────────────────────────────────────────┐
│                     Local Machine (Docker)                           │
│                                                                       │
│   ┌────────────────────────────────────────────────────────────┐     │
│   │              Python Enrichment Pipeline                     │     │
│   │                   log_shipper.py                           │     │
│   │                                                             │     │
│   │  1. Pull JSON logs from VM via SSH                         │     │
│   │  2. Parse each event by type                               │     │
│   │  3. Enrich attacker IPs:                                   │     │
│   │     ├── AbuseIPDB  → confidence score, country, ISP        │     │
│   │     └── MITRE ATT&CK → tactic, technique, description      │     │
│   │  4. Add severity label (HIGH / MEDIUM / LOW / INFO)        │     │
│   │  5. Index enriched events into Elasticsearch               │     │
│   └────────────────────────┬───────────────────────────────────┘     │
│                            │                                          │
│            ┌───────────────▼───────────────┐                         │
│            │         ELK Stack             │                         │
│            │  ┌─────────────────────────┐  │                         │
│            │  │    Elasticsearch        │  │                         │
│            │  │    Port: 9200           │  │                         │
│            │  │    Index: cowrie-       │  │                         │
│            │  │    enriched             │  │                         │
│            │  └────────────┬────────────┘  │                         │
│            │               │               │                         │
│            │  ┌────────────▼────────────┐  │                         │
│            │  │    Kibana Dashboard     │  │                         │
│            │  │    Port: 5601           │  │                         │
│            │  │    Real-time SIEM view  │  │                         │
│            │  └─────────────────────────┘  │                         │
│            └───────────────────────────────┘                         │
│                                                                       │
│   ┌────────────────────────────────────────────────────────────┐     │
│   │         report_generator.py (run weekly)                   │     │
│   │  Queries Elasticsearch → Generates PDF threat report       │     │
│   └────────────────────────────────────────────────────────────┘     │
└─────────────────────────────────────────────────────────────────────┘
```

---

##  Key Features

** Live Honeypot Deception**
Deploys Cowrie SSH honeypot on Google Cloud that mimics a real Ubuntu server. Real attackers find it within hours via automated internet scanners. Every credential attempt, command, session fingerprint, and payload is captured in structured JSON.

** Automated Threat Intelligence Enrichment**
Every unique attacker IP is automatically cross-referenced against AbuseIPDB (abuse confidence score, country, ISP, usage type) with results cached per pipeline run to stay within API rate limits.

** MITRE ATT&CK Mapping**
Each Cowrie event type is automatically mapped to the corresponding MITRE ATT&CK tactic and technique — T1110 (Brute Force), T1078 (Valid Accounts), T1059 (Command Execution), T1046 (Network Service Discovery) — making the data immediately usable for threat hunting and detection rule development.

** Real-Time SIEM Dashboard**
Full Kibana integration with a `cowrie-enriched` data view. 53 indexed fields including `threat_intel.country_code`, `threat_intel.isp`, `mitre.tactic`, `severity`, and `src_ip` — searchable, filterable, and visualisable in real time.

** Automated PDF Threat Reports**
`report_generator.py` queries Elasticsearch and produces a professional PDF intelligence report covering: executive summary, top attacker IPs, countries of origin, top usernames attempted, and commands executed — formatted for a security team audience.

---

##  Tech Stack

| Layer | Technology | Purpose |
|---|---|---|
| **Deception** | Cowrie 3.0.11 | SSH honeypot — captures attacker sessions |
| **Cloud Infra** | Google Cloud VM (Ubuntu 22.04) | Hosts the live honeypot |
| **Pipeline** | Python 3.10 | Log collection, enrichment, shipping |
| **SSH Transport** | Paramiko | Secure log retrieval from remote VM |
| **Threat Intel** | AbuseIPDB API | IP reputation and geolocation data |
| **Framework** | MITRE ATT&CK | Tactic and technique classification |
| **Search & Storage** | Elasticsearch 8.13 | Event indexing and aggregation |
| **Visualisation** | Kibana 8.13 | SIEM dashboard |
| **Orchestration** | Docker Compose | ELK Stack container management |
| **Reporting** | ReportLab | PDF threat intelligence report generation |
| **Scheduling** | Linux cron | Automated log copy on the VM |
| **Config** | python-dotenv | Secure environment variable management |

---

##  Project Structure

```
threat-intel-platform/
│
├── docker-compose.yml          # ELK Stack orchestration
│
├── logstash/
│   └── pipeline/
│       └── cowrie.conf         # Logstash pipeline config
│
├── log_shipper.py              # Core enrichment pipeline
│                               # Pulls logs → enriches → indexes
│
├── report_generator.py         # Automated PDF report generator
│
├── .env                        # Environment variables (gitignored)
├── .env.example                # Template for environment setup
├── .gitignore                  # Protects secrets from version control
└── README.md
```

---

##  Prerequisites

| Requirement | Version | Notes |
|---|---|---|
| Python | 3.10+ | With pip |
| Docker Desktop | Latest | With Docker Compose v2 |
| Git | Any | For cloning |
| Google Cloud account | Free tier | e2-micro VM (free permanently) |
| AbuseIPDB account | Free | 1,000 API calls/day |

---

##  Installation & Configuration

### 1. Clone the repository

```bash
git clone https://github.com/ginikatheboy/threat-intel-platform.git
cd threat-intel-platform
```

### 2. Configure environment variables

```bash
cp .env.example .env
```

Edit `.env` with your values:

| Variable | Description | Example |
|---|---|---|
| `VM_IP` | Public IP of your Google Cloud VM | `35.246.106.199` |
| `ABUSEIPDB_API_KEY` | Your AbuseIPDB API key | `c79de85ad...` |
| `ELASTICSEARCH_HOST` | Local Elasticsearch URL | `http://localhost:9200` |

### 3. Start ELK Stack

```bash
docker-compose up -d
```

Wait ~90 seconds for Elasticsearch to fully initialise, then verify:

```bash
curl http://localhost:9200
# Expected: JSON response with cluster_name: "docker-cluster"
```

### 4. Install Python dependencies

```bash
pip install paramiko elasticsearch==8.13.0 python-dotenv \
            loguru requests reportlab
```

### 5. Set up the Google Cloud VM honeypot

```bash
# SSH into your VM
ssh -i ~/.ssh/your_key username@YOUR_VM_IP

# Install Cowrie
sudo adduser --disabled-password cowrie
sudo su - cowrie
git clone http://github.com/cowrie/cowrie
cd cowrie
python3 -m venv cowrie-env
source cowrie-env/bin/activate
pip install -e .
cowrie init
cowrie start

# Set up log access cron job (as main user)
exit
crontab -e
# Add: * * * * * sudo cp /home/cowrie/cowrie/var/log/cowrie/cowrie.json /tmp/cowrie.json && sudo chmod 644 /tmp/cowrie.json
```

### 6. Start the enrichment pipeline

```bash
python3 log_shipper.py
```

Expected output:
```
INFO | Starting enriched Cowrie log shipper...
INFO | VM: 35.246.106.199
INFO | Elasticsearch: http://localhost:9200
INFO | Enriching IP: 123.56.68.219
INFO | Shipped 44 enriched events to Elasticsearch
INFO | Sleeping for 60 seconds...
```

---

##  Verification

### Check Elasticsearch has data

```bash
curl http://localhost:9200/cowrie-enriched/_count
# Expected: {"count": N, ...} where N > 0
```

### Check a sample enriched document

```bash
curl -X GET "http://localhost:9200/cowrie-enriched/_search?pretty&size=1"
```

You should see fields including:
```json
{
  "src_ip": "123.56.68.219",
  "eventid": "cowrie.session.connect",
  "severity": "INFO",
  "threat_intel": {
    "country_code": "CN",
    "isp": "Aliyun Computing Co., LTD",
    "domain": "alibabacloud.com",
    "abuse_confidence_score": 0,
    "usage_type": "Data Center/Web Hosting/Transit"
  },
  "mitre": {
    "tactic": "Discovery",
    "technique": "T1046 - Network Service Discovery",
    "description": "Attacker probing for open services"
  }
}
```

### View Kibana dashboard

Open `http://localhost:5601` in your browser.

Navigate to **Discover → cowrie-enriched** data view and set the time filter to **Today**.

### Generate a threat report

```bash
python3 report_generator.py
# Output: threat_report_YYYYMMDD_HHMMSS.pdf
```

---

##  Security Notes

- The `.env` file is gitignored — **never commit API keys to version control**
- The honeypot runs on a dedicated non-root `cowrie` user with no shell access
- Firewall rules on the VM restrict management SSH to port 2222 only
- All log access is read-only via a scheduled cron job
- The ELK Stack runs locally with security disabled — do not expose port 9200 or 5601 to the public internet

---

##  Real-World Results

Within **hours** of deployment, the honeypot attracted real automated scanners and attack infrastructure:

| Attacker IP | Country | Infrastructure | Tactic |
|---|---|---|---|
| 123.56.68.219 | 🇨🇳 China | Alibaba Cloud | Network Discovery |
| 45.33.12.122 | 🇺🇸 United States | Linode LLC | Credential Brute Force |
| 45.79.149.50 | 🇺🇸 United States | Linode LLC | Credential Brute Force |
| 45.33.14.5 | 🇺🇸 United States | Linode LLC | Credential Brute Force |

> Attackers operating from major cloud providers (Alibaba Cloud, Linode) to obscure attribution — a well-documented real-world TTPs pattern consistent with MITRE T1583.003 (Acquire Infrastructure: Virtual Private Server).

---

##  Engineering Lessons & Future Enhancements

### Challenges Solved

**Permission isolation between honeypot and pipeline**
Cowrie runs as a dedicated `cowrie` system user for security isolation, which initially prevented the pipeline from reading its logs. Solved with a scheduled cron job that copies logs to a world-readable path every 60 seconds — maintaining security isolation while enabling data access.

**Elasticsearch client version mismatch**
The default `elasticsearch` pip package installed version 9.x, incompatible with the Elasticsearch 8.13 server. Pinned to `elasticsearch==8.13.0` to resolve the API header version conflict.

**API rate limiting strategy**
AbuseIPDB free tier allows 1,000 lookups/day. Implemented an in-memory IP cache per pipeline run so each unique IP is only looked up once regardless of how many events it generates in a session.

### Planned Enhancements

- [ ] **Shodan integration** — enrich attacker IPs with open ports and service banners
- [ ] **OpenCanary HTTP honeypot** — add a second deception layer on port 80/443
- [ ] **Automated weekly email delivery** of PDF reports via SendGrid
- [ ] **Geolocation map visualisation** in Kibana using attacker country coordinates
- [ ] **Slack/Discord alerting** on high-severity events (successful logins, command execution)
- [ ] **Attacker session replay** — reconstruct full terminal sessions from Cowrie TTY logs
- [ ] **Threat feed cross-reference** — integrate with CIRCL MISP for IOC matching
- [ ] **Docker deployment** — containerise the full pipeline for one-command deployment

---

##  License

This project is licensed under the MIT License.

---

##  Author

**Ginika** — Computer Engineering Student, University of Lagos  
Security Engineering | Cloud Infrastructure

---

*Built to demonstrate production-grade security engineering skills for international roles in cybersecurity, cloud security, and security operations.*
