import json
import time
import paramiko
import requests
from elasticsearch import Elasticsearch
from dotenv import load_dotenv
import os
from loguru import logger

load_dotenv()

# Config
VM_IP = os.getenv("VM_IP")
VM_USER = "okekejehohanan07"
COWRIE_LOG = "/tmp/cowrie.json"
ES_HOST = os.getenv("ELASTICSEARCH_HOST")
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY")

# Connect to Elasticsearch
es = Elasticsearch([ES_HOST])

# MITRE ATT&CK mapping for common Cowrie event types
MITRE_MAP = {
    "cowrie.login.failed": {
        "tactic": "Credential Access",
        "technique": "T1110 - Brute Force",
        "description": "Attacker attempting to guess credentials"
    },
    "cowrie.login.success": {
        "tactic": "Initial Access",
        "technique": "T1078 - Valid Accounts",
        "description": "Attacker gained access with valid credentials"
    },
    "cowrie.command.input": {
        "tactic": "Execution",
        "technique": "T1059 - Command and Scripting Interpreter",
        "description": "Attacker executing commands on compromised system"
    },
    "cowrie.session.connect": {
        "tactic": "Discovery",
        "technique": "T1046 - Network Service Discovery",
        "description": "Attacker probing for open services"
    },
    "cowrie.direct-tcpip.request": {
        "tactic": "Lateral Movement",
        "technique": "T1021 - Remote Services",
        "description": "Attacker attempting lateral movement via SSH tunneling"
    }
}

def enrich_ip_abuseipdb(ip):
    """Look up IP reputation on AbuseIPDB."""
    if ip.startswith("127.") or ip.startswith("10.") or ip.startswith("192.168."):
        return {"note": "Private/local IP - skipped enrichment"}
    try:
        response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={
                "Key": ABUSEIPDB_KEY,
                "Accept": "application/json"
            },
            params={
                "ipAddress": ip,
                "maxAgeInDays": 90
            },
            timeout=10
        )
        data = response.json().get("data", {})
        return {
            "abuse_confidence_score": data.get("abuseConfidenceScore"),
            "country_code": data.get("countryCode"),
            "country_name": data.get("countryName"),
            "isp": data.get("isp"),
            "domain": data.get("domain"),
            "total_reports": data.get("totalReports"),
            "last_reported": data.get("lastReportedAt"),
            "is_tor": data.get("isTor"),
            "usage_type": data.get("usageType")
        }
    except Exception as e:
        logger.error(f"AbuseIPDB lookup failed for {ip}: {e}")
        return {}

def map_to_mitre(eventid):
    """Map Cowrie event to MITRE ATT&CK tactic and technique."""
    return MITRE_MAP.get(eventid, {
        "tactic": "Unknown",
        "technique": "Unknown",
        "description": "No MITRE mapping for this event type"
    })

def get_logs_from_vm():
    """SSH into the VM and fetch the Cowrie JSON log."""
    try:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            hostname=VM_IP,
            username=VM_USER,
            key_filename=os.path.expanduser("~/.ssh/google_cloud_cowrie")
        )
        stdin, stdout, stderr = client.exec_command(f"cat {COWRIE_LOG}")
        logs = stdout.read().decode("utf-8")
        client.close()
        return logs
    except Exception as e:
        logger.error(f"Failed to connect to VM: {e}")
        return None

def ship_to_elasticsearch(logs):
    """Parse, enrich, and index events into Elasticsearch."""
    if not logs:
        return

    # Track IPs we've already enriched this run
    enriched_ips = {}
    shipped = 0

    for line in logs.strip().split("\n"):
        if not line:
            continue
        try:
            event = json.loads(line)
            src_ip = event.get("src_ip", "")
            eventid = event.get("eventid", "")

            # Add MITRE ATT&CK mapping
            event["mitre"] = map_to_mitre(eventid)

            # Add IP enrichment (cache per run to save API calls)
            if src_ip and src_ip not in enriched_ips:
                logger.info(f"Enriching IP: {src_ip}")
                enriched_ips[src_ip] = enrich_ip_abuseipdb(src_ip)

            if src_ip:
                event["threat_intel"] = enriched_ips.get(src_ip, {})

            # Add severity based on event type
            if eventid == "cowrie.login.success":
                event["severity"] = "HIGH"
            elif eventid == "cowrie.command.input":
                event["severity"] = "MEDIUM"
            elif eventid == "cowrie.login.failed":
                event["severity"] = "LOW"
            else:
                event["severity"] = "INFO"

            # Add processed timestamp
            event["processed_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ")

            # Index into Elasticsearch
            es.index(
                index="cowrie-enriched",
                document=event
            )
            shipped += 1

        except json.JSONDecodeError:
            continue
        except Exception as e:
            logger.error(f"Failed to ship event: {e}")

    logger.info(f"Shipped {shipped} enriched events to Elasticsearch")

def main():
    logger.info("Starting enriched Cowrie log shipper...")
    logger.info(f"VM: {VM_IP}")
    logger.info(f"Elasticsearch: {ES_HOST}")

    while True:
        logger.info("Fetching and enriching logs from VM...")
        logs = get_logs_from_vm()
        ship_to_elasticsearch(logs)
        logger.info("Sleeping for 60 seconds...")
        time.sleep(60)

if __name__ == "__main__":
    main()
