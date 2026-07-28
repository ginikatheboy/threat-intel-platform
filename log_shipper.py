import json
import time
import paramiko
from elasticsearch import Elasticsearch
from dotenv import load_dotenv
import os
from loguru import logger

load_dotenv()

# Config
VM_IP = os.getenv("VM_IP")
VM_USER = "okekejehohanan07"
COWRIE_LOG = "/home/cowrie/cowrie/var/log/cowrie/cowrie.json"
ES_HOST = os.getenv("ELASTICSEARCH_HOST")

# Connect to Elasticsearch
es = Elasticsearch([ES_HOST])

def get_logs_from_vm():
    """SSH into the VM and fetch the Cowrie JSON log."""
    try:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        
        # Connect using your Google Cloud SSH key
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
    """Parse JSON logs and index into Elasticsearch."""
    if not logs:
        return
    
    shipped = 0
    for line in logs.strip().split("\n"):
        if not line:
            continue
        try:
            event = json.loads(line)
            # Add a processed timestamp
            event["processed_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ")
            
            # Index into Elasticsearch
            es.index(
                index="cowrie-logs",
                document=event
            )
            shipped += 1
        except json.JSONDecodeError:
            continue
        except Exception as e:
            logger.error(f"Failed to ship event: {e}")
    
    logger.info(f"Shipped {shipped} events to Elasticsearch")

def main():
    logger.info("Starting Cowrie log shipper...")
    logger.info(f"VM: {VM_IP}")
    logger.info(f"Elasticsearch: {ES_HOST}")
    
    while True:
        logger.info("Fetching logs from VM...")
        logs = get_logs_from_vm()
        ship_to_elasticsearch(logs)
        logger.info("Sleeping for 60 seconds...")
        time.sleep(60)

if __name__ == "__main__":
    main()
