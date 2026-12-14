"""
ingest_eve_to_elastic.py — One-time script to load your test eve.json into Elasticsearch.

Place this in: backend_fastapi/utils/ (next to simple_runner.py)

Usage:
    python ingest_eve_to_elastic.py                              # defaults to sqli_eve.json
    python ingest_eve_to_elastic.py bruteforce_eve.json          # any eve file

This is your "bridge" script: it takes the offline data you already have
and puts it into Elastic so you can test your pipeline reading from Elastic.

Prerequisites:
    1. Elasticsearch is running:  docker compose up elasticsearch -d
    2. pip install elasticsearch
"""

import sys
import os
import json
from elasticsearch import Elasticsearch
from elasticsearch.helpers import bulk


def connect_elastic():
    """Connect to local Elasticsearch (no auth, since docker-compose has xpack.security=false)."""
    es = Elasticsearch("http://localhost:9200")
    if not es.ping():
        print("[ERROR] Cannot connect to Elasticsearch at localhost:9200")
        print("        Did you run: docker compose up elasticsearch -d ?")
        sys.exit(1)
    print("[OK] Connected to Elasticsearch")
    return es


def ingest_eve_file(es, eve_path, index_name="suricata-eve"):
    """Read an eve.json file (one JSON object per line) and bulk-insert into Elastic."""

    if not os.path.exists(eve_path):
        print(f"[ERROR] File not found: {eve_path}")
        sys.exit(1)

    # Read all lines
    documents = []
    with open(eve_path, "r") as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                doc = json.loads(line)
                documents.append(doc)
            except json.JSONDecodeError as e:
                print(f"  [WARN] Skipping line {line_num}: {e}")

    if not documents:
        print("[ERROR] No documents found in the file.")
        return

    print(f"[OK] Parsed {len(documents)} documents from {os.path.basename(eve_path)}")

    # Bulk insert into Elasticsearch
    actions = [
        {
            "_index": index_name,
            "_source": doc
        }
        for doc in documents
    ]

    success, errors = bulk(es, actions, raise_on_error=False)
    print(f"[OK] Ingested {success} documents into index '{index_name}'")
    if errors:
        print(f"[WARN] {len(errors)} documents failed to ingest")
        for err in errors[:3]:
            print(f"       {err}")

    # Refresh index so documents are immediately searchable
    es.indices.refresh(index=index_name)

    # Verify
    count = es.count(index=index_name)["count"]
    print(f"[OK] Index '{index_name}' now contains {count} total documents")

    # Show a sample
    sample = es.search(index=index_name, size=1)
    if sample["hits"]["hits"]:
        print(f"\n[SAMPLE] First document in '{index_name}':")
        print(json.dumps(sample["hits"]["hits"][0]["_source"], indent=2)[:500])


def main():
    # Resolve the eve file path
    # Default: stef_data/sqli_eve.json (relative to project root)
    current_dir = os.path.dirname(os.path.abspath(__file__))
    project_root = os.path.dirname(os.path.dirname(current_dir))  # forensics-backend/

    if len(sys.argv) > 1:
        eve_filename = sys.argv[1]
    else:
        eve_filename = "sqli_eve.json"

    eve_path = os.path.join(project_root, "stef_data", eve_filename)

    # Allow passing a full path too
    if os.path.exists(sys.argv[1] if len(sys.argv) > 1 else ""):
        eve_path = sys.argv[1]

    print(f"[*] Ingesting: {eve_path}")
    print(f"[*] Target index: suricata-eve")
    print()

    es = connect_elastic()
    ingest_eve_file(es, eve_path)
#
#
# if __name__ == "__main__":
#     main()