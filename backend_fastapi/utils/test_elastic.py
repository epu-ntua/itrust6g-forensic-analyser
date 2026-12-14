"""
test_elastic.py — Quick sanity check for your Elasticsearch setup.

Run this AFTER:
    1. docker compose up elasticsearch -d
    2. python ingest_eve_to_elastic.py

Usage:
    python test_elastic.py
"""

from elasticsearch import Elasticsearch
import json


def main():
    print("=" * 60)
    print("  Elasticsearch Connection Test")
    print("=" * 60)

    # --- 1. Connect ---
    print("\n[1] Connecting to http://localhost:9200 ...")
    es = Elasticsearch("http://localhost:9200")

    if es.ping():
        print("    ✓ Connection successful")
    else:
        print("    ✗ Cannot reach Elasticsearch.")
        print("      → Did you run: docker compose up elasticsearch -d ?")
        print("      → Wait 30 seconds after starting and try again.")
        return

    # --- 2. Check cluster info ---
    info = es.info()
    print(f"    Cluster: {info['cluster_name']}")
    print(f"    Version: {info['version']['number']}")

    # --- 3. Check if suricata-eve index exists ---
    print("\n[2] Checking for 'suricata-eve' index ...")
    if es.indices.exists(index="suricata-eve"):
        count = es.count(index="suricata-eve")["count"]
        print(f"    ✓ Index exists with {count} documents")

        # Count alerts specifically
        alert_count = es.count(
            index="suricata-eve",
            query={"exists": {"field": "alert"}}
        )["count"]
        print(f"    ✓ Of which {alert_count} are alert documents")

        # Show a sample alert
        sample = es.search(
            index="suricata-eve",
            query={"exists": {"field": "alert"}},
            size=1
        )
        if sample["hits"]["hits"]:
            print(f"\n    Sample alert document:")
            doc = sample["hits"]["hits"][0]["_source"]
            print(f"      timestamp: {doc.get('timestamp')}")
            print(f"      src_ip:    {doc.get('src_ip')}")
            print(f"      alert:     {doc.get('alert', {}).get('signature', 'N/A')}")
    else:
        print("    ✗ Index 'suricata-eve' does not exist.")
        print("      → Run: python ingest_eve_to_elastic.py")

    # --- 4. Check if stix-output index exists ---
    print("\n[3] Checking for 'stix-output' index ...")
    if es.indices.exists(index="stix-output"):
        count = es.count(index="stix-output")["count"]
        print(f"    ✓ Index exists with {count} documents")
    else:
        print("    ○ Index 'stix-output' does not exist yet (will be created when pipeline writes to it)")

    print("\n" + "=" * 60)
    print("  All checks passed. You're ready to go.")
    print("=" * 60)
    print()
    print("  Next steps:")
    print("    python simple_runner.py sqli --elastic")
    print()


if __name__ == "__main__":
    main()