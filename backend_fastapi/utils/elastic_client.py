"""
elastic_client.py — Thin wrapper around Elasticsearch for the Forensic Pipeline.

Place this in: backend_fastapi/utils/elastic_client.py

Usage:
    from elastic_client import ElasticClient

    ec = ElasticClient()                        # connects to local Elastic
    alerts = ec.fetch_suricata_alerts()          # get all alerts
    ec.push_stix_bundle(my_stix_dict)            # write STIX output
"""

import os
import json
from elasticsearch import Elasticsearch
from elasticsearch.helpers import bulk, scan


# ──────────────────────────────────────────────
#  Shared, app-wide Elasticsearch client
# ──────────────────────────────────────────────
# A single Elasticsearch client instance created once and reused everywhere.
# Import it instead of constructing a new client in each module:
#
#     from utils.elastic_client import es
#
# Connection details default to the docker-compose service and can be
# overridden via environment variables.

ES_HOST = os.environ.get("ELASTICSEARCH_URL", "http://elasticsearch:9200")
ES_USER = os.environ.get("ELASTICSEARCH_USER", "elastic")
ES_PASSWORD = os.environ.get("ELASTICSEARCH_PASSWORD", "usnzQ+tDfHi=AFwtzQ11")

es = Elasticsearch(
    ES_HOST,
    basic_auth=(ES_USER, ES_PASSWORD),
    verify_certs=False,
    ssl_show_warn=False,
    headers={
        "Accept": "application/vnd.elasticsearch+json; compatible-with=8",
        "Content-Type": "application/vnd.elasticsearch+json; compatible-with=8",
    },
)


class ElasticClient:

    # Index names — agreed with your colleague
    INDEX_SURICATA = "suricata-eve"
    INDEX_STIX_OUTPUT = "stix-output"        # change if your team picks a different name

    def __init__(self, host=None, auth=None):
        """
        Connect to Elasticsearch.

        When running locally (from PyCharm against your docker-compose):
            ec = ElasticClient()
            → connects to http://localhost:9200, no auth (xpack.security=false)

        When running inside Docker (deployed / from the fastapi container):
            ec = ElasticClient(
                host="http://elasticsearch:9200",
                auth=("elastic", "usnzQ+tDfHi=AFwtzQ11")
            )
        """
        if host is None:
            # Default: try env var, fall back to localhost
            host = os.environ.get("ELASTICSEARCH_URL", "http://localhost:9200")

        if auth is None:
            # Check env vars for credentials (deployed mode)
            es_user = os.environ.get("ELASTICSEARCH_USER")
            es_pass = os.environ.get("ELASTICSEARCH_PASSWORD")
            if es_user and es_pass:
                auth = (es_user, es_pass)

        connect_kwargs = {"hosts": [host], "verify_certs": False, "ssl_show_warn": False}
        if auth:
            connect_kwargs["basic_auth"] = auth

        self.es = Elasticsearch(**connect_kwargs)

        # Verify connection
        if not self.es.ping():
            raise ConnectionError(f"Cannot reach Elasticsearch at {host}")

        print(f"[ElasticClient] Connected to {host}")

    # ──────────────────────────────────────────────
    #  READ: Suricata alerts from "suricata-eve"
    # ──────────────────────────────────────────────

    def fetch_suricata_alerts(self, time_from=None, time_to=None, src_ip=None, max_results=10000):
        """
        Query the suricata-eve index for alert documents.

        Parameters:
            time_from (str): ISO 8601 start time, e.g. "2024-01-15T10:00:00Z"
            time_to   (str): ISO 8601 end time
            src_ip    (str): filter by source IP
            max_results (int): cap on returned documents

        Returns:
            list[dict]: raw Suricata eve documents (the _source of each hit)
        """
        # Build the query
        must_clauses = []

        # Only return documents that have an "alert" field
        must_clauses.append({"exists": {"field": "alert"}})

        if time_from or time_to:
            time_range = {}
            if time_from:
                time_range["gte"] = time_from
            if time_to:
                time_range["lte"] = time_to
            must_clauses.append({"range": {"timestamp": time_range}})

        if src_ip:
            must_clauses.append({"term": {"src_ip": src_ip}})

        query = {"bool": {"must": must_clauses}}

        # For large result sets, use the scan helper (scroll API internally)
        if max_results > 10000:
            results = []
            for doc in scan(self.es, index=self.INDEX_SURICATA, query={"query": query}):
                results.append(doc["_source"])
                if len(results) >= max_results:
                    break
            return results

        # Standard search for smaller result sets
        response = self.es.search(
            index=self.INDEX_SURICATA,
            query=query,
            size=min(max_results, 10000),
            sort=[{"timestamp": {"order": "asc"}}]
        )

        return [hit["_source"] for hit in response["hits"]["hits"]]

    def count_suricata_alerts(self):
        """Quick count of alert documents in the index."""
        try:
            result = self.es.count(
                index=self.INDEX_SURICATA,
                query={"exists": {"field": "alert"}}
            )
            return result["count"]
        except Exception:
            return 0

    # ──────────────────────────────────────────────
    #  WRITE: Push STIX bundle to Elastic
    # ──────────────────────────────────────────────

    def push_stix_bundle(self, stix_bundle: dict):
        """
        Write the final STIX 2.1 bundle to Elasticsearch.

        Stores the entire bundle as ONE document. If your Enrichment stage
        prefers individual STIX objects as separate documents, use
        push_stix_objects() instead.
        """
        doc_id = stix_bundle.get("id", None)   # e.g. "bundle--<uuid>"
        self.es.index(
            index=self.INDEX_STIX_OUTPUT,
            id=doc_id,
            document=stix_bundle
        )
        print(f"[ElasticClient] STIX bundle pushed → {self.INDEX_STIX_OUTPUT} (id: {doc_id})")

    def push_stix_objects(self, stix_bundle: dict):
        """
        Alternative: write each STIX object inside the bundle as its own
        Elasticsearch document. Easier to search/filter downstream.
        """
        actions = []
        for obj in stix_bundle.get("objects", []):
            actions.append({
                "_index": self.INDEX_STIX_OUTPUT,
                "_id": obj.get("id"),
                "_source": obj
            })

        if actions:
            success, errors = bulk(self.es, actions)
            print(f"[ElasticClient] Pushed {success} STIX objects → {self.INDEX_STIX_OUTPUT}")
            if errors:
                print(f"[ElasticClient] WARNING: {len(errors)} errors during bulk push")

    # ──────────────────────────────────────────────
    #  UTILITY
    # ──────────────────────────────────────────────

    def index_exists(self, index_name):
        return self.es.indices.exists(index=index_name)

    def get_sample_document(self, index_name, n=1):
        """Fetch n sample documents from any index — useful for debugging."""
        resp = self.es.search(index=index_name, size=n)
        return [hit["_source"] for hit in resp["hits"]["hits"]]