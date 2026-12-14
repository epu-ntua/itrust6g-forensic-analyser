import os
from dotenv import load_dotenv
import requests
import json

# Load environment variables from .env file with explicit path
load_dotenv(dotenv_path="/app/.env")

# Defaults are the docker-compose service names; k8s sets the env vars to its Service names.
GRAFANA_URL = os.getenv("GRAFANA_URL") or "http://grafana:3000"
# Elasticsearch as Grafana reaches it (Grafana's datasources query it server-side).
ELASTICSEARCH_URL = os.getenv("ELASTICSEARCH_URL") or "http://elasticsearch:9200"
# Seconds per Grafana call, so a hanging Grafana cannot hang startup.
GRAFANA_TIMEOUT = 10


def get_or_create_datasource(index_name, headers):
    grafana_url = GRAFANA_URL
    # 1. Try to get the datasource by name
    resp = requests.get(f"{grafana_url}/api/datasources/name/ds_{index_name}", headers=headers,
                        timeout=GRAFANA_TIMEOUT)
    if resp.status_code == 200:
        datasource = resp.json()
        # Datasources created before ELASTICSEARCH_URL was set point at the wrong host.
        if datasource.get("url") != ELASTICSEARCH_URL:
            print(f"Updating datasource ds_{index_name} url {datasource.get('url')} -> {ELASTICSEARCH_URL}")
            datasource["url"] = ELASTICSEARCH_URL
            requests.put(f"{grafana_url}/api/datasources/uid/{datasource['uid']}",
                         headers=headers, json=datasource, timeout=GRAFANA_TIMEOUT)
        print(f"FOUND Datasource")
        return datasource.get("uid")
    # 2. If not found, create it
    print(f"Creating Datasource")
    payload = {
        "name": f"ds_{index_name}",
        "type": "elasticsearch",
        "url": ELASTICSEARCH_URL,
        "access": "proxy",
        "database": "",
        "jsonData": {
            "esVersion": 8,
            "timeField": "@timestamp",
            "index": index_name,
            "maxConcurrentShardRequests": 5
        }
    }
    resp = requests.post(f"{grafana_url}/api/datasources", headers=headers, json=payload,
                         timeout=GRAFANA_TIMEOUT)
    uid = resp.json().get("datasource", {}).get("uid") if resp.ok else None
    if not uid:
        # e.g. 401: GRAFANA_TOKEN not valid for this Grafana instance
        raise RuntimeError(f"Grafana at {grafana_url} could not create datasource ds_{index_name}: "
                           f"{resp.status_code} {resp.text[:200]}")
    return uid


def create_security_analysis_dashboard_config(dpi_results_uid, suricata_eve_uid, suricata_fast_uid, argus_flows_uid, correlation_uid, 
                                                suricata_eve_filtered_uid, suricata_fast_filtered_uid, argus_flows_filtered_uid):
    """
    Create a comprehensive security analysis dashboard with tables and forms
    Returns the dashboard JSON configuration
    """
    # Load the dashboard template from JSON file - correct path in container
    dashboard_file_path = "/app/grafana/provisioning/dashboards-json/security_analysis_dashboard.json"
    
    try:
        with open(dashboard_file_path, 'r') as f:
            dashboard_config = json.load(f)
    except FileNotFoundError:
        # Fallback: create a basic structure if file doesn't exist
        dashboard_config = {
            "dashboard": {
                "title": "Security Analysis Dashboard",
                "tags": ["security", "dpi", "suricata", "correlation"],
                "timezone": "browser",
                "panels": [],
                "time": {"from": "now-6h", "to": "now"},
                "timepicker": {"refresh_intervals": ["5s", "10s", "30s", "1m", "5m", "15m", "30m", "1h", "2h", "1d"]},
                "refresh": "30s",
                "version": 0,
                "uid": "security-analysis-dashboard",
                "schemaVersion": 37
            },
            "overwrite": True
        }
    
    # Replace datasource UIDs in the dashboard
    dashboard_str = json.dumps(dashboard_config)
    dashboard_str = dashboard_str.replace("DPI_RESULTS_UID", dpi_results_uid)
    dashboard_str = dashboard_str.replace("SURICATA_EVE_UID", suricata_eve_uid)
    dashboard_str = dashboard_str.replace("SURICATA_FAST_UID", suricata_fast_uid)
    dashboard_str = dashboard_str.replace("ARGUS_FLOWS_UID", argus_flows_uid)
    dashboard_str = dashboard_str.replace("CORRELATION_UID", correlation_uid)
    dashboard_str = dashboard_str.replace("SURICATA_EVE_FILTERED_UID", suricata_eve_filtered_uid)
    dashboard_str = dashboard_str.replace("SURICATA_FAST_FILTERED_UID", suricata_fast_filtered_uid)
    dashboard_str = dashboard_str.replace("ARGUS_FLOWS_FILTERED_UID", argus_flows_filtered_uid)
    
    return json.loads(dashboard_str)
