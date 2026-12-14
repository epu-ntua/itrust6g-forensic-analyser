import os
from dotenv import load_dotenv
from fastapi import FastAPI, Request, Query, Body, APIRouter
import requests
from datetime import datetime
from typing import Optional

from fastapi import HTTPException

from utils.utils_grafana.grafana_dashboards import get_or_create_datasource, create_security_analysis_dashboard_config
from utils.utils_grafana import case_view
from utils.utils_grafana.case_dashboards import (
    FA_API_URL, GRAFANA_TIMEOUT, GRAFANA_URL, ensure_api_datasource, record_case_dashboard, table_panel,
)
from utils.elastic_client import es, ES_HOST

load_dotenv()

router = APIRouter(
    prefix="/grafana",
)

# Home dashboard panels that are no longer shown (see create_home_dashboard).
LEGACY_HOME_PANELS = ("Create Basic Raw Data Dashboard", "Create Security Analysis Dashboard",
                      "Trigger Case")


### CASE VIEWS (read-only; the per-case and home dashboards read these through Infinity)
# They only read the case's files: nothing is written, and a case or file that does not
# exist yet gives []. See utils/utils_grafana/case_view.py.

def _view(case_name: str, fn, *args, **kwargs):
    if not case_view.case_dir(case_name):
        return []
    return case_view.uniform(fn(case_name, *args, **kwargs))


@router.get("/view/cases")
def view_cases():
    """Every case, newest first (home dashboard)."""
    return case_view.uniform(case_view.list_cases())


@router.get("/view/{case_name}/overview")
def view_overview(case_name: str):
    return _view(case_name, case_view.overview)


@router.get("/view/{case_name}/status")
def view_status(case_name: str):
    return _view(case_name, case_view.pipeline_status)


@router.get("/view/{case_name}/counts")
def view_counts(case_name: str):
    return _view(case_name, case_view.counts)


@router.get("/view/{case_name}/files")
def view_files(case_name: str):
    return _view(case_name, case_view.case_files)


@router.get("/view/{case_name}/dpi")
def view_dpi(case_name: str, attack_type: Optional[str] = None):
    return _view(case_name, case_view.dpi, attack_type)


@router.get("/view/{case_name}/suricata")
def view_suricata(case_name: str, log: str = Query("eve", pattern="^(eve|fast|argus)$"),
                  filtered: str = "no", limit: int = case_view.MAX_ROWS,
                  dest_ip: Optional[str] = None, event_type: Optional[str] = None,
                  log_level: Optional[str] = None, cause: Optional[str] = None):
    """First ``limit`` rows of the raw (filtered=no) or benign-filtered (filtered=yes) log."""
    filters = {"eve": {"dest_ip": dest_ip, "event_type": event_type},
               "fast": {"log_level": log_level}, "argus": {"Cause": cause}}[log]
    return _view(case_name, case_view.suricata, log, filtered.lower() == "yes", filters, limit)


@router.get("/view/{case_name}/correlation_table")
def view_correlation_table(case_name: str, source_step: Optional[str] = None,
                           target_step: Optional[str] = None, target_ports: Optional[str] = None):
    return _view(case_name, case_view.correlation_table,
                 {"Source_Step": source_step, "Target_Step": target_step, "Target_Ports": target_ports})


@router.get("/view/{case_name}/correlation_summary")
def view_correlation_summary(case_name: str):
    return _view(case_name, case_view.correlation_summary)


@router.get("/view/{case_name}/correlator")
def view_correlator(case_name: str):
    return _view(case_name, case_view.correlator)


@router.get("/view/{case_name}/sco")
def view_sco(case_name: str):
    return _view(case_name, case_view.sco)


@router.get("/view/{case_name}/rules")
def view_rules(case_name: str):
    return _view(case_name, case_view.rules)


@router.get("/view/{case_name}/stix")
def view_stix(case_name: str):
    return _view(case_name, case_view.stix)


@router.get("/view/{case_name}/stix_bundle")
def view_stix_bundle(case_name: str):
    """One STIX bundle of the case, for the STIX Output graph."""
    return case_view.stix_bundle(case_name)


@router.get("/view/{case_name}/weblog")
def view_weblog(case_name: str, limit: int = case_view.MAX_ROWS):
    return _view(case_name, case_view.weblog, limit)


@router.post("/create_case_dashboard/{case_name}")
def create_case_dashboard_endpoint(case_name: str):
    """
    (Re)create the dashboard of an existing case, e.g. one created before the case
    dashboards read the case files. Manual only: the pipeline never calls this. New
    cases get theirs from create_case.
    """
    info = case_view.case_info(case_name)
    if not info:
        raise HTTPException(status_code=404, detail=f"Case {case_name} not found")
    fields = record_case_dashboard(case_name, info.get("origin"))
    if fields.get("error"):
        raise HTTPException(status_code=502, detail=fields["error"])
    return fields

### CREATE HOME DASHBOARD
@router.post("/create_home_dashboard")
def create_home_dashboard():
    headers = {
        "Authorization": f"Bearer {os.getenv('GRAFANA_TOKEN')}",
        "Content-Type": "application/json"
    }

    # 1. Ensure a datasource exists for the grafana-dashboards index
    dashboards_ds_uid = get_or_create_datasource("grafana-dashboards", headers)

    # 1. Get all dashboards from the grafana-dashboards index
    try:
        dashboards_resp = es.search(
            index="grafana-dashboards",
            body={"size": 1000, "_source": ["dashboard_title", "dashboard_uid", "datasource_uids"]}
        )
        dashboards = [
            {
                "dashboard_title": hit["_source"].get("dashboard_title"),
                "dashboard_uid": hit["_source"].get("dashboard_uid"),
                "datasource_uids": hit["_source"].get("datasource_uids", [])
            }
            for hit in dashboards_resp["hits"]["hits"]
        ]
    except Exception:
        dashboards = []

    # 2. Get all indices in Elasticsearch
    indices_resp = requests.get(f"{ES_HOST}/_cat/indices?h=index",
                                auth=("elastic", "usnzQ+tDfHi=AFwtzQ11"), timeout=GRAFANA_TIMEOUT)
    all_indices = [line.strip() for line in indices_resp.text.splitlines() if line.strip() and not line.strip().startswith('.')]

    # 3. Filter JSON and CSV indices (customize as needed)
    json_indices = [idx for idx in all_indices if "json" in idx]
    csv_indices = [idx for idx in all_indices if "csv" in idx]

    # 4. Build dashboard panels
    panels = []

    # Cases table: one row per case folder (read from the files through the case API),
    # linking to the case's dashboard. Skipped if the Infinity plugin is not available.
    try:
        api_ds_uid = ensure_api_datasource()
        panels.append(table_panel(
            api_ds_uid, "Cases", f"{FA_API_URL}/grafana/view/cases", (0, 0, 24, 12),
            "Every case, newest first. Click a case name to open its dashboard.",
            overrides=[{"matcher": {"id": "byName", "options": "case_name"},
                        "properties": [{"id": "links", "value": [{
                            "title": "Open case dashboard",
                            "url": "/d/${__data.fields.dashboard_uid}"}]}]},
                       {"matcher": {"id": "byName", "options": "status"},
                        "properties": [{"id": "mappings", "value": [{"type": "value", "options": {
                            "done": {"color": "green", "index": 0}, "failed": {"color": "red", "index": 1},
                            "running": {"color": "blue", "index": 2}, "pending": {"color": "gray", "index": 3}}}]},
                            {"id": "custom.cellOptions", "value": {"type": "color-background"}}]}]))
    except Exception as e:
        print(f"Home dashboard: Cases panel skipped: {e}")

    # Table panel for dashboards
    panels.append({
        "type": "table",
        "title": "All Dashboards",
        "datasource": {"type": "elasticsearch", "uid": dashboards_ds_uid},
        "targets": [
            {
                "refId": "A",
                "datasource": {"type": "elasticsearch", "uid": dashboards_ds_uid},
                "metrics": [
                    {
                        "id": "1",
                        "settings": {"size": "500"},
                        "type": "raw_data"
                    }
                ],
                "query": "",
                "database": "grafana-dashboards",
                "timeField": "@timestamp"
            }
        ],
        "transformations": [
            {
                "id": "organize",
                "options": {
                    "excludeByName": {
                        "_id": True,
                        "_index": True,
                        "_type": True,
                        "highlight": True,
                        "sort": True
                    },
                    "indexByName": {
                        "dashboard_title": 0,
                        "dashboard_uid": 1,
                        "datasource_uids": 2,
                        "@timestamp": 3
                    }
                }
            }
        ],
        "fieldConfig": {
            "defaults": {},
            "overrides": [
                {
                    "matcher": {"id": "byName", "options": "dashboard_title"},
                    "properties": [
                        {
                            "id": "links",
                            "value": [
                                {
                                    "title": "Open Dashboard",
                                    "url": "/d/${__data.fields.dashboard_uid}",
                                    "targetBlank": True
                                }
                            ]
                        }
                    ]
                }
            ]
        },
        "columns": [
            {"text": "Dashboard Title", "field": "dashboard_title"},
            {"text": "Dashboard UID", "field": "dashboard_uid"},
            {"text": "Datasource UIDs", "field": "datasource_uids"}
        ],
        "gridPos": {"x": 0, "y": 12, "w": 24, "h": 10}
    })

    # Volkov Labs Form Panel for creating basic raw data dashboards
    panels.append({
        "type": "volkovlabs-form-panel",
        "title": "Create Basic Raw Data Dashboard",
        "datasource": {"type": "elasticsearch", "uid": dashboards_ds_uid},
        "gridPos": {"x": 0, "y": 10, "w": 24, "h": 5},
        "options": {
            "elements": [
                {
                    "id": "json_index",
                    "type": "select",
                    "title": "JSON Index",
                    "optionsSource": "Static",
                    "options": [{"label": idx, "value": idx} for idx in json_indices]
                },
                {
                    "id": "csv_index",
                    "type": "select",
                    "title": "CSV Index",
                    "optionsSource": "Static",
                    "options": [{"label": idx, "value": idx} for idx in csv_indices]
                }
            ],
            "submit": {
                "text": "Create Dashboard",
                "icon": "plus",
                "variant": "primary"
            },
            "update": {
                "url": "https://localhost/fastapi/create_dashboard_for_indices",
                "method": "POST",
                "payloadMode": "custom",
                "getPayload": "const payload = {}; context.panel.elements.forEach((element) => { if (element.value === null) { return; } payload[element.id] = element.value; }); return { index_name_1: payload.json_index, index_name_2: payload.csv_index };",
                "code": "if (context.panel.response) { context.grafana.notifySuccess(['Dashboard', 'Dashboard created!']); context.grafana.refresh(); } else { context.grafana.notifyError(['Dashboard', 'Error creating dashboard.']); }"
            }
        },
        "targets": [
            {
                "refId": "A",
                "datasource": {"type": "elasticsearch", "uid": dashboards_ds_uid},
                "metrics": [
                    {
                        "id": "1",
                        "settings": {"size": "500"},
                        "type": "raw_data"
                    }
                ],
                "query": "",
                "database": "grafana-dashboards",
                "timeField": "@timestamp"
            },
            {
                "refId": "B",
                "datasource": {"type": "elasticsearch", "uid": dashboards_ds_uid},
                "metrics": [
                    {
                        "id": "1",
                        "settings": {"size": "500"},
                        "type": "raw_data"
                    }
                ],
                "query": "",
                "database": "grafana-dashboards",
                "timeField": "@timestamp"
            }
        ]
    })

    # Volkov Labs Form Panel for creating Security Analysis Dashboard with datasource selection
    panels.append({
        "type": "volkovlabs-form-panel",
        "title": "Create Security Analysis Dashboard",
        "datasource": {"type": "elasticsearch", "uid": dashboards_ds_uid},
        "gridPos": {"x": 0, "y": 15, "w": 24, "h": 8},
        "options": {
            "elements": [
                {
                    "id": "dpi_index",
                    "type": "select",
                    "title": "DPI Data Index",
                    "optionsSource": "Static",
                    "options": [{"label": idx, "value": idx} for idx in all_indices]
                },
                {
                    "id": "suricata_eve_index",
                    "type": "select",
                    "title": "Suricata EVE Index",
                    "optionsSource": "Static",
                    "options": [{"label": idx, "value": idx} for idx in all_indices]
                },
                {
                    "id": "suricata_fast_index",
                    "type": "select",
                    "title": "Suricata FAST Index",
                    "optionsSource": "Static",
                    "options": [{"label": idx, "value": idx} for idx in all_indices]
                },
                {
                    "id": "suricata_argus_index",
                    "type": "select",
                    "title": "Suricata Argus (Capture) Index",
                    "optionsSource": "Static",
                    "options": [{"label": idx, "value": idx} for idx in all_indices]
                },
                {
                    "id": "correlator_index",
                    "type": "select",
                    "title": "Correlator Data Index",
                    "optionsSource": "Static",
                    "options": [{"label": idx, "value": idx} for idx in all_indices]
                }
            ],
            "submit": {
                "text": "Create Security Analysis Dashboard",
                "icon": "shield",
                "variant": "primary"
            },
            "update": {
                "url": "https://localhost/fastapi/grafana/create_security_analysis_dashboard_with_inputs",
                "method": "POST",
                "payloadMode": "custom",
                "getPayload": "const payload = {}; context.panel.elements.forEach((element) => { if (element.value === null) { return; } payload[element.id] = element.value; }); return payload;",
                "code": "const response = context.response || context.panel.response; if (response && response.status === 'success') { context.grafana.notifySuccess(['Security Dashboard', 'Dashboard created successfully!']); setTimeout(() => context.grafana.refresh(), 500); } else if (response && response.status === 'error') { context.grafana.notifyError(['Security Dashboard', response.message || 'Error creating dashboard.']); } else { context.grafana.notifySuccess(['Security Dashboard', 'Dashboard created!']); setTimeout(() => context.grafana.refresh(), 500); }"
            }
        },
        "targets": [
            {
                "refId": "A",
                "datasource": {"type": "elasticsearch", "uid": dashboards_ds_uid},
                "metrics": [
                    {
                        "id": "1",
                        "settings": {"size": "500"},
                        "type": "raw_data"
                    }
                ],
                "query": "",
                "database": "grafana-dashboards",
                "timeField": "@timestamp"
            }
        ]
    })

    # Simple HTML button panel to trigger case
    panels.append({
        "type": "text",
        "title": "Trigger Case",
        "gridPos": {"x": 0, "y": 23, "w": 24, "h": 4},
        "options": {
            "mode": "html",
            "content": """
                <div style="display: flex; flex-direction: row; justify-content: center; align-items: center; gap: 20px; height: 100%; padding: 20px; font-family: Arial, sans-serif;">
                    <button 
                        id="triggerBtn"
                        onclick="
                            const btn = document.getElementById('triggerBtn');
                            const status = document.getElementById('statusMsg');
                            btn.disabled = true;
                            btn.textContent = 'Triggering...';
                            btn.style.backgroundColor = '#999';
                            status.style.display = 'none';
                            
                            fetch('http://localhost:8000/func/trigger_case?source=manual')
                                .then(response => response.json())
                                .then(data => {
                                    btn.disabled = false;
                                    btn.textContent = '▶ Trigger Case';
                                    btn.style.backgroundColor = '#e02f44';
                                    status.innerHTML = '<strong>✓ Success:</strong> ' + data.message;
                                    status.style.backgroundColor = '#d4edda';
                                    status.style.color = '#155724';
                                    status.style.borderColor = '#c3e6cb';
                                    status.style.display = 'block';
                                    console.log('Response:', data);
                                })
                                .catch(error => {
                                    btn.disabled = false;
                                    btn.textContent = '▶ Trigger Case';
                                    btn.style.backgroundColor = '#e02f44';
                                    status.innerHTML = '<strong>✗ Error:</strong> ' + error.message;
                                    status.style.backgroundColor = '#f8d7da';
                                    status.style.color = '#721c24';
                                    status.style.borderColor = '#f5c6cb';
                                    status.style.display = 'block';
                                    console.error('Error:', error);
                                });
                        "
                        style="
                            padding: 10px 18px;
                            font-size: 12px;
                            font-weight: bold;
                            color: white;
                            background-color: #e02f44;
                            border: none;
                            border-radius: 4px;
                            cursor: pointer;
                            box-shadow: 0 2px 4px rgba(0,0,0,0.2);
                            flex-shrink: 0;
                        "
                        onmouseover="if(!this.disabled) this.style.backgroundColor='#c9252d'"
                        onmouseout="if(!this.disabled) this.style.backgroundColor='#e02f44'"
                    >
                        ▶ Trigger Case
                    </button>
                    <div id="statusMsg" style="
                        display: none;
                        padding: 10px 18px;
                        border-radius: 4px;
                        border: 1px solid;
                        font-size: 12px;
                        text-align: center;
                        flex-shrink: 0;
                    "></div>
                </div>
            """
        }
    })

    # UNUSED: the form panels and the Trigger Case button are built but not shown. The
    # dashboards are read-only now (cases are created by the API / RabbitMQ, each with its
    # own dashboard); kept so they can be shown again by emptying this list.
    panels = [p for p in panels if p.get("title") not in LEGACY_HOME_PANELS]

    # 5. Build the dashboard JSON
    dashboard = {
        "dashboard": {
            "id": None,
            "uid": "home-dashboard",
            "title": "Home Dashboard",
            "refresh": "10s",
            "time": {
                "from": "1970-01-01T00:00:00Z",
                "to": "now"
            },
            "panels": panels,
            "schemaVersion": 41,
            "version": 1
        },
        "overwrite": True
    }

    # 6. Create or update the dashboard in Grafana
    dash_resp = requests.post(f"{GRAFANA_URL}/api/dashboards/db", headers=headers, json=dashboard,
                              timeout=GRAFANA_TIMEOUT)
    return {
        "dashboard": dash_resp.json(),
        "json_indices": json_indices,
        "csv_indices": csv_indices,
        "dashboards": dashboards
    }


# UNUSED (old Elasticsearch data source set-up). Kept for reference; the case and home dashboards do not call it.
@router.post("/update-elastic-timefield")
def update_elastic_timefield():
    data_source_id = 1  # Your Elasticsearch data source ID
    headers = {
        "Authorization": f"Bearer {os.getenv('GRAFANA_TOKEN')}",
        "Content-Type": "application/json"
    }
    update_payload = {
        "name": "Elasticsearch",
        "type": "elasticsearch",
        "url": ES_HOST,
        "access": "proxy",
        "database": "",
        "jsonData": {
            "esVersion": 8,
            "timeField": "@timestamp",  # <-- Set to '@timestamp'
            "index": "",  # <-- Set to your index name
            "maxConcurrentShardRequests": 5,
            "interval": "Daily"
        }
    }
    response = requests.put(
        f"{os.getenv('GRAFANA_URL')}/api/datasources/{data_source_id}",
        headers=headers,
        json=update_payload
    )
    return response.json()


# UNUSED (old tcp-stream JSON/CSV dashboards (home form, no longer shown)). Kept for reference; the case and home dashboards do not call it.
@router.post("/create_dashboard_for_indices")
def create_dashboard_for_indices(
        index_name_1: str = Body(..., embed=True),
        index_name_2: str = Body(..., embed=True)
):
    headers = {
        "Authorization": f"Bearer {os.getenv('GRAFANA_TOKEN')}",
        "Content-Type": "application/json"
    }

    # Use helper to get or create data sources
    ds1_uid = get_or_create_datasource(index_name_1, headers)
    ds2_uid = get_or_create_datasource(index_name_2, headers)

    # Right before creating the dashboard panels, add this:
    print(f"DEBUG: index_name_1 = {index_name_1}")
    print(f"DEBUG: URL will be: http://localhost:8000/echo-streams-range?index={index_name_1}")

    # 3. Create dashboard with two panels
    dashboard = {
        "dashboard": {
            "id": None,
            "uid": None,
            "time": {
                "from": "1970-01-01T00:00:00Z",
                "to": "now"
            },
            "title": f"Raw Data Tables for {index_name_1} & {index_name_2}",
            "templating": {
                "list": [
                    {
                        "name": "from_stream_id",
                        "type": "textbox",
                        "current": {"value": "0", "text": "0"},  # Set to minimum value to show all
                        "hide": 2  # Keep visible for testing
                    },
                    {
                        "name": "to_stream_id",
                        "type": "textbox",
                        "current": {"value": "999999", "text": "999999"},  # Set to large value to show all
                        "hide": 2  # Keep visible for testing
                    },
                    {
                        "name": "filter_enabled",
                        "type": "custom",
                        "query": "true,false",
                        "current": {"value": "false", "text": "false"},
                        "options": [
                            {"text": "false", "value": "false", "selected": True},
                            {"text": "true", "value": "true", "selected": False}
                        ],
                        "hide": 2  # Keep visible for testing
                    },
                    # Add these new variables for CSV filtering:
                    {
                        "name": "from_relative_timestamp",
                        "type": "textbox",
                        "current": {"value": "0", "text": "0"},  # Set to minimum value to show all
                        "hide": 2
                    },
                    {
                        "name": "to_relative_timestamp",
                        "type": "textbox",
                        "current": {"value": "999999", "text": "999999"},  # Set to large value to show all
                        "hide": 2
                    },
                    {
                        "name": "csv_filter_enabled",
                        "type": "custom",
                        "query": "true,false",
                        "current": {"value": "false", "text": "false"},
                        "options": [
                            {"text": "false", "value": "false", "selected": True},
                            {"text": "true", "value": "true", "selected": False}
                        ],
                        "hide": 2
                    }
                ]
            },
            "panels": [
                {
                    "type": "table",
                    "title": f"Raw Records from {index_name_1}",
                    "datasource": {"type": "elasticsearch", "uid": ds1_uid},
                    "targets": [
                        {
                            "refId": "A",
                            "datasource": {"type": "elasticsearch", "uid": ds1_uid},
                            "metrics": [
                                {
                                    "id": "1",
                                    "settings": {"size": "500"},
                                    "type": "raw_data"
                                }
                            ],
                            "query": "",
                            "database": index_name_1,
                            "timeField": "@timestamp"
                        }
                    ],
                    "transformations": [
                        {
                            "id": "filterByValue",
                            "options": {
                                "filters": [
                                    {
                                        "fieldName": "stream_id",
                                        "config": {
                                            "id": "greaterOrEqual",
                                            "options": {
                                                "value": "${from_stream_id}"  # Use ${} format
                                            }
                                        }
                                    }
                                ],
                                "type": "include",
                                "match": "any"
                            },
                        },
                        {
                            "id": "filterByValue",
                            "options": {
                                "filters": [
                                    {
                                        "fieldName": "stream_id",
                                        "config": {
                                            "id": "lowerOrEqual",
                                            "options": {
                                                "value": "${to_stream_id}"  # Use ${} format
                                            }
                                        }
                                    }
                                ],
                                "type": "include",
                                "match": "any"
                            },
                        },
                        {
                            "id": "organize",
                            "options": {
                                "excludeByName": {
                                    "_id": True,
                                    "_index": True,
                                    "_type": True,
                                    "highlight": True,
                                    "sort": True
                                },
                                "indexByName": {
                                    "stream_id": 0,
                                    "evidence_summary": 1,
                                    "src_ip": 2,
                                    "dst_ip": 3,
                                    "src_port": 4,
                                    "dst_port": 5,
                                    "confidence": 6,
                                    "attack_type": 7,
                                    "ack_count": 8,
                                    "first_packet_time": 9,
                                    "incomplete_handshakes": 10,
                                    "ip_mac_mismatch": 11,
                                    "last_packet_time": 12,
                                    "max_bytes_in_flight": 13,
                                    "packet_count": 14,
                                    "possible_spoofing": 15,
                                    "syn_ack_count": 16,
                                    "syn_count": 17,
                                    "uniform_ttl": 18,
                                    "@timestamp": 19
                                }
                            }
                        }
                    ],
                    "fieldConfig": {
                        "defaults": {},
                        "overrides": [
                            {
                                "matcher": {"id": "byName", "options": "evidence_summary"},
                                "properties": [
                                    {
                                        "id": "color",
                                        "value": {
                                            "fixedColor": "red",
                                            "mode": "fixed"
                                        }
                                    },
                                    {
                                        "id": "custom.cellOptions",
                                        "value": {
                                            "type": "color-background"
                                        }
                                    }
                                ]
                            },
                            # {
                            #     "matcher": {"id": "byName", "options": "stream_id"},
                            #     "properties": [
                            #         {
                            #             "id": "color",
                            #             "value": {
                            #                 "fixedColor": "blue",
                            #                 "mode": "fixed"
                            #             }
                            #         },
                            #         {
                            #             "id": "custom.cellOptions",
                            #             "value": {
                            #                 "type": "color-background"
                            #             }
                            #         }
                            #     ]
                            # }
                        ]
                    },
                    "gridPos": {"x": 0, "y": 0, "w": 18, "h": 10}
                },
                # {
                #     "type": "volkovlabs-form-panel",
                #     "title": "Stream ID Selector",
                #     "description": "Please select the stream_id's you need",
                #     "datasource": {"type": "elasticsearch", "uid": ds1_uid},
                #     "gridPos": {"x": 18, "y": 0, "w": 6, "h": 5},
                #     "options": {
                #         "elements": [
                #             {
                #                 "id": "stream_ids",
                #                 "type": "multiselect",
                #                 "title": "stream_ids",
                #                 "optionsSource": "Query",
                #                 "queryOptions": {
                #                     "label": "stream_id",
                #                     "source": "A",
                #                     "value": "stream_id"
                #                 },
                #                 "section": "",
                #                 "tooltip": "",
                #                 "uid": "stream_ids_dropdown"
                #             }
                #         ],
                #         "submit": {
                #             "text": "Submit",
                #             "icon": "cloud-upload",
                #             "variant": "primary",
                #             "backgroundColor": "#FF4500",
                #             "foregroundColor": "white"
                #         },
                #         "update": {
                #             "url": "http://localhost:8000/echo-streams",
                #             "method": "POST",
                #             "payloadMode": "custom",
                #             "code": """
                #                 console.log("test print 1");
                #                 const ids = context.panel?.values?.stream_ids ?? [];
                #                 context.panel.request = { stream_ids: ids };
                #                 console.log("test print 2");
                #                 context.grafana.notifySuccess(['Success', 'Stream IDs sent successfully!']);
                #             """
                #         }
                #     },
                #     "targets": [
                #         {
                #             "refId": "A",
                #             "datasource": {"type": "elasticsearch", "uid": ds1_uid},
                #             "metrics": [
                #                 {
                #                     "id": "1",
                #                     "settings": {"size": "500"},
                #                     "type": "raw_data"
                #                 }
                #             ],
                #             "query": "",
                #             "database": index_name_1,
                #             "timeField": "@timestamp"
                #         }
                #     ]
                # },
                # Add this as another panel in your dashboard["dashboard"]["panels"] list
                # Replace the "Timestamp Range Selector" panel:

                {
                    "type": "volkovlabs-form-panel",
                    "title": "CSV Data Range Selector",
                    "description": "Select a range of relative timestamps from CSV data",
                    "datasource": {"type": "elasticsearch", "uid": ds2_uid},
                    "gridPos": {"x": 18, "y": 0, "w": 6, "h": 5},
                    "options": {
                        "elements": [
                            {
                                "id": "from_relative_timestamp",
                                "type": "select",
                                "title": "From relative_timestamp",
                                "optionsSource": "Query",
                                "queryOptions": {
                                    "label": "relative_timestamp",
                                    "source": "A",
                                    "value": "relative_timestamp"
                                },
                                "uid": "from_relative_timestamp_dropdown"
                            },
                            {
                                "id": "to_relative_timestamp",
                                "type": "select",
                                "title": "To relative_timestamp",
                                "optionsSource": "Query",
                                "queryOptions": {
                                    "label": "relative_timestamp",
                                    "source": "A",
                                    "value": "relative_timestamp"
                                },
                                "uid": "to_relative_timestamp_dropdown"
                            },
                            {
                                "id": "reset_csv_filter",
                                "type": "button",
                                "title": "Reset CSV Filter",
                                "variant": "secondary",
                                "backgroundColor": "#6c757d",
                                "foregroundColor": "white",
                                "buttonLabel": "Reset",
                                "customCode": "// Reset CSV dashboard variables to show all data\ncontext.grafana.locationService.partial({\n  'var-from_relative_timestamp': '0',\n  'var-to_relative_timestamp': '999999',\n  'var-csv_filter_enabled': 'false'\n});\n\n// Reset form elements to empty\ncontext.panel.elements.forEach((element) => {\n  if (element.id === 'from_relative_timestamp' || element.id === 'to_relative_timestamp') {\n    element.value = null;\n  }\n});\n\ncontext.grafana.notifySuccess(['Reset', 'CSV filter cleared! Showing all data.']);\ncontext.grafana.refresh();",
                                "icon": "backward",
                                "show": "bottom",
                                "size": "md"
                            }
                        ],
                        "submit": {
                            "text": "Submit Timestamps",
                            "icon": "clock",
                            "variant": "primary",
                            "backgroundColor": "#4CAF50",
                            "foregroundColor": "white"
                        },
                        "update": {
                            "url": f"http://localhost:8000/echo-timestamps-range?index={index_name_2}",
                            "method": "POST",
                            "payloadMode": "custom",
                            "getPayload": "const payload = {}; context.panel.elements.forEach((element) => { if (element.value === null) { return; } payload[element.id] = element.value; }); return payload;",
                            "code": """
                                if (context.panel.response) {
                                    console.log('Raw CSV response:', context.panel.response);

                                    if (context.panel.response.json) {
                                        context.panel.response.json().then(data => {
                                            console.log('Parsed CSV JSON data:', data);

                                            const timestamps = data.relative_timestamps || [];
                                            console.log('Relative timestamps:', timestamps);
                                            console.log('Timestamps length:', timestamps.length);

                                            // Get the first and last timestamps for the range
                                            const fromTimestamp = timestamps[0];
                                            const toTimestamp = timestamps[timestamps.length - 1];

                                            console.log('From timestamp:', fromTimestamp);
                                            console.log('To timestamp:', toTimestamp);

                                            context.grafana.locationService.partial({
                                                'var-from_relative_timestamp': fromTimestamp,
                                                'var-to_relative_timestamp': toTimestamp,
                                                'var-csv_filter_enabled': 'true'
                                            });

                                            context.grafana.notifySuccess(['Update', `CSV filter applied! Showing timestamps from ${fromTimestamp} to ${toTimestamp}`]);
                                            context.grafana.refresh();
                                        }).catch(error => {
                                            console.error('Error parsing CSV JSON:', error);
                                            context.grafana.notifyError(['Update', 'Error parsing CSV response']);
                                        });
                                    } else {
                                        console.error('No json() method available');
                                        context.grafana.notifyError(['Update', 'Invalid CSV response format']);
                                    }
                                } else {
                                    console.log('No CSV response received');
                                    context.grafana.notifyError(['Update', 'No CSV response received.']);
                                }
                            """
                        }
                    },
                    "targets": [
                        {
                            "refId": "A",
                            "datasource": {"type": "elasticsearch", "uid": ds2_uid},
                            "metrics": [
                                {
                                    "id": "1",
                                    "settings": {"size": "500"},
                                    "type": "raw_data"
                                }
                            ],
                            "query": "",
                            "database": index_name_2,
                            "timeField": "@timestamp"
                        }
                    ]
                },
                {
                    "type": "volkovlabs-form-panel",
                    "title": "JSON Data Range Selector",
                    "description": "Select a range of stream_id's (inclusive)",
                    "datasource": {"type": "elasticsearch", "uid": ds1_uid},
                    "gridPos": {"x": 18, "y": 5, "w": 6, "h": 5},  # Adjust y/w/h as needed
                    "options": {
                        "elements": [
                            {
                                "id": "from_stream_id",
                                "type": "select",
                                "title": "From stream_id",
                                "optionsSource": "Query",
                                "queryOptions": {
                                    "label": "stream_id",
                                    "source": "A",
                                    "value": "stream_id"
                                },
                                "uid": "from_stream_id_dropdown"
                            },
                            {
                                "id": "to_stream_id",
                                "type": "select",
                                "title": "To stream_id",
                                "optionsSource": "Query",
                                "queryOptions": {
                                    "label": "stream_id",
                                    "source": "A",
                                    "value": "stream_id"
                                },
                                "uid": "to_stream_id_dropdown"
                            },
                            {
                                "id": "reset_filter",
                                "type": "button",
                                "title": "Reset Filter",
                                "variant": "secondary",
                                "backgroundColor": "#6c757d",
                                "foregroundColor": "white",
                                "buttonLabel": "Reset",
                                "customCode": "// Reset dashboard variables to show all data\ncontext.grafana.locationService.partial({\n  'var-from_stream_id': '0',\n  'var-to_stream_id': '999999',\n  'var-filter_enabled': 'false'\n});\n\n// Reset form elements to empty\ncontext.panel.elements.forEach((element) => {\n  if (element.id === 'from_stream_id' || element.id === 'to_stream_id') {\n    element.value = null;\n  }\n});\n\n// Update the form display\n// context.panel.refresh();\n\ncontext.grafana.notifySuccess(['Reset', 'Filter cleared! Showing all data.']);\n context.grafana.refresh();",
                                "icon": "backward",
                                "show": "bottom",
                                "size": "md"
                            }
                        ],
                        "submit": {
                            "text": "Submit Range",
                            "icon": "cloud-upload",
                            "variant": "primary",
                            "backgroundColor": "#FF4500",
                            "foregroundColor": "white"
                        },
                        "update": {
                            "url": f"http://localhost:8000/echo-streams-range?index={index_name_1}",
                            # Add index as URL param
                            "method": "POST",
                            "payloadMode": "custom",
                            "getPayload": "const payload = {}; context.panel.elements.forEach((element) => { if (element.value === null) { return; } payload[element.id] = element.value; }); return payload;",
                            # In your JSON Data Range Selector form panel, update the "code" section:

                            "code": """
                                if (context.panel.response) {
                                    console.log('Raw response:', context.panel.response);

                                    // The response is a Response object, we need to extract the JSON
                                    if (context.panel.response.json) {
                                        // Use the json() method to parse the response
                                        context.panel.response.json().then(data => {
                                            console.log('Parsed JSON data:', data);

                                            const streamIds = data.stream_ids || [];
                                            console.log('Stream IDs:', streamIds);
                                            console.log('Stream IDs length:', streamIds.length);

                                            // Get the first and last stream IDs for the range
                                            const fromStreamId = streamIds[0];
                                            const toStreamId = streamIds[streamIds.length - 1];

                                            console.log('From stream ID:', fromStreamId);
                                            console.log('To stream ID:', toStreamId);

                                            context.grafana.locationService.partial({
                                                'var-from_stream_id': fromStreamId,
                                                'var-to_stream_id': toStreamId,
                                                'var-filter_enabled': 'true'
                                            });

                                            context.grafana.notifySuccess(['Update', `Filter applied! Showing stream IDs from ${fromStreamId} to ${toStreamId}`]);
                                            context.grafana.refresh();
                                        }).catch(error => {
                                            console.error('Error parsing JSON:', error);
                                            context.grafana.notifyError(['Update', 'Error parsing response']);
                                        });
                                    } else {
                                        console.error('No json() method available');
                                        context.grafana.notifyError(['Update', 'Invalid response format']);
                                    }
                                } else {
                                    console.log('No response received');
                                    context.grafana.notifyError(['Update', 'No response received.']);
                                }
                            """
                        }
                    },
                    "targets": [
                        {
                            "refId": "A",
                            "datasource": {"type": "elasticsearch", "uid": ds1_uid},
                            "metrics": [
                                {
                                    "id": "1",
                                    "settings": {"size": "500"},
                                    "type": "raw_data"
                                }
                            ],
                            "query": "",
                            "database": index_name_1,
                            "timeField": "@timestamp"
                        }
                    ]
                },
                {
                    "type": "table",
                    "title": f"Raw Records from {index_name_2}",
                    "datasource": {"type": "elasticsearch", "uid": ds2_uid},
                    "targets": [
                        {
                            "refId": "B",
                            "datasource": {"type": "elasticsearch", "uid": ds2_uid},
                            "metrics": [
                                {
                                    "id": "1",
                                    "settings": {"size": "500"},
                                    "type": "raw_data"
                                }
                            ],
                            "query": "",
                            "database": index_name_2,
                            "timeField": "@timestamp"
                        }
                    ],
                    "transformations": [
                        {
                            "id": "filterByValue",
                            "options": {
                                "filters": [
                                    {
                                        "fieldName": "relative_timestamp",
                                        "config": {
                                            "id": "greaterOrEqual",
                                            "options": {
                                                "value": "${from_relative_timestamp}"
                                            }
                                        }
                                    }
                                ],
                                "type": "include",
                                "match": "any"
                            }
                        },
                        {
                            "id": "filterByValue",
                            "options": {
                                "filters": [
                                    {
                                        "fieldName": "relative_timestamp",
                                        "config": {
                                            "id": "lowerOrEqual",
                                            "options": {
                                                "value": "${to_relative_timestamp}"
                                            }
                                        }
                                    }
                                ],
                                "type": "include",
                                "match": "any"
                            }
                        },
                        {
                            "id": "organize",
                            "options": {
                                "excludeByName": {
                                    "_id": True,
                                    "_index": True,
                                    "_type": True,
                                    "highlight": True,
                                    "sort": True
                                },
                                "indexByName": {
                                    "log": 0,
                                    "relative_timestamp": 1,
                                    "@timestamp": 2
                                }
                            }
                        }
                    ],
                    # "fieldConfig": {
                    #     "defaults": {},
                    #     "overrides": [
                    #         {
                    #             "matcher": {"id": "byName", "options": "relative_timestamp"},
                    #             "properties": [
                    #                 {
                    #                     "id": "color",
                    #                     "value": {
                    #                         "fixedColor": "green",
                    #                         "mode": "fixed"
                    #                     }
                    #                 },
                    #                 {
                    #                     "id": "custom.cellOptions",
                    #                     "value": {
                    #                         "type": "color-background"
                    #                     }
                    #                 }
                    #             ]
                    #         }
                    #     ]
                    # },
                    "gridPos": {"x": 0, "y": 10, "w": 24, "h": 10}
                }
            ],
            "schemaVersion": 41,
            "version": 1
        },
        "overwrite": True
    }

    dash_resp = requests.post(f"{os.getenv('GRAFANA_URL')}/api/dashboards/db", headers=headers, json=dashboard, timeout=GRAFANA_TIMEOUT)

    # Exctract dahsboard info to index in Elasticsearch
    dashboard_uid = dash_resp.json().get("uid") or dash_resp.json().get("dashboard", {}).get("uid")
    dashboard_title = dashboard["dashboard"]["title"]
    datasource_uids = []

    for panel in dashboard["dashboard"]["panels"]:
        ds = panel.get("datasource")
        if isinstance(ds, dict):
            ds_uid = ds.get("uid")
            if ds_uid:
                datasource_uids.append(ds_uid)

    # Index just this dashboard
    doc = {
        "dashboard_uid": dashboard_uid,
        "dashboard_title": dashboard_title,
        "datasource_uids": list(set(datasource_uids)),
        "@timestamp": datetime.utcnow().isoformat()
    }
    es.index(index="grafana-dashboards", id=dashboard_uid, document=doc)

    return {
        "datasource_1_uid": ds1_uid,
        "datasource_2_uid": ds2_uid,
        "dashboard": dash_resp.json()
    }


# UNUSED (old Security Analysis dashboard form). Kept for reference; the case and home dashboards do not call it.
@router.post("/echo-dpi-attack-type")
def echo_dpi_attack_type(selected_attack_type: str = Body(..., embed=True)):
    """
    Echo back the selected DPI attack type for volkovlabs form filtering
    """
    print(f"✅ SUCCESS: DPI Attack Type Filter Applied - Attack Type: {selected_attack_type}")
    return {
        "selected_attack_type": selected_attack_type,
        "status": "success"
    }


# UNUSED (old Security Analysis dashboard form). Kept for reference; the case and home dashboards do not call it.
@router.post("/echo-correlation-attack-type")
def echo_correlation_attack_type(selected_attack_type: str = Body(..., embed=True)):
    """
    Echo back the selected Correlation attack type for volkovlabs form filtering
    """
    print(f"✅ SUCCESS: Correlation Attack Type Filter Applied - Attack Type: {selected_attack_type}")
    return {
        "selected_attack_type": selected_attack_type,
        "status": "success"
    }


# @router.post("/apply-advanced-correlation-filters")
# def apply_advanced_correlation_filters(request: Request, data: dict = Body(...)):
#     """
#     Apply advanced filters to correlation data and return filtered results
#     """
#     print(f"✅ SUCCESS: Advanced Correlation Filters Applied")
#     print(f"📊 Filter Data: {data}")
    
#     # Build Elasticsearch query dynamically based on provided filters
#     must_clauses = []
    
#     # Text filters (substring matching)
#     if data.get("source_step"):
#         must_clauses.append({"wildcard": {"Source_Step.keyword": f"*{data['source_step']}*"}})
#         print(f"  🔹 Source Step: {data['source_step']}")
    
#     if data.get("target_ports"):
#         must_clauses.append({"wildcard": {"Target_Ports.keyword": f"*{data['target_ports']}*"}})
#         print(f"  🔹 Target Ports: {data['target_ports']}")
    
#     if data.get("target_step"):
#         must_clauses.append({"wildcard": {"Target_Step.keyword": f"*{data['target_step']}*"}})
#         print(f"  🔹 Target Step: {data['target_step']}")
    
#     if data.get("top_attackers"):
#         must_clauses.append({"wildcard": {"Top_Attackers.keyword": f"*{data['top_attackers']}*"}})
#         print(f"  🔹 Top Attackers: {data['top_attackers']}")
    
#     # Numeric range filters
#     if data.get("est_raw_packets") or data.get("est_raw_packets_max"):
#         range_filter = {"range": {"Est_Raw_Packets": {}}}
#         if data.get("est_raw_packets"):
#             range_filter["range"]["Est_Raw_Packets"]["gte"] = float(data["est_raw_packets"])
#         if data.get("est_raw_packets_max"):
#             range_filter["range"]["Est_Raw_Packets"]["lte"] = float(data["est_raw_packets_max"])
#         must_clauses.append(range_filter)
#         print(f"  🔹 Est Raw Packets: {data.get('est_raw_packets', 'N/A')} - {data.get('est_raw_packets_max', 'N/A')}")
    
#     if data.get("probability_min") or data.get("probability_max"):
#         range_filter = {"range": {"Probability": {}}}
#         if data.get("probability_min"):
#             range_filter["range"]["Probability"]["gte"] = float(data["probability_min"])
#         if data.get("probability_max"):
#             range_filter["range"]["Probability"]["lte"] = float(data["probability_max"])
#         must_clauses.append(range_filter)
#         print(f"  🔹 Probability: {data.get('probability_min', 'N/A')} - {data.get('probability_max', 'N/A')}")
    
#     if data.get("transition_count_min") or data.get("transition_count_max"):
#         range_filter = {"range": {"Transition_Count": {}}}
#         if data.get("transition_count_min"):
#             range_filter["range"]["Transition_Count"]["gte"] = int(data["transition_count_min"])
#         if data.get("transition_count_max"):
#             range_filter["range"]["Transition_Count"]["lte"] = int(data["transition_count_max"])
#         must_clauses.append(range_filter)
#         print(f"  🔹 Transition Count: {data.get('transition_count_min', 'N/A')} - {data.get('transition_count_max', 'N/A')}")
    
#     # Build query
#     if must_clauses:
#         query = {
#             "size": 500,
#             "query": {
#                 "bool": {
#                     "must": must_clauses
#                 }
#             }
#         }
#     else:
#         # No filters, return all
#         query = {"size": 500, "query": {"match_all": {}}}
    
#     # Query Elasticsearch
#     try:
#         response = es.search(index="correlation-data", body=query)
#         results = [hit["_source"] for hit in response["hits"]["hits"]]
#         print(f"  📈 Returned {len(results)} results")
        
#         # Write filtered results to temporary index
#         filtered_index = "correlation-data-filtered"
        
#         # Delete existing filtered index
#         if es.indices.exists(index=filtered_index):
#             es.indices.delete(index=filtered_index)
#             print(f"  🗑️  Deleted old filtered index")
        
#         # Index filtered results
#         if results:
#             from elasticsearch.helpers import bulk
#             actions = [
#                 {
#                     "_index": filtered_index,
#                     "_source": result
#                 }
#                 for result in results
#             ]
#             bulk(es, actions)
#             print(f"  💾 Wrote {len(results)} results to {filtered_index}")
        
#         # Create Grafana datasource for filtered index
#         headers = {"Authorization": f"Bearer {os.getenv('GRAFANA_TOKEN')}"}
#         filtered_ds_uid = get_or_create_datasource("correlation-data-filtered", headers)
#         print(f"  🔌 Grafana datasource created/updated: {filtered_ds_uid}")
        
#         return {
#             "status": "success",
#             "message": "Advanced filters applied",
#             "filters": data,
#             "results": results,
#             "total": len(results),
#             "datasource_uid": filtered_ds_uid
#         }
#     except Exception as e:
#         print(f"  ❌ Error querying Elasticsearch: {str(e)}")
#         import traceback
#         traceback.print_exc()
#         return {
#             "status": "error",
#             "message": f"Error querying data: {str(e)}",
#             "filters": data
#         }


# UNUSED (old tcp-stream / windows / tuna data sets). Kept for reference; the case and home dashboards do not call it.
@router.post("/create_multi_dataset_dashboard")
def create_multi_dataset_dashboard():
    headers = {
        "Authorization": f"Bearer {os.getenv('GRAFANA_TOKEN')}",
        "Content-Type": "application/json"
    }

    # Create datasources for all three indices
    tcp_json_uid = get_or_create_datasource("tcp-stream-analysis-json", headers)
    windows_log_uid = get_or_create_datasource("windows-event-log", headers)
    tuna_log_uid = get_or_create_datasource("tuna-tunneling-tool-log", headers)

    # Create dashboard with multiple variables for each filtering system
    dashboard = {
        "dashboard": {
            "id": None,
            "uid": None,
            "time": {
                "from": "1970-01-01T00:00:00Z",
                "to": "now"
            },
            "title": "Multi-Dataset Analysis Dashboard",
            "templating": {
                "list": [
                    # TCP Stream Analysis JSON filtering variables
                    {
                        "name": "tcp_from_stream_id",
                        "type": "textbox",
                        "current": {"value": "0", "text": "0"},
                        "hide": 2
                    },
                    {
                        "name": "tcp_to_stream_id",
                        "type": "textbox",
                        "current": {"value": "999999", "text": "999999"},
                        "hide": 2
                    },
                    {
                        "name": "tcp_filter_enabled",
                        "type": "custom",
                        "query": "true,false",
                        "current": {"value": "false", "text": "false"},
                        "options": [
                            {"text": "false", "value": "false", "selected": True},
                            {"text": "true", "value": "true", "selected": False}
                        ],
                        "hide": 2
                    },
                    # Windows Event Log filtering variables (by TimeCreated)
                    {
                        "name": "windows_from_time",
                        "type": "textbox",
                        "current": {"value": "0", "text": "0"},  # Pure integer instead of /Date(0)/
                        "hide": 2  # Keep visible for testing
                    },
                    {
                        "name": "windows_to_time",
                        "type": "textbox",
                        "current": {"value": "9999999999999", "text": "9999999999999"},
                        # Pure integer instead of /Date(xxx)/
                        "hide": 2  # Keep visible for testing
                    },
                    {
                        "name": "windows_selected_ids",  # NEW: Add Id filtering variable
                        "type": "textbox",
                        "current": {"value": "", "text": ""},  # Empty means show all
                        "hide": 2
                    },
                    {
                        "name": "windows_filter_enabled",
                        "type": "custom",
                        "query": "true,false",
                        "current": {"value": "false", "text": "false"},
                        "options": [
                            {"text": "false", "value": "false", "selected": True},
                            {"text": "true", "value": "true", "selected": False}
                        ],
                        "hide": 2
                    },
                    # Tuna Tunneling Tool filtering variables (by time-taken)
                    # In your create_multi_dataset_dashboard function, update the Tuna variables:

                    {
                        "name": "tuna_from_datetime",
                        "type": "textbox",  # Change back to textbox
                        "current": {"value": "-7200000", "text": "-7200000"},
                        "hide": 2  # Keep visible for testing
                    },
                    {
                        "name": "tuna_to_datetime",
                        "type": "textbox",  # Change back to textbox
                        "current": {"value": "1893448800000", "text": "1893448800000"},
                        "hide": 2  # Keep visible for testing
                    },
                    {
                        "name": "tuna_filter_enabled",
                        "type": "custom",
                        "query": "true,false",
                        "current": {"value": "false", "text": "false"},
                        "options": [
                            {"text": "false", "value": "false", "selected": True},
                            {"text": "true", "value": "true", "selected": False}
                        ],
                        "hide": 2
                    }
                ]
            },
            "panels": [
                # 1. TCP Stream Analysis JSON Table
                {
                    "type": "table",
                    "title": "TCP Stream Analysis (JSON)",
                    "datasource": {"type": "elasticsearch", "uid": tcp_json_uid},
                    "targets": [
                        {
                            "refId": "A",
                            "datasource": {"type": "elasticsearch", "uid": tcp_json_uid},
                            "metrics": [
                                {
                                    "id": "1",
                                    "settings": {"size": "500"},
                                    "type": "raw_data"
                                }
                            ],
                            "query": "",
                            "database": "tcp-stream-analysis-json",
                            "timeField": "@timestamp"
                        }
                    ],
                    "transformations": [
                        {
                            "id": "filterByValue",
                            "options": {
                                "filters": [
                                    {
                                        "fieldName": "stream_id",
                                        "config": {
                                            "id": "greaterOrEqual",
                                            "options": {
                                                "value": "${tcp_from_stream_id}"
                                            }
                                        }
                                    }
                                ],
                                "type": "include",
                                "match": "any"
                            }
                        },
                        {
                            "id": "filterByValue",
                            "options": {
                                "filters": [
                                    {
                                        "fieldName": "stream_id",
                                        "config": {
                                            "id": "lowerOrEqual",
                                            "options": {
                                                "value": "${tcp_to_stream_id}"
                                            }
                                        }
                                    }
                                ],
                                "type": "include",
                                "match": "any"
                            }
                        },
                        {
                            "id": "organize",
                            "options": {
                                "excludeByName": {
                                    "_id": True,
                                    "_index": True,
                                    "_type": True,
                                    "highlight": True,
                                    "sort": True
                                },
                                "indexByName": {
                                    "stream_id": 0,
                                    "evidence_summary": 1,
                                    "src_ip": 2,
                                    "dst_ip": 3,
                                    "src_port": 4,
                                    "dst_port": 5,
                                    "confidence": 6,
                                    "attack_type": 7,
                                    "@timestamp": 8
                                }
                            }
                        }
                    ],
                    "fieldConfig": {
                        "defaults": {},
                        "overrides": [
                            {
                                "matcher": {"id": "byName", "options": "stream_id"},
                                "properties": [
                                    {
                                        "id": "color",
                                        "value": {
                                            "fixedColor": "blue",
                                            "mode": "fixed"
                                        }
                                    },
                                    {
                                        "id": "custom.cellOptions",
                                        "value": {
                                            "type": "color-background"
                                        }
                                    }
                                ]
                            }
                        ]
                    },
                    "gridPos": {"x": 0, "y": 0, "w": 18, "h": 8}
                },
                # 1. TCP Stream ID Filter Form
                {
                    "type": "volkovlabs-form-panel",
                    "title": "TCP Stream ID Filter",
                    "description": "Filter TCP data by stream_id range",
                    "datasource": {"type": "elasticsearch", "uid": tcp_json_uid},
                    "gridPos": {"x": 18, "y": 0, "w": 6, "h": 8},
                    "options": {
                        "elements": [
                            {
                                "id": "from_stream_id",
                                "type": "select",
                                "title": "From stream_id",
                                "optionsSource": "Query",
                                "queryOptions": {
                                    "label": "stream_id",
                                    "source": "A",
                                    "value": "stream_id"
                                },
                                "uid": "tcp_from_stream_id_dropdown"
                            },
                            {
                                "id": "to_stream_id",
                                "type": "select",
                                "title": "To stream_id",
                                "optionsSource": "Query",
                                "queryOptions": {
                                    "label": "stream_id",
                                    "source": "A",
                                    "value": "stream_id"
                                },
                                "uid": "tcp_to_stream_id_dropdown"
                            },
                            {
                                "id": "reset_tcp_filter",
                                "type": "button",
                                "title": "Reset TCP Filter",
                                "variant": "secondary",
                                "backgroundColor": "#6c757d",
                                "foregroundColor": "white",
                                "buttonLabel": "Reset",
                                "customCode": "context.grafana.locationService.partial({'var-tcp_from_stream_id': '0','var-tcp_to_stream_id': '999999','var-tcp_filter_enabled': 'false'});context.panel.elements.forEach((element) => {if (element.id === 'from_stream_id' || element.id === 'to_stream_id') {element.value = null;}});context.grafana.notifySuccess(['Reset', 'TCP filter cleared!']);context.grafana.refresh();",
                                "icon": "backward",
                                "show": "bottom",
                                "size": "md"
                            }
                        ],
                        "submit": {
                            "text": "Apply TCP Filter",
                            "icon": "filter",
                            "variant": "primary",
                            "backgroundColor": "#007bff",
                            "foregroundColor": "white"
                        },
                        "update": {
                            "url": "http://localhost:8000/grafana/echo-streams-range?index=tcp-stream-analysis-json",
                            "method": "POST",
                            "payloadMode": "custom",
                            "getPayload": "const payload = {}; context.panel.elements.forEach((element) => { if (element.value === null) { return; } payload[element.id] = element.value; }); return payload;",
                            "code": """
                                if (context.panel.response) {
                                    if (context.panel.response.json) {
                                        context.panel.response.json().then(data => {
                                            const streamIds = data.stream_ids || [];
                                            const fromStreamId = streamIds[0];
                                            const toStreamId = streamIds[streamIds.length - 1];

                                            console.log('🔍 DEBUG: Setting TCP variables...');
                                            console.log('🔍 From stream_id:', fromStreamId);
                                            console.log('🔍 To stream_id:', toStreamId);

                                            context.grafana.locationService.partial({
                                                'var-tcp_from_stream_id': String(fromStreamId),
                                                'var-tcp_to_stream_id': String(toStreamId),
                                                'var-tcp_filter_enabled': 'true'
                                            });

                                            context.grafana.notifySuccess(['TCP Filter', `Applied! Showing stream IDs ${fromStreamId} to ${toStreamId}`]);
                                            
                                            setTimeout(() => {
                                                context.grafana.refresh();
                                            }, 100);
                                        });
                                    }
                                }
                            """
                        }
                    },
                    "targets": [
                        {
                            "refId": "A",
                            "datasource": {"type": "elasticsearch", "uid": tcp_json_uid},
                            "metrics": [{"id": "1", "settings": {"size": "500"}, "type": "raw_data"}],
                            "query": "",
                            "database": "tcp-stream-analysis-json",
                            "timeField": "@timestamp"
                        }
                    ]
                },
                # 2. Windows Event Log Table
                {
                    "type": "table",
                    "title": "Windows Event Logs",
                    "datasource": {"type": "elasticsearch", "uid": windows_log_uid},
                    "targets": [
                        {
                            "refId": "A",
                            "datasource": {"type": "elasticsearch", "uid": windows_log_uid},
                            "metrics": [
                                {
                                    "id": "1",
                                    "settings": {"size": "500"},
                                    "type": "raw_data"
                                }
                            ],
                            "query": "",
                            "database": "windows-event-log",
                            "timeField": "@timestamp"
                        }
                    ],
                    "transformations": [
                        {
                            "id": "convertFieldType",
                            "options": {
                                "conversions": [
                                    {
                                        "targetField": "TimeCreated_datetime",  # Use the new datetime field
                                        "destinationType": "time",
                                        "dateFormat": "YYYY-MM-DD HH:mm:ss"  # Same format as Tuna
                                    }
                                ]
                            }
                        },
                        {
                            "id": "filterByValue",
                            "options": {
                                "filters": [
                                    {
                                        "fieldName": "TimeCreated_datetime",  # Filter by the converted datetime
                                        "config": {
                                            "id": "greaterOrEqual",
                                            "options": {
                                                "value": "${windows_from_time}"
                                            }
                                        }
                                    }
                                ],
                                "type": "include",
                                "match": "any"
                            }
                        },
                        {
                            "id": "filterByValue",
                            "options": {
                                "filters": [
                                    {
                                        "fieldName": "TimeCreated_datetime",  # Filter by the converted datetime
                                        "config": {
                                            "id": "lowerOrEqual",
                                            "options": {
                                                "value": "${windows_to_time}"
                                            }
                                        }
                                    }
                                ],
                                "type": "include",
                                "match": "any"
                            }
                        },
                        # Temporarily disable Id filtering until we fix it
                        # {
                        #     "id": "filterByValue",  # Id filtering transformation
                        #     "options": {
                        #         "filters": [
                        #             {
                        #                 "fieldName": "Id",
                        #                 "config": {
                        #                     "id": "equal",
                        #                     "options": {
                        #                         "value": "${windows_selected_ids}"
                        #                     }
                        #                 }
                        #             }
                        #         ],
                        #         "type": "include",
                        #         "match": "any"
                        #     }
                        # },
                        {
                            "id": "organize",
                            "options": {
                                "excludeByName": {
                                    "_id": True,
                                    "_index": True,
                                    "_type": True,
                                    "highlight": True,
                                    "sort": True
                                },
                                "indexByName": {
                                    "TimeCreated": 0,
                                    "TimeCreated_datetime": 1,  # Show the new datetime field
                                    "Id": 2,
                                    "LogName": 3,
                                    "LevelDisplayName": 4,
                                    "Message": 5,
                                    "@timestamp": 6
                                }
                            }
                        }
                    ],
                    "fieldConfig": {
                        "defaults": {},
                        "overrides": [
                            {
                                "matcher": {"id": "byName", "options": "TimeCreated"},
                                "properties": [
                                    {
                                        "id": "color",
                                        "value": {
                                            "fixedColor": "green",
                                            "mode": "fixed"
                                        }
                                    },
                                    {
                                        "id": "custom.cellOptions",
                                        "value": {
                                            "type": "color-background"
                                        }
                                    }
                                ]
                            }
                        ]
                    },
                    "gridPos": {"x": 0, "y": 8, "w": 18, "h": 8}
                },
                # 2. Windows Time Filter Form
                {
                    "type": "volkovlabs-form-panel",
                    "title": "Windows Time Filter",
                    "description": "Filter Windows events by TimeCreated",
                    "datasource": {"type": "elasticsearch", "uid": windows_log_uid},
                    "gridPos": {"x": 18, "y": 8, "w": 6, "h": 8},
                    "options": {
                        "elements": [
                            {
                                "id": "from_time_created",
                                "type": "select",
                                "title": "From TimeCreated_datetime",  # Update title
                                "optionsSource": "Query",
                                "queryOptions": {
                                    "label": "TimeCreated_datetime",  # Query the new datetime field
                                    "source": "A",
                                    "value": "TimeCreated_datetime"  # Query the new datetime field
                                },
                                "uid": "windows_from_time_dropdown"
                            },
                            {
                                "id": "to_time_created",
                                "type": "select",
                                "title": "To TimeCreated_datetime",  # Update title
                                "optionsSource": "Query",
                                "queryOptions": {
                                    "label": "TimeCreated_datetime",  # Query the new datetime field
                                    "source": "A",
                                    "value": "TimeCreated_datetime"  # Query the new datetime field
                                },
                                "uid": "windows_to_time_dropdown"
                            },
                            {
                                "id": "selected_event_ids",  # NEW: Add Event ID multiselect
                                "type": "multiselect",
                                "title": "Event IDs",
                                "optionsSource": "Query",
                                "queryOptions": {
                                    "label": "Id",
                                    "source": "A",
                                    "value": "Id"
                                },
                                "uid": "windows_event_ids_dropdown"
                            },
                            {
                                "id": "reset_windows_filter",
                                "type": "button",
                                "title": "Reset Windows Filter",
                                "variant": "secondary",
                                "backgroundColor": "#6c757d",
                                "foregroundColor": "white",
                                "buttonLabel": "Reset",
                                "customCode": "context.grafana.locationService.partial({'var-windows_from_time': '0','var-windows_to_time': '9999999999999','var-windows_selected_ids': '','var-windows_filter_enabled': 'false'});context.panel.elements.forEach((element) => {if (element.id === 'from_time_created' || element.id === 'to_time_created' || element.id === 'selected_event_ids') {element.value = null;}});context.grafana.notifySuccess(['Reset', 'Windows filter cleared!']);context.grafana.refresh();",
                                "icon": "backward",
                                "show": "bottom",
                                "size": "md"
                            }
                        ],
                        "submit": {
                            "text": "Apply Windows Filter",
                            "icon": "filter",
                            "variant": "primary",
                            "backgroundColor": "#28a745",
                            "foregroundColor": "white"
                        },
                        "update": {
                            "url": "http://localhost:8000/grafana/echo-windows-time-range?index=windows-event-log",
                            "method": "POST",
                            "payloadMode": "custom",
                            "getPayload": "const payload = {}; context.panel.elements.forEach((element) => { if (element.value === null) { return; } payload[element.id] = element.value; }); return payload;",
                            # In your Windows form panel JavaScript code (around line 750), replace with:

                            # In your Windows form panel JavaScript code (around line 850):

                            "code": """
                                if (context.panel.response) {
                                    if (context.panel.response.json) {
                                        context.panel.response.json().then(data => {
                                            const times = data.time_created_values || [];
                                            const fromTime = times[0];
                                            const toTime = times[times.length - 1];

                                            console.log('🔍 DEBUG: Setting Windows variables...');
                                            console.log('🔍 From TimeCreated_datetime:', fromTime);
                                            console.log('🔍 To TimeCreated_datetime:', toTime);

                                            // Convert datetime strings to timestamps
                                            const fromTimestamp = new Date(fromTime).getTime();
                                            const toTimestamp = new Date(toTime).getTime();

                                            console.log('🔍 From timestamp:', fromTimestamp);
                                            console.log('🔍 To timestamp:', toTimestamp);

                                            // Get selected Event IDs from the multiselect dropdown
                                            const selectedIds = context.panel?.values?.selected_event_ids || [];

                                            // For now, just handle single ID selection (first selected ID)
                                            const firstSelectedId = selectedIds.length > 0 ? selectedIds[0] : '';

                                            console.log('🔍 Selected Event IDs:', selectedIds);
                                            console.log('🔍 First selected ID:', firstSelectedId);

                                            context.grafana.locationService.partial({
                                                'var-windows_from_time': String(fromTimestamp),
                                                'var-windows_to_time': String(toTimestamp),
                                                'var-windows_selected_ids': String(firstSelectedId),  // Set as single ID
                                                'var-windows_filter_enabled': 'true'
                                            });

                                            const idsText = firstSelectedId ? ` for Event ID: ${firstSelectedId}` : '';
                                            context.grafana.notifySuccess(['Windows Filter', `Applied! Showing datetime ${fromTime} to ${toTime}${idsText}`]);

                                            setTimeout(() => {
                                                context.grafana.refresh();
                                            }, 100);
                                        });
                                    }
                                }
                            """
                        }
                    },
                    "targets": [
                        {
                            "refId": "A",
                            "datasource": {"type": "elasticsearch", "uid": windows_log_uid},
                            "metrics": [{"id": "1", "settings": {"size": "500"}, "type": "raw_data"}],
                            "query": "",
                            "database": "windows-event-log",
                            "timeField": "@timestamp"
                        }
                    ]
                },
                # 3. Tuna Tunneling Tool Table
                {
                    "type": "table",
                    "title": "Tuna Tunneling Tool Logs",
                    "datasource": {"type": "elasticsearch", "uid": tuna_log_uid},
                    "targets": [
                        {
                            "refId": "A",
                            "datasource": {"type": "elasticsearch", "uid": tuna_log_uid},
                            "metrics": [
                                {
                                    "id": "1",
                                    "settings": {"size": "500"},
                                    "type": "raw_data"
                                }
                            ],
                            "query": "",
                            "database": "tuna-tunneling-tool-log",
                            "timeField": "@timestamp"
                        }
                    ],
                    "transformations": [
                        {
                            "id": "convertFieldType",
                            "options": {
                                "conversions": [
                                    {
                                        "targetField": "datetime",
                                        "destinationType": "time",
                                        "dateFormat": "YYYY-MM-DD HH:mm:ss"  # Match your datetime format
                                    }
                                ]
                            }
                        },
                        {
                            "id": "filterByValue",
                            "options": {
                                "filters": [
                                    {
                                        "fieldName": "datetime",  # Now it's converted to timestamp
                                        "config": {
                                            "id": "greaterOrEqual",
                                            "options": {
                                                "value": "${tuna_from_datetime}"
                                            }
                                        }
                                    }
                                ],
                                "type": "include",
                                "match": "any"
                            }
                        },
                        {
                            "id": "filterByValue",
                            "options": {
                                "filters": [
                                    {
                                        "fieldName": "datetime",  # Now it's converted to timestamp
                                        "config": {
                                            "id": "lowerOrEqual",
                                            "options": {
                                                "value": "${tuna_to_datetime}"
                                            }
                                        }
                                    }
                                ],
                                "type": "include",
                                "match": "any"
                            }
                        },
                        {
                            "id": "organize",
                            "options": {
                                "excludeByName": {
                                    "_id": True,
                                    "_index": True,
                                    "_type": True,
                                    "highlight": True,
                                    "sort": True
                                },
                                "indexByName": {
                                    "datetime": 0,  # Change from @timestamp to datetime
                                    "time-taken": 1,
                                    "@timestamp": 2
                                }
                            }
                        }
                    ],
                    "fieldConfig": {
                        "defaults": {},
                        "overrides": [
                            {
                                "matcher": {"id": "byName", "options": "datetime"},
                                "properties": [
                                    {
                                        "id": "color",
                                        "value": {
                                            "fixedColor": "orange",
                                            "mode": "fixed"
                                        }
                                    },
                                    {
                                        "id": "custom.cellOptions",
                                        "value": {
                                            "type": "color-background"
                                        }
                                    }
                                ]
                            }
                        ]
                    },
                    "gridPos": {"x": 0, "y": 16, "w": 18, "h": 8}
                },
                # 3. Tuna Time-Taken Filter Form
                {
                    "type": "volkovlabs-form-panel",
                    "title": "Tuna Time-Taken Filter",
                    "description": "Filter Tuna logs by time-taken range",
                    "datasource": {"type": "elasticsearch", "uid": tuna_log_uid},
                    "gridPos": {"x": 18, "y": 16, "w": 6, "h": 8},
                    "options": {
                        "elements": [
                            {
                                "id": "from_datetime",
                                "type": "select",
                                "title": "From datetime",
                                "optionsSource": "Query",
                                "queryOptions": {
                                    "label": "datetime",
                                    "source": "A",
                                    "value": "datetime"
                                },
                                "uid": "tuna_from_datetime_dropdown"
                            },
                            {
                                "id": "to_datetime",
                                "type": "select",
                                "title": "To datetime",
                                "optionsSource": "Query",
                                "queryOptions": {
                                    "label": "datetime",
                                    "source": "A",
                                    "value": "datetime"
                                },
                                "uid": "tuna_to_datetime_dropdown"
                            },
                            {
                                "id": "anomaly_detection",  # NEW: Add Anomaly Detection dropdown
                                "type": "select",
                                "title": "Anomaly Detection",
                                "optionsSource": "Static",
                                "options": [
                                    {"label": "Disabled", "value": "disabled"},
                                    {"label": "Enabled", "value": "enabled"},
                                    {"label": "Auto-Detect", "value": "auto"},
                                    {"label": "Advanced", "value": "advanced"}
                                ],
                                "uid": "tuna_anomaly_detection_dropdown"
                            },
                            {
                                "id": "reset_tuna_filter",
                                "type": "button",
                                "title": "Reset Tuna Filter",
                                "variant": "secondary",
                                "backgroundColor": "#6c757d",
                                "foregroundColor": "white",
                                "buttonLabel": "Reset",
                                "customCode": "const minTimestamp = new Date('1970-01-01 00:00:00').getTime(); const maxTimestamp = new Date('2030-01-01 00:00:00').getTime(); context.grafana.locationService.partial({'var-tuna_from_datetime': String(minTimestamp),'var-tuna_to_datetime': String(maxTimestamp),'var-tuna_filter_enabled': 'false'});context.panel.elements.forEach((element) => {if (element.id === 'from_datetime' || element.id === 'to_datetime') {element.value = null;}});context.grafana.notifySuccess(['Reset', 'Tuna filter cleared!']);context.grafana.refresh();",
                                "icon": "backward",
                                "show": "bottom",
                                "size": "md"
                            }
                        ],
                        "submit": {
                            "text": "Apply Tuna Filter",
                            "icon": "filter",
                            "variant": "primary",
                            "backgroundColor": "#fd7e14",
                            "foregroundColor": "white"
                        },
                        "update": {
                            "url": "http://localhost:8000/grafana/echo-tuna-datetime-range?index=tuna-tunneling-tool-log",
                            "method": "POST",
                            "payloadMode": "custom",
                            "getPayload": "const payload = {}; context.panel.elements.forEach((element) => { if (element.value === null) { return; } payload[element.id] = element.value; }); return payload;",
                            "code": """
                                if (context.panel.response) {
                                    if (context.panel.response.json) {
                                        context.panel.response.json().then(data => {
                                            const datetimes = data.datetime_values || [];
                                            const fromDatetime = datetimes[0];
                                            const toDatetime = datetimes[datetimes.length - 1];

                                            console.log('🔍 DEBUG: Setting Tuna variables...');
                                            console.log('🔍 From datetime:', fromDatetime);
                                            console.log('🔍 To datetime:', toDatetime);

                                            // Get anomaly detection setting
                                            const anomalyDetection = context.panel?.values?.anomaly_detection || 'disabled';
                                            console.log('🔍 Anomaly Detection:', anomalyDetection);

                                            // Convert datetime strings to timestamps (milliseconds since epoch)
                                            const fromTimestamp = new Date(fromDatetime).getTime();
                                            const toTimestamp = new Date(toDatetime).getTime();

                                            console.log('🔍 From timestamp:', fromTimestamp);
                                            console.log('🔍 To timestamp:', toTimestamp);

                                            context.grafana.locationService.partial({
                                                'var-tuna_from_datetime': String(fromTimestamp),  // Use timestamp
                                                'var-tuna_to_datetime': String(toTimestamp),      // Use timestamp
                                                'var-tuna_filter_enabled': 'true'
                                            });

                                            const anomalyText = anomalyDetection !== 'disabled' ? ` [Anomaly Detection: ${anomalyDetection}]` : '';
                                            context.grafana.notifySuccess(['Tuna Filter', `Applied! Showing datetime ${fromDatetime} to ${toDatetime}${anomalyText}`]);

                                            setTimeout(() => {
                                                context.grafana.refresh();
                                            }, 100);
                                        });
                                    }
                                }
                            """
                        }
                    },
                    "targets": [
                        {
                            "refId": "A",
                            "datasource": {"type": "elasticsearch", "uid": tuna_log_uid},
                            "metrics": [{"id": "1", "settings": {"size": "500"}, "type": "raw_data"}],
                            "query": "",
                            "database": "tuna-tunneling-tool-log",
                            "timeField": "@timestamp"
                        }
                    ]
                }
            ],
            "schemaVersion": 41,
            "version": 1
        },
        "overwrite": True
    }

    # Create the dashboard in Grafana
    dash_resp = requests.post(f"{os.getenv('GRAFANA_URL')}/api/dashboards/db", headers=headers, json=dashboard, timeout=GRAFANA_TIMEOUT)

    # Extract dashboard info to index in Elasticsearch
    dashboard_uid = dash_resp.json().get("uid") or dash_resp.json().get("dashboard", {}).get("uid")
    dashboard_title = dashboard["dashboard"]["title"]
    datasource_uids = [tcp_json_uid, windows_log_uid, tuna_log_uid]

    # Index this dashboard
    doc = {
        "dashboard_uid": dashboard_uid,
        "dashboard_title": dashboard_title,
        "datasource_uids": datasource_uids,
        "@timestamp": datetime.utcnow().isoformat()
    }
    es.index(index="grafana-dashboards", id=dashboard_uid, document=doc)

    return {
        "tcp_json_uid": tcp_json_uid,
        "windows_log_uid": windows_log_uid,
        "tuna_log_uid": tuna_log_uid,
        "dashboard": dash_resp.json()
    }


# UNUSED (old multi-dataset dashboard form). Kept for reference; the case and home dashboards do not call it.
@router.post("/echo-windows-time-range")
async def echo_windows_time_range(request: Request, index: str = Query(default="windows-event-log")):
    raw_bytes = await request.body()
    print("RAW WINDOWS TIME BODY:", raw_bytes)
    try:
        payload = raw_bytes.decode("utf-8")
        import json
        data = json.loads(payload)
        from_time = data.get("from_time_created")
        to_time = data.get("to_time_created")
        selected_event_ids = data.get("selected_event_ids", [])

        print(f"Using Windows index: {index}")
        print(f"Selected Event IDs: {selected_event_ids}")

        # Get all unique TimeCreated_datetime values from Elasticsearch
        es_resp = es.search(
            index=index,
            body={
                "size": 0,
                "aggs": {
                    "all_times": {
                        "terms": {"field": "TimeCreated_datetime.keyword", "size": 10000, "order": {"_key": "asc"}}
                    },
                    "all_event_ids": {  # Fix: Try both approaches for Id field
                        "terms": {"field": "Id", "size": 10000, "order": {"_key": "asc"}}
                        # No .keyword since it's probably a number
                    }
                }
            }
        )

        all_times = [bucket["key"] for bucket in es_resp["aggregations"]["all_times"]["buckets"]]
        all_event_ids = [bucket["key"] for bucket in es_resp["aggregations"]["all_event_ids"]["buckets"]]

        print("ALL TIMES:", all_times)
        print("ALL EVENT IDS:", all_event_ids)  # This should now show [4720]
        print("ALL EVENT IDS TYPE:", type(all_event_ids[0]) if all_event_ids else "empty")

        # Find indices for from_time and to_time
        try:
            from_idx = all_times.index(from_time)
            to_idx = all_times.index(to_time)
        except ValueError:
            return {
                "error": "from_time or to_time not found in data",
                "all_times": all_times,
                "all_event_ids": all_event_ids
            }

        # Slice the list in the correct direction
        if from_idx <= to_idx:
            selected_times = all_times[from_idx:to_idx + 1]
        else:
            selected_times = all_times[to_idx:from_idx + 1][::-1]

        print("SELECTED WINDOWS TIMES:", selected_times)

        return {
            "time_created_values": selected_times,
            "all_event_ids": all_event_ids,
            "selected_event_ids": selected_event_ids,
            "index_used": index
        }
    except Exception as e:
        print("Windows time decode error:", e)
        return {"error": str(e)}


# UNUSED (old multi-dataset dashboard form). Kept for reference; the case and home dashboards do not call it.
@router.post("/echo-tuna-datetime-range")
async def echo_tuna_datetime_range(request: Request, index: str = Query(default="tuna-tunneling-tool-log")):
    raw_bytes = await request.body()
    print("RAW TUNA DATETIME BODY:", raw_bytes)
    try:
        payload = raw_bytes.decode("utf-8")
        import json
        data = json.loads(payload)
        from_datetime = data.get("from_datetime")
        to_datetime = data.get("to_datetime")
        print(f"Using Tuna index: {index}")

        # Get all unique datetime values from Elasticsearch using .keyword
        es_resp = es.search(
            index=index,
            body={
                "size": 0,
                "aggs": {
                    "all_datetimes": {
                        "terms": {"field": "datetime.keyword", "size": 10000, "order": {"_key": "asc"}}  # Add .keyword
                    }
                }
            }
        )
        all_datetimes = [bucket["key"] for bucket in es_resp["aggregations"]["all_datetimes"]["buckets"]]

        # Find indices for from_datetime and to_datetime
        try:
            from_idx = all_datetimes.index(from_datetime)
            to_idx = all_datetimes.index(to_datetime)
        except ValueError:
            return {"error": "from_datetime or to_datetime not found in data", "all_datetimes": all_datetimes}

        # Slice the list in the correct direction
        if from_idx <= to_idx:
            selected_datetimes = all_datetimes[from_idx:to_idx + 1]
        else:
            selected_datetimes = all_datetimes[to_idx:from_idx + 1][::-1]

        print("SELECTED TUNA DATETIMES:", selected_datetimes)
        return {"datetime_values": selected_datetimes, "index_used": index}
    except Exception as e:
        print("Tuna datetime decode error:", e)
        return {"error": str(e)}


@router.get("/inspect-index/{index_name}")
def inspect_index_fields(index_name: str):
    """Inspect the fields and sample data in an index"""
    try:
        # Get mapping to see field types
        mapping_resp = es.indices.get_mapping(index=index_name)

        # Get a sample document to see actual field names
        sample_resp = es.search(
            index=index_name,
            body={"size": 1},
            _source=True
        )

        sample_doc = None
        if sample_resp["hits"]["hits"]:
            sample_doc = sample_resp["hits"]["hits"][0]["_source"]

        return {
            "index": index_name,
            "mapping": mapping_resp,
            "sample_document": sample_doc,
            "field_names": list(sample_doc.keys()) if sample_doc else []
        }
    except Exception as e:
        return {"error": str(e)}


### UPLOAD ALL DATA TO ELASTIC AND CREATE THE INDICES
def index_grafana_dashboards_to_elastic(es_index="grafana-dashboards"):
    headers = {
        "Authorization": f"Bearer {os.getenv('GRAFANA_TOKEN')}",
        "Content-Type": "application/json"
    }
    # 1. Get all dashboards
    resp = requests.get(f"{os.getenv('GRAFANA_URL')}/api/search?type=dash-db", headers=headers)
    dashboards = resp.json()
    docs = []
    for dash in dashboards:
        uid = dash.get("uid")
        title = dash.get("title")
        # 2. Get dashboard JSON to extract datasource uids
        dash_resp = requests.get(f"{os.getenv('GRAFANA_URL')}/api/dashboards/uid/{uid}", headers=headers)
        dash_json = dash_resp.json().get("dashboard", {})
        datasource_uids = set()
        for panel in dash_json.get("panels", []):
            ds = panel.get("datasource")
            if isinstance(ds, dict):
                ds_uid = ds.get("uid")
                if ds_uid:
                    datasource_uids.add(ds_uid)
        doc = {
            "dashboard_uid": uid,
            "dashboard_title": title,
            "datasource_uids": list(datasource_uids),
            "@timestamp": datetime.utcnow().isoformat()
        }
        docs.append(doc)
        # 3. Index into Elasticsearch
        es.index(index=es_index, document=doc)
    return {"indexed_dashboards": docs}


# Example FastAPI endpoint to trigger this:
# UNUSED (old grafana-dashboards index). Kept for reference; the case and home dashboards do not call it.
@router.post("/index-grafana-dashboards")
def index_dashboards():
    result = index_grafana_dashboards_to_elastic()
    return result


### PRINT ALL DATA WE GET FROM THE GRAFANA RESPOSNE
# UNUSED (old tcp-stream data set). Kept for reference; the case and home dashboards do not call it.
@router.get("/send-logs")
def send_logs(min: int = Query(...), max: int = Query(...), limit: int = 1000):
    query = {
        "query": {
            "range": {
                "relative_timestamp": {
                    "gte": min,
                    "lte": max
                }
            }
        }
    }
    result = es.search(index="tcp-stream-analysis-csv", body=query, size=limit)
    print(f"Retrieved {len(result['hits']['hits'])} logs:")
    for doc in result['hits']['hits']:
        print(doc["_source"])

    count = len(result["hits"]["hits"])
    return {
        "status": "success",
        "message": f"{count} logs retrieved from relative_timestamp range {min}–{max}.",
        "records_returned": count,
        "timestamp_range": {"from": min, "to": max}
    }


# UNUSED (old tcp-stream dashboard form). Kept for reference; the case and home dashboards do not call it.
@router.post("/echo-streams")
async def echo_streams(request: Request):
    raw_bytes = await request.body()
    print("RAW BODY:", raw_bytes)
    try:
        payload = raw_bytes.decode("utf-8")
        print("DECODED BODY:", payload)
    except Exception as e:
        print("Decode error:", e)
        payload = str(raw_bytes)
    return {"raw": payload}


# UNUSED (old tcp-stream dashboard form). Kept for reference; the case and home dashboards do not call it.
@router.post("/echo-streams-range")
async def echo_streams_range(request: Request, index: str = Query(default="no-index-provided")):
    raw_bytes = await request.body()
    print("RAW BODY:", raw_bytes)
    try:
        payload = raw_bytes.decode("utf-8")
        import json
        data = json.loads(payload)
        from_id = data.get("from_stream_id")
        to_id = data.get("to_stream_id")
        print(f"Using index: {index}")  # This will be from URL parameter

        if not index:
            return {"error": "index_name is required"}

        # 1. Get all unique stream_ids from Elasticsearch
        es_resp = es.search(
            index=index,
            body={
                "size": 0,
                "aggs": {
                    "all_ids": {
                        "terms": {"field": "stream_id", "size": 10000, "order": {"_key": "asc"}}
                    }
                }
            }
        )
        all_ids = [bucket["key"] for bucket in es_resp["aggregations"]["all_ids"]["buckets"]]

        # 2. Find indices for from_id and to_id
        try:
            from_idx = all_ids.index(from_id)
            to_idx = all_ids.index(to_id)
        except ValueError:
            return {"error": "from_id or to_id not found in data", "all_ids": all_ids}

        # 3. Slice the list in the correct direction
        if from_idx <= to_idx:
            selected_ids = all_ids[from_idx:to_idx + 1]
        else:
            selected_ids = all_ids[to_idx:from_idx + 1][::-1]

        print("SELECTED IDS:", selected_ids)
        print("ALL IDS:", all_ids)
        return {"stream_ids": selected_ids, "index_used": index}
    except Exception as e:
        print("Decode error:", e)
        return {"error": str(e)}


# Add this endpoint after your echo-streams-range endpoint:

# UNUSED (old tcp-stream dashboard form). Kept for reference; the case and home dashboards do not call it.
@router.post("/echo-timestamps-range")
async def echo_timestamps_range(request: Request, index: str = Query(default="no-index-provided")):
    raw_bytes = await request.body()
    print("RAW TIMESTAMP BODY:", raw_bytes)
    try:
        payload = raw_bytes.decode("utf-8")
        import json
        data = json.loads(payload)
        from_timestamp = data.get("from_relative_timestamp")
        to_timestamp = data.get("to_relative_timestamp")
        print(f"Using CSV index: {index}")

        if not index:
            return {"error": "index_name is required"}

        # 1. Get all unique relative_timestamps from Elasticsearch
        es_resp = es.search(
            index=index,
            body={
                "size": 0,
                "aggs": {
                    "all_timestamps": {
                        "terms": {"field": "relative_timestamp", "size": 10000, "order": {"_key": "asc"}}
                    }
                }
            }
        )
        all_timestamps = [bucket["key"] for bucket in es_resp["aggregations"]["all_timestamps"]["buckets"]]

        # 2. Find indices for from_timestamp and to_timestamp
        try:
            from_idx = all_timestamps.index(from_timestamp)
            to_idx = all_timestamps.index(to_timestamp)
        except ValueError:
            return {"error": "from_timestamp or to_timestamp not found in data", "all_timestamps": all_timestamps}

        # 3. Slice the list in the correct direction
        if from_idx <= to_idx:
            selected_timestamps = all_timestamps[from_idx:to_idx + 1]
        else:
            selected_timestamps = all_timestamps[to_idx:from_idx + 1][::-1]

        print("SELECTED TIMESTAMPS:", selected_timestamps)
        print("ALL TIMESTAMPS:", all_timestamps)
        return {"relative_timestamps": selected_timestamps, "index_used": index}
    except Exception as e:
        print("Timestamp decode error:", e)
        return {"error": str(e)}


@router.post("/create_security_analysis_dashboard")
def create_security_analysis_dashboard():
    """
    Create a comprehensive security analysis dashboard with DPI results,
    Suricata logs, correlation analysis, and filtering forms.
    Uses hardcoded default datasource indices.
    """
    headers = {
        "Authorization": f"Bearer {os.getenv('GRAFANA_TOKEN')}",
        "Content-Type": "application/json"
    }

    # Get all indices from Elasticsearch and create datasources for them
    es_url = os.getenv('ELASTICSEARCH_URL', 'http://elasticsearch:9200')
    try:
        es_resp = requests.get(f"{es_url}/_cat/indices?format=json", timeout=GRAFANA_TIMEOUT)
        if es_resp.status_code == 200:
            indices = es_resp.json()
            for index_info in indices:
                index_name = index_info.get('index', '')
                # Skip system indices (starting with .)
                if not index_name.startswith('.'):
                    print(f"Creating datasource for index: {index_name}")
                    get_or_create_datasource(index_name, headers)
    except Exception as e:
        print(f"Error fetching indices from Elasticsearch: {e}")

    # Create datasources for the security analysis indices (using default hardcoded values)
    dpi_results_uid = get_or_create_datasource("dpi-data", headers)
    suricata_eve_uid = get_or_create_datasource("suricata-eve", headers)
    suricata_fast_uid = get_or_create_datasource("suricata-fast", headers)
    argus_flows_uid = get_or_create_datasource("suricata-capture-rudy-argus", headers)
    correlation_uid = get_or_create_datasource("correlation-data", headers)
    
    # Create filtered datasources for benign filter functionality
    suricata_eve_filtered_uid = get_or_create_datasource("suricata-eve-filtered", headers)
    suricata_fast_filtered_uid = get_or_create_datasource("suricata-fast-filtered", headers)
    argus_flows_filtered_uid = get_or_create_datasource("suricata-capture-rudy-argus-filtered", headers)

    # Create the dashboard using the separate function
    dashboard_json = create_security_analysis_dashboard_config(
        dpi_results_uid,
        suricata_eve_uid, 
        suricata_fast_uid,
        argus_flows_uid,
        correlation_uid,
        suricata_eve_filtered_uid,
        suricata_fast_filtered_uid,
        argus_flows_filtered_uid
    )
    
    grafana_url = os.getenv('GRAFANA_URL', "http://grafana:3000")
    
    # Create dashboard in Grafana
    dash_resp = requests.post(f"{grafana_url}/api/dashboards/db", headers=headers, json=dashboard_json, timeout=GRAFANA_TIMEOUT)
    
    if dash_resp.status_code == 200:
        dashboard_uid = dash_resp.json().get("uid")
        
        # Log dashboard creation in Elasticsearch
        doc = {
            "dashboard_title": "Security Analysis Dashboard",
            "dashboard_uid": dashboard_uid,
            "datasource_uids": [dpi_results_uid, suricata_eve_uid, suricata_fast_uid, argus_flows_uid, correlation_uid],
            "datasources": {
                "dpi_results": dpi_results_uid,
                "suricata_eve": suricata_eve_uid,
                "suricata_fast": suricata_fast_uid,
                "argus_flows": argus_flows_uid,
                "correlation": correlation_uid
            },
            "@timestamp": datetime.utcnow().isoformat()
        }
        es.index(index="grafana-dashboards", id=dashboard_uid, document=doc)

        return {
            "status": "success",
            "dashboard_uid": dashboard_uid,
            "datasources": {
                "dpi_results_uid": dpi_results_uid,
                "suricata_eve_uid": suricata_eve_uid,
                "suricata_fast_uid": suricata_fast_uid,
                "argus_flows_uid": argus_flows_uid,
                "correlation_uid": correlation_uid
            },
            "dashboard_url": f"{grafana_url}/d/{dashboard_uid}/security-analysis-dashboard"
        }
    else:
        return {
            "status": "error", 
            "message": f"Failed to create dashboard: {dash_resp.text}"
        }


# UNUSED (cases get their dashboard from create_case (case_dashboards.py)). Kept for reference; the case and home dashboards do not call it.
@router.post("/create_security_analysis_dashboard_with_inputs")
def create_security_analysis_dashboard_with_inputs(
    dpi_index: str = Body(..., embed=True),
    suricata_eve_index: str = Body(..., embed=True),
    suricata_fast_index: str = Body(..., embed=True),
    suricata_argus_index: str = Body(..., embed=True),
    correlator_index: str = Body(..., embed=True)
):
    """
    Create a comprehensive security analysis dashboard with user-selected datasources.
    Accepts index names for DPI, Suricata (EVE, FAST, Argus), and Correlator data.
    """
    headers = {
        "Authorization": f"Bearer {os.getenv('GRAFANA_TOKEN')}",
        "Content-Type": "application/json"
    }

    try:
        # Create datasources for the user-selected indices
        print(f"Creating datasources for: DPI={dpi_index}, EVE={suricata_eve_index}, FAST={suricata_fast_index}, Argus={suricata_argus_index}, Correlator={correlator_index}")
        
        dpi_results_uid = get_or_create_datasource(dpi_index, headers)
        suricata_eve_uid = get_or_create_datasource(suricata_eve_index, headers)
        suricata_fast_uid = get_or_create_datasource(suricata_fast_index, headers)
        argus_flows_uid = get_or_create_datasource(suricata_argus_index, headers)
        correlation_uid = get_or_create_datasource(correlator_index, headers)
        
        # Create filtered datasources for benign filter functionality
        suricata_eve_filtered_uid = get_or_create_datasource(f"{suricata_eve_index}-filtered", headers)
        suricata_fast_filtered_uid = get_or_create_datasource(f"{suricata_fast_index}-filtered", headers)
        argus_flows_filtered_uid = get_or_create_datasource(f"{suricata_argus_index}-filtered", headers)

        # Create the dashboard using the same function as the original endpoint
        dashboard_json = create_security_analysis_dashboard_config(
            dpi_results_uid,
            suricata_eve_uid, 
            suricata_fast_uid,
            argus_flows_uid,
            correlation_uid,
            suricata_eve_filtered_uid,
            suricata_fast_filtered_uid,
            argus_flows_filtered_uid
        )

        print(f"DPI Results UID: {dpi_results_uid}")
        print(f"Suricata EVE UID: {suricata_eve_uid}")
        print(f"Suricata FAST UID: {suricata_fast_uid}")
        print(f"Suricata Argus UID: {argus_flows_uid}")
        print(f"Correlation UID: {correlation_uid}")
        print(f"Eve filtered UID: {suricata_eve_filtered_uid}")
        print(f"Fast filtered  UID: {suricata_fast_filtered_uid}")
        print(f"Argus Flows UID: {argus_flows_filtered_uid}")

        # Make the dashboard unique by adding timestamp to UID and title
        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        unique_uid = f"security-analysis-{timestamp}"
        original_title = dashboard_json["dashboard"].get("title", "Security Analysis Dashboard")
        unique_title = f"{original_title} ({timestamp})"
        
        # Update the dashboard with unique UID and title
        dashboard_json["dashboard"]["uid"] = unique_uid
        dashboard_json["dashboard"]["title"] = unique_title
        dashboard_json["overwrite"] = False  # Don't overwrite existing dashboards
        
        grafana_url = os.getenv('GRAFANA_URL', "http://grafana:3000")
        
        # Create dashboard in Grafana
        dash_resp = requests.post(f"{grafana_url}/api/dashboards/db", headers=headers, json=dashboard_json, timeout=GRAFANA_TIMEOUT)
        
        if dash_resp.status_code == 200:
            dashboard_uid = dash_resp.json().get("uid")
            
            # Log dashboard creation in Elasticsearch
            doc = {
                "dashboard_title": unique_title,
                "dashboard_uid": dashboard_uid,
                "datasource_uids": [dpi_results_uid, suricata_eve_uid, suricata_fast_uid, argus_flows_uid, correlation_uid],
                "datasources": {
                    "dpi_results": dpi_results_uid,
                    "suricata_eve": suricata_eve_uid,
                    "suricata_fast": suricata_fast_uid,
                    "argus_flows": argus_flows_uid,
                    "correlation": correlation_uid
                },
                "source_indices": {
                    "dpi_index": dpi_index,
                    "suricata_eve_index": suricata_eve_index,
                    "suricata_fast_index": suricata_fast_index,
                    "suricata_argus_index": suricata_argus_index,
                    "correlator_index": correlator_index
                },
                "@timestamp": datetime.utcnow().isoformat()
            }
            es.index(index="grafana-dashboards", id=dashboard_uid, document=doc)

            return {
                "status": "success",
                "dashboard_uid": dashboard_uid,
                "datasources": {
                    "dpi_results_uid": dpi_results_uid,
                    "suricata_eve_uid": suricata_eve_uid,
                    "suricata_fast_uid": suricata_fast_uid,
                    "argus_flows_uid": argus_flows_uid,
                    "correlation_uid": correlation_uid
                },
                "source_indices": {
                    "dpi_index": dpi_index,
                    "suricata_eve_index": suricata_eve_index,
                    "suricata_fast_index": suricata_fast_index,
                    "suricata_argus_index": suricata_argus_index,
                    "correlator_index": correlator_index
                },
                "dashboard_url": f"{grafana_url}/d/{dashboard_uid}/security-analysis-dashboard"
            }
        else:
            return {
                "status": "error", 
                "message": f"Failed to create dashboard: {dash_resp.text}"
            }
    except Exception as e:
        import traceback
        return {
            "status": "error",
            "message": f"Error creating security analysis dashboard: {str(e)}",
            "traceback": traceback.format_exc()
        }


# UNUSED (old Security Analysis dashboard). Kept for reference; the case and home dashboards do not call it.
@router.post("/create_security_analysis_dashboard_manual")
def create_security_analysis_dashboard_manual():
    """
    Manual Function for the creation of the secuirty dashboard
    """
    headers = {
        "Authorization": f"Bearer {os.getenv('GRAFANA_TOKEN')}",
        "Content-Type": "application/json"
    }

    # Get all indices from Elasticsearch and create datasources for them
    es_url = os.getenv('ELASTICSEARCH_URL', 'http://elasticsearch:9200')
    try:
        es_resp = requests.get(f"{es_url}/_cat/indices?format=json", timeout=GRAFANA_TIMEOUT)
        if es_resp.status_code == 200:
            indices = es_resp.json()
            for index_info in indices:
                index_name = index_info.get('index', '')
                # Skip system indices (starting with .)
                if not index_name.startswith('.'):
                    print(f"Creating datasource for index: {index_name}")
                    get_or_create_datasource(index_name, headers)
    except Exception as e:
        print(f"Error fetching indices from Elasticsearch: {e}")

    # Create datasources for the security analysis indices (using default hardcoded values)
    dpi_results_uid = get_or_create_datasource("dpi-data", headers)
    suricata_eve_uid = get_or_create_datasource("suricata-eve", headers)
    suricata_fast_uid = get_or_create_datasource("suricata-fast", headers)
    argus_flows_uid = get_or_create_datasource("suricata-capture-rudy-argus", headers)
    correlation_uid = get_or_create_datasource("correlation-data", headers)

    # Create filtered datasources for benign filter functionality
    suricata_eve_filtered_uid = get_or_create_datasource("suricata-eve-filtered", headers)
    suricata_fast_filtered_uid = get_or_create_datasource("suricata-fast-filtered", headers)
    argus_flows_filtered_uid = get_or_create_datasource("suricata-capture-rudy-argus-filtered", headers)

    # Create the dashboard using the separate function
    dashboard_json = create_security_analysis_dashboard_config(
        dpi_results_uid,
        suricata_eve_uid,
        suricata_fast_uid,
        argus_flows_uid,
        correlation_uid,
        suricata_eve_filtered_uid,
        suricata_fast_filtered_uid,
        argus_flows_filtered_uid
    )

    grafana_url = os.getenv('GRAFANA_URL', "http://grafana:3000")

    # Create dashboard in Grafana
    dash_resp = requests.post(f"{grafana_url}/api/dashboards/db", headers=headers, json=dashboard_json, timeout=GRAFANA_TIMEOUT)

    if dash_resp.status_code == 200:
        dashboard_uid = dash_resp.json().get("uid")

        # Log dashboard creation in Elasticsearch
        doc = {
            "dashboard_title": "Security Analysis Dashboard",
            "dashboard_uid": dashboard_uid,
            "datasource_uids": [dpi_results_uid, suricata_eve_uid, suricata_fast_uid, argus_flows_uid, correlation_uid],
            "datasources": {
                "dpi_results": dpi_results_uid,
                "suricata_eve": suricata_eve_uid,
                "suricata_fast": suricata_fast_uid,
                "argus_flows": argus_flows_uid,
                "correlation": correlation_uid
            },
            "@timestamp": datetime.utcnow().isoformat()
        }
        es.index(index="grafana-dashboards", id=dashboard_uid, document=doc)

        return {
            "status": "success",
            "dashboard_uid": dashboard_uid,
            "datasources": {
                "dpi_results_uid": dpi_results_uid,
                "suricata_eve_uid": suricata_eve_uid,
                "suricata_fast_uid": suricata_fast_uid,
                "argus_flows_uid": argus_flows_uid,
                "correlation_uid": correlation_uid
            },
            "dashboard_url": f"{grafana_url}/d/{dashboard_uid}/security-analysis-dashboard"
        }
    else:
        return {
            "status": "error",
            "message": f"Failed to create dashboard: {dash_resp.text}"
        }


# UNUSED (old Security Analysis dashboard form; the pipeline runs the benign filter). Kept for reference; the case and home dashboards do not call it.
@router.post("/apply-benign-filter")
async def apply_benign_filter(apply_filter: str = Body(..., embed=True)):
    """
    Apply BERT model to filter benign traffic from Suricata data.
    When apply_filter='yes', processes all three Suricata indices and creates filtered versions.
    """
    import torch
    from pathlib import Path
    from utils.utils_general.attack_filter_pipeline import (
        load_model, predict_labels, build_eve_text, build_fast_text, build_argus_text
    )
    
    if apply_filter.lower() != "yes":
        return {
            "status": "success",
            "message": "Filter not applied",
            "filtered": False
        }
    
    try:
        # Load the BERT model
        model_dir = Path("DataOutputTesting/attack_filter_models/distilbert_attack_filter_prepared")
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        print(f"Loading model from {model_dir} on device {device}...")
        tokenizer, model = load_model(model_dir, device)
        
        # Process each index
        indices_to_process = [
            ("suricata-eve", "eve", build_eve_text),
            ("suricata-fast", "fast", build_fast_text),
            ("suricata-capture-rudy-argus", "argus", build_argus_text)
        ]
        
        results = {}
        
        for index_name, log_type, text_builder in indices_to_process:
            print(f"\nProcessing {index_name}...")
            
            # Fetch all data from the index
            response = es.search(
                index=index_name,
                body={"size": 10000, "query": {"match_all": {}}},
                scroll="2m"
            )
            
            all_docs = []
            scroll_id = response.get('_scroll_id')
            hits = response['hits']['hits']
            all_docs.extend(hits)
            
            # Continue scrolling if there are more results
            while len(hits) > 0:
                response = es.scroll(scroll_id=scroll_id, scroll="2m")
                scroll_id = response.get('_scroll_id')
                hits = response['hits']['hits']
                all_docs.extend(hits)
            
            if not all_docs:
                results[index_name] = {"total": 0, "kept": 0, "message": "No documents found"}
                continue
            
            # Build text representations
            texts = []
            doc_indices = []
            
            for idx, doc in enumerate(all_docs):
                source = doc['_source']
                try:
                    if log_type == "eve":
                        text = text_builder(source)
                    elif log_type == "fast":
                        # Fast logs stored as 'message' or raw text
                        raw_text = source.get('message', '') or source.get('raw', '') or str(source)
                        text = text_builder(raw_text)
                    elif log_type == "argus":
                        # Argus logs stored as fields
                        raw_text = str(source)
                        text = text_builder(raw_text)
                    
                    texts.append(text)
                    doc_indices.append(idx)
                except Exception as e:
                    print(f"Error building text for doc {idx}: {e}")
                    continue
            
            if not texts:
                results[index_name] = {"total": len(all_docs), "kept": 0, "message": "No valid texts"}
                continue
            
            # Classify with the model
            print(f"Classifying {len(texts)} documents...")
            predictions = predict_labels(texts, tokenizer, model, device)
            
            # Filter: keep only attack records (label=1)
            filtered_docs = []
            for idx, pred in zip(doc_indices, predictions):
                if pred == 1:  # Attack
                    filtered_docs.append(all_docs[idx])
            
            # Store filtered results in a new index
            filtered_index = f"{index_name}-filtered"
            
            # Delete existing filtered index if it exists
            if es.indices.exists(index=filtered_index):
                es.indices.delete(index=filtered_index)
            
            # Index filtered documents
            if filtered_docs:
                from elasticsearch.helpers import bulk
                
                actions = [
                    {
                        "_index": filtered_index,
                        "_source": doc['_source']
                    }
                    for doc in filtered_docs
                ]
                
                bulk(es, actions)
                print(f"Indexed {len(filtered_docs)} filtered documents to {filtered_index}")
            
            results[index_name] = {
                "total": len(all_docs),
                "kept": len(filtered_docs),
                "dropped": len(all_docs) - len(filtered_docs),
                "filtered_index": filtered_index
            }
        
        return {
            "status": "success",
            "message": "Benign filter applied successfully",
            "filtered": True,
            "results": results
        }
        
    except Exception as e:
        import traceback
        return {
            "status": "error",
            "message": f"Error applying filter: {str(e)}",
            "traceback": traceback.format_exc()
        }
