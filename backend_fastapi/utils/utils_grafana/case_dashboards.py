"""
The per-case Grafana dashboard, and the Grafana data source it reads through.

Every new case gets a dashboard named after the case (uid = case name). Its panels
read the case's files through the read-only /grafana/view endpoints
(routers_grafana.py, case_view.py), using the Infinity data source plugin, so
nothing is stored in Elasticsearch for them.

create_case starts start_case_dashboard_thread and does not wait for it: a slow or
unreachable Grafana never blocks or fails a case. The thread records the result
(dashboard uid and url, or the error) in case_info.json's "grafana" section.
"""

import logging
import os
import threading

import requests

from utils.utils_general.case_management import update_case_info

log = logging.getLogger(__name__)

GRAFANA_URL = os.getenv("GRAFANA_URL") or "http://grafana:3000"
GRAFANA_TIMEOUT = 10  # seconds, for every Grafana HTTP call
# The backend as Grafana's server reaches it (Infinity queries are made by Grafana).
FA_API_URL = (os.getenv("FA_API_URL") or "http://fastapi:8000").rstrip("/")
# The backend as the analyst's browser reaches it (the STIX graph is loaded by the browser).
FA_PUBLIC_URL = (os.getenv("FA_PUBLIC_URL") or "https://localhost/fastapi").rstrip("/")

INFINITY_TYPE = "yesoreyeram-infinity-datasource"
API_DATASOURCE_NAME = "fa-api"
HOME_DASHBOARD_UID = "home-dashboard"


def grafana_headers() -> dict:
    return {"Authorization": f"Bearer {os.getenv('GRAFANA_TOKEN')}",
            "Content-Type": "application/json"}


def ensure_api_datasource() -> str:
    """UID of the Infinity data source the dashboards read the case API through (created if missing)."""
    resp = requests.get(f"{GRAFANA_URL}/api/datasources/name/{API_DATASOURCE_NAME}",
                        headers=grafana_headers(), timeout=GRAFANA_TIMEOUT)
    if resp.status_code == 200:
        return resp.json()["uid"]
    resp = requests.post(f"{GRAFANA_URL}/api/datasources", headers=grafana_headers(),
                         timeout=GRAFANA_TIMEOUT,
                         json={"name": API_DATASOURCE_NAME, "type": INFINITY_TYPE,
                               "access": "proxy", "jsonData": {}})
    uid = resp.json().get("datasource", {}).get("uid") if resp.ok else None
    if not uid:
        raise RuntimeError(f"Grafana could not create data source {API_DATASOURCE_NAME} "
                           f"({INFINITY_TYPE} plugin installed?): {resp.status_code} {resp.text[:200]}")
    return uid


# --------------------------------------------------------------------------- panels

def api_target(ds_uid: str, url: str) -> dict:
    """An Infinity query that reads one JSON array from the case API."""
    return {"refId": "A", "datasource": {"type": INFINITY_TYPE, "uid": ds_uid},
            "type": "json", "source": "url", "format": "table", "parser": "backend",
            "url": url, "url_options": {"method": "GET", "data": ""},
            "root_selector": "", "columns": [], "filters": []}


def table_panel(ds_uid: str, title: str, url: str, grid: tuple, description: str = "",
                overrides: list = None) -> dict:
    x, y, w, h = grid
    return {"type": "table", "title": title, "description": description,
            "datasource": {"type": INFINITY_TYPE, "uid": ds_uid},
            "gridPos": {"x": x, "y": y, "w": w, "h": h},
            "targets": [api_target(ds_uid, url)],
            "options": {"showHeader": True, "cellHeight": "sm", "footer": {"show": False}},
            "fieldConfig": {"defaults": {"custom": {"filterable": True}}, "overrides": overrides or []}}


def _color_cells(field: str, color: str = "blue") -> dict:
    return {"matcher": {"id": "byName", "options": field},
            "properties": [{"id": "color", "value": {"fixedColor": color, "mode": "fixed"}},
                           {"id": "custom.cellOptions", "value": {"type": "color-background"}}]}


def _state_colors(field: str) -> dict:
    colors = {"done": "green", "failed": "red", "running": "blue", "pending": "gray", "skipped": "orange",
              "valid": "green", "invalid": "red"}
    return {"matcher": {"id": "byName", "options": field},
            "properties": [{"id": "mappings", "value": [{"type": "value", "options": {
                state: {"color": color, "index": i} for i, (state, color) in enumerate(colors.items())}}]},
                {"id": "custom.cellOptions", "value": {"type": "color-background"}}]}


def _textbox(name: str, label: str) -> dict:
    return {"type": "textbox", "name": name, "label": label, "query": "",
            "current": {"text": "", "value": ""}, "hide": 0}


def _variables() -> list:
    """Optional filters (regex, empty = all) and the benign-filter switch."""
    return [
        {"type": "custom", "name": "benign_filter_enabled", "label": "Benign filter applied",
         "query": "no,yes", "current": {"text": "no", "value": "no"}, "hide": 0,
         "options": [{"text": "no", "value": "no", "selected": True},
                     {"text": "yes", "value": "yes", "selected": False}]},
        _textbox("dpi_attack_type", "DPI attack type"),
        _textbox("eve_dest_ip", "Eve dest IP"),
        _textbox("eve_event_type", "Eve event type"),
        _textbox("fast_log_level", "Fast level"),
        _textbox("argus_cause", "Argus cause"),
        _textbox("correlation_source_step_filter", "Correlation source step"),
        _textbox("correlation_target_step_filter", "Correlation target step"),
        _textbox("correlation_target_ports_filter", "Correlation target ports"),
    ]


def _stix_graph_panel(case_name: str, grid: tuple) -> dict:
    """The STIX Output graph (stixviewer, loaded by the browser), now fed the case's bundle."""
    x, y, w, h = grid
    bundle_url = f"{FA_PUBLIC_URL}/grafana/view/{case_name}/stix_bundle"
    content = f"""<script src="https://cdn.jsdelivr.net/npm/stixviewer@latest/dist/stixviewer.bundle.js"></script>
<script>
  if (window.stixview) {{ window.stixview.init(document.getElementById('my-stix-graph')); }}
</script>
<div style="background-color: #ffffff; width: 100%; height: 100%; position: absolute; top: 0; left: 0; z-index: 0;">
  <div style="position: relative; z-index: 1; padding: 10px; color: black;">
    <div id="my-stix-graph" data-stix-url="{bundle_url}" data-show-sidebar="true"
         data-graph-width="100%" data-graph-height="500px" data-enable-mouse-zoom="true"
         style="border: 1px solid #444;"></div>
    <p style="font-size: 11px;">If no graph appears, the viewer script could not load; the
    objects are listed in "STIX Objects". <a href="{bundle_url}" target="_blank">Open the bundle</a></p>
  </div>
</div>"""
    return {"type": "text", "title": "STIX Output", "gridPos": {"x": x, "y": y, "w": w, "h": h},
            "options": {"mode": "html", "content": content}}


def build_case_dashboard(case_name: str, origin: str, ds_uid: str) -> dict:
    """The dashboard JSON of one case."""
    base = f"{FA_API_URL}/grafana/view/{case_name}"
    enc = lambda var: f"${{{var}:percentencode}}"  # noqa: E731 - URL-encoded dashboard variable
    capped = "First 1,000 rows that match the filters (the files are too large to show whole)."
    suricata = lambda log, filters: (  # noqa: E731
        f"{base}/suricata?log={log}&filtered=${{benign_filter_enabled}}&limit=1000&{filters}")
    t = lambda *a, **k: table_panel(ds_uid, *a, **k)  # noqa: E731
    panels = [
        t("Case Overview", f"{base}/overview", (0, 0, 12, 4), overrides=[_state_colors("status")]),
        t("Pipeline Status", f"{base}/status", (12, 0, 12, 9), overrides=[_state_colors("state")]),
        t("Counts", f"{base}/counts", (0, 4, 12, 5),
          "Totals recorded by each stage in case_info.json (exact, not capped)."),
        t("DPI Results", f"{base}/dpi?attack_type={enc('dpi_attack_type')}", (0, 9, 24, 10),
          "DPI findings of the pipeline (the case's input dpi/ files until DPI has run).",
          overrides=[_color_cells("attack_type")]),
        t("Correlated Attack Traces", f"{base}/correlator", (0, 19, 24, 9),
          "Indicators from the correlator's STIX bundles, with their sighting counts."),
        t("Suricata Argus Flows", suricata("argus", f"cause={enc('argus_cause')}"), (0, 28, 8, 10), capped),
        t("Suricata Fast", suricata("fast", f"log_level={enc('fast_log_level')}"), (8, 28, 8, 10), capped),
        t("Suricata Eve", suricata("eve", f"dest_ip={enc('eve_dest_ip')}&event_type={enc('eve_event_type')}"),
          (16, 28, 8, 10), capped),
        t("Correlator Results",
          f"{base}/correlation_table?source_step={enc('correlation_source_step_filter')}"
          f"&target_step={enc('correlation_target_step_filter')}"
          f"&target_ports={enc('correlation_target_ports_filter')}", (0, 38, 24, 10),
          "Transition table from the case's correlation/*.csv input. The pipeline's correlator "
          "output is in 'Correlated Attack Traces'.", overrides=[_color_cells("Probability")]),
        t("Correlation Analysis Summary", f"{base}/correlation_summary", (0, 48, 24, 4)),
        t("SCO Indicators", f"{base}/sco", (0, 52, 12, 8)),
        t("Sigma Rules", f"{base}/rules", (12, 52, 12, 8),
          "Valid rules (output/rules) and the invalid ones SigmaGen kept (output/rules_invalid).",
          overrides=[_state_colors("validity")]),
        t("STIX Objects", f"{base}/stix", (0, 60, 12, 16),
          "Objects of the case's input STIX bundles and of the CTI bundle sent to OpenCTI."),
        _stix_graph_panel(case_name, (12, 60, 12, 16)),
        t("Web Log Events", f"{base}/weblog?limit=1000", (0, 76, 24, 8), capped),
        t("Debug: Case Files", f"{base}/files", (0, 84, 24, 8),
          "Every file case_info.json lists, and whether it exists."),
    ]
    return {
        "dashboard": {
            "uid": case_name, "title": case_name, "tags": ["forensic-case", origin or "case"],
            "timezone": "browser", "editable": True, "schemaVersion": 37, "refresh": "1m",
            "time": {"from": "now-5y", "to": "now"},
            "links": [{"title": "Home", "type": "link", "url": f"/d/{HOME_DASHBOARD_UID}", "icon": "dashboard"}],
            "templating": {"list": _variables()},
            "panels": panels,
        },
        "overwrite": True,
    }


# --------------------------------------------------------------------------- creation

def create_case_dashboard(case_name: str, origin: str = None) -> dict:
    """Create (or replace) the case's dashboard. Returns the case_info "grafana" fields; raises on failure."""
    ds_uid = ensure_api_datasource()
    resp = requests.post(f"{GRAFANA_URL}/api/dashboards/db", headers=grafana_headers(),
                         timeout=GRAFANA_TIMEOUT, json=build_case_dashboard(case_name, origin, ds_uid))
    if not resp.ok:
        raise RuntimeError(f"Grafana could not create the dashboard: {resp.status_code} {resp.text[:200]}")
    uid = resp.json().get("uid") or case_name
    # A path, not GRAFANA_URL (the internal address): open it on whatever host serves Grafana.
    return {"dashboard_uid": uid, "url": f"/d/{uid}", "error": None,
            "datasource_uids": {"fa_api": ds_uid}}


def record_case_dashboard(case_name: str, origin: str = None) -> dict:
    """Create the dashboard and record the result in case_info.json. Never raises."""
    try:
        fields = create_case_dashboard(case_name, origin)
        log.info("[Grafana] Dashboard for %s created: %s", case_name, fields["url"])
    except Exception as e:  # Grafana problems must never reach the case
        log.warning("[Grafana] Dashboard for %s not created: %s", case_name, e)
        fields = {"error": str(e)[:300]}

    def _set(case_data):
        case_data["grafana"] = {**(case_data.get("grafana") or {}), **fields}

    try:
        update_case_info(case_name, _set)
    except Exception:
        log.exception("[Grafana] Could not record the dashboard of %s", case_name)
    return fields


def start_case_dashboard_thread(case_name: str, origin: str = None) -> threading.Thread:
    """Create the case dashboard in the background; the caller does not wait."""
    thread = threading.Thread(target=record_case_dashboard, args=(case_name, origin),
                              name=f"grafana-dashboard-{case_name}", daemon=True)
    thread.start()
    return thread
