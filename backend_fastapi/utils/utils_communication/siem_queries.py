import logging

from utils.utils_communication.siem_calls import run_query, _extract_rows

logger = logging.getLogger(__name__)

SIEM_DATA_FOLDER = "siem"

# SIEM queries run for every case, keyed by name. The name is also the result
# file name: rows of query "<name>" are saved to {case_dir}/siem/<name>.json.
# To add a query, add a new entry here.
SIEM_QUERIES = {
    "frigate": (
        "FROM it6_k8s "
        "| WHERE container = 'frigate' "
        "| SORT _time DESC "
        "| SELECT _time, pod_name, _raw"
    ),
}


def _run_siem_query(name: str, query: str, start: str, end: str):
    """Run one SIEM query and return its rows; raises if the query failed."""
    data, meta = run_query(query, start=start, end=end)
    if meta.get("status") != 200:
        raise RuntimeError(f"SIEM query '{name}' failed (status {meta.get('status')})")
    return _extract_rows(data)
