"""SCAR Collector (SIEM) index calls.

Standalone client for querying SIEM indexes:
- Authenticate (API key, or username/password login)
- List indexes and fetch an index schema
- Query an index (meta syntax or SQL), with async (HTTP 202) polling
- Fetch the latest in-memory records of an index
"""
import os
import time
import logging
import threading
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List, Optional, Tuple

import requests

logger = logging.getLogger(__name__)

SIEM_API_URL = os.getenv("SIEM_API_URL", "").rstrip("/")
SIEM_API_KEY = os.getenv("SIEM_API_KEY", "")
SIEM_USERNAME = os.getenv("SIEM_USERNAME", "")
SIEM_PASSWORD = os.getenv("SIEM_PASSWORD", "")

DEFAULT_TIMEOUT = int(os.getenv("SIEM_TIMEOUT", "30"))
SIEM_LOGIN_TIMEOUT = int(os.getenv("SIEM_LOGIN_TIMEOUT", "10"))

# Async-query polling: the Collector may answer HTTP 202 with a query_id and
# complete out of band. Poll immediately, then back off.
SIEM_POLL_INITIAL_INTERVAL = float(os.getenv("SIEM_POLL_INITIAL_INTERVAL", "0.25"))
SIEM_POLL_BACKOFF = float(os.getenv("SIEM_POLL_BACKOFF", "1.5"))
SIEM_POLL_MAX_INTERVAL = float(os.getenv("SIEM_POLL_MAX_INTERVAL", "10.0"))
SIEM_POLL_TIMEOUT_MULTIPLIER = int(os.getenv("SIEM_POLL_TIMEOUT_MULTIPLIER", "3"))

_session_lock = threading.Lock()
_shared_session: Optional[requests.Session] = None
_session_created_at: float = 0.0
_SESSION_TTL_S: float = 240.0  # reuse the authenticated session for 4 minutes


# ---------------------------------------------------------------------------
# Session / authentication
# ---------------------------------------------------------------------------

def _new_session() -> requests.Session:
    sess = requests.Session()
    sess.headers.update({
        "Accept": "application/json",
        "User-Agent": "forensic-analyser-siem-client/1.0",
    })
    if SIEM_API_KEY:
        sess.headers["Authorization"] = f"Bearer {SIEM_API_KEY}"
    return sess


def _login_if_needed(sess: requests.Session) -> None:
    if not SIEM_API_URL:
        raise RuntimeError("SIEM_API_URL not configured")
    if "Authorization" in sess.headers or not (SIEM_USERNAME and SIEM_PASSWORD):
        return
    login_url = f"{SIEM_API_URL}/login"
    logger.info("SIEM login attempt url=%s user=%s", login_url, SIEM_USERNAME)
    r = sess.post(login_url, json={"username": SIEM_USERNAME, "password": SIEM_PASSWORD},
                  timeout=SIEM_LOGIN_TIMEOUT)
    # The Collector returns 202 on a successful login; accept any 2xx.
    if not (200 <= r.status_code < 300):
        r = sess.post(login_url, data={"username": SIEM_USERNAME, "password": SIEM_PASSWORD},
                      timeout=SIEM_LOGIN_TIMEOUT)
    try:
        if r.headers.get("content-type", "").startswith("application/json"):
            body = r.json()
            if isinstance(body, dict):
                token = body.get("access_token") or body.get("token") or body.get("accessToken")
                if token:
                    sess.headers["Authorization"] = f"Bearer {token}"
    except Exception:
        pass
    if not (200 <= r.status_code < 300):
        logger.error("SIEM login failed status=%s", r.status_code)
        raise RuntimeError(f"SIEM login failed: status={r.status_code}")
    logger.info("SIEM login accepted status=%s", r.status_code)


def _get_session() -> requests.Session:
    """Return a cached, authenticated session, creating one if missing or expired."""
    global _shared_session, _session_created_at
    now = time.monotonic()
    with _session_lock:
        if _shared_session is not None and (now - _session_created_at) < _SESSION_TTL_S:
            return _shared_session
        sess = _new_session()
        _login_if_needed(sess)
        _shared_session = sess
        _session_created_at = now
        return sess


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def iso_window(hours: int = 24) -> Tuple[str, str]:
    """Return (start, end) ISO-8601 timestamps covering the last ``hours`` hours."""
    end_dt = datetime.now(timezone.utc)
    start_dt = end_dt - timedelta(hours=hours)
    return start_dt.isoformat(), end_dt.isoformat()


def _quote(value: Any) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _sql_in_list(values: List[Any]) -> str:
    """Render a SQL IN(...) value list with single-quote escaping, deduplicated."""
    seen: List[str] = []
    for v in values:
        s = str(v).strip()
        if s and s not in seen:
            seen.append(s)
    return ", ".join(_quote(s) for s in seen)


def _extract_rows(data: Any) -> List[Dict[str, Any]]:
    """Pull the row list out of a Collector response body."""
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        for key in ("result", "records", "events", "hits", "data", "rows", "results"):
            value = data.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
            if key == "data" and isinstance(value, dict):
                return _extract_rows(value)
    return []


def _resolve_window(start: Optional[str], end: Optional[str], hours: int) -> Tuple[str, Optional[str]]:
    if start:
        return start, end
    default_start, default_end = iso_window(hours)
    return default_start, end or default_end


# ---------------------------------------------------------------------------
# Raw API calls
# ---------------------------------------------------------------------------

def list_indexes() -> List[str]:
    """Return the names of the indexes available on the Collector."""
    sess = _get_session()
    r = sess.get(f"{SIEM_API_URL}/indexes", timeout=DEFAULT_TIMEOUT)
    if r.status_code == 404:
        r = sess.get(f"{SIEM_API_URL}/index", timeout=DEFAULT_TIMEOUT)
    if r.status_code != 200:
        logger.warning("SIEM list_indexes failed status=%s", r.status_code)
        return []
    try:
        data = r.json()
    except Exception:
        return []
    return data if isinstance(data, list) else []


def get_index_schema(index: str, start: Optional[str] = None, end: Optional[str] = None) -> Dict[str, Any]:
    """Return the schema of ``index`` as reported by the Collector."""
    if not index:
        raise ValueError("index is required")
    sess = _get_session()
    params = {k: v for k, v in (("start", start), ("end", end)) if v}
    r = sess.get(f"{SIEM_API_URL}/schema/{index}", params=params or None, timeout=DEFAULT_TIMEOUT)
    r.raise_for_status()
    try:
        return r.json()
    except Exception:
        return {"raw": r.text}


def get_last_records(index: str) -> Dict[str, Any]:
    """Fetch the most recent in-memory records of ``index``."""
    if not index:
        raise ValueError("index is required")
    sess = _get_session()
    r = sess.get(f"{SIEM_API_URL}/sources/{index}/last_records", timeout=DEFAULT_TIMEOUT)
    r.raise_for_status()
    try:
        body = r.json()
    except Exception:
        return {"raw": r.text}
    if isinstance(body, dict) and "records" not in body:
        rows = _extract_rows(body)
        if rows:
            body = dict(body)
            body["records"] = rows
    return body


def _poll_async_query(sess: requests.Session, query_id: str) -> Optional[requests.Response]:
    """Poll an async (HTTP 202) query until it completes. Returns the 200 response or None."""
    deadline = time.monotonic() + DEFAULT_TIMEOUT * SIEM_POLL_TIMEOUT_MULTIPLIER
    interval = SIEM_POLL_INITIAL_INTERVAL
    while time.monotonic() < deadline:
        pr = sess.get(f"{SIEM_API_URL}/query", params={"query_id": query_id}, timeout=DEFAULT_TIMEOUT)
        if pr.status_code == 200:
            return pr
        if pr.status_code != 202:
            logger.warning("SIEM poll returned HTTP %s for query_id=%s", pr.status_code, query_id)
            return None
        try:
            body = pr.json()
            status = str(body.get("status") or "").upper() if isinstance(body, dict) else ""
        except Exception:
            status = ""
        if status not in ("RUNNING", "PENDING", "QUEUED"):
            logger.info("SIEM poll returned 202 with status=%s, stopping", status)
            return None
        time.sleep(interval)
        interval = min(interval * SIEM_POLL_BACKOFF, SIEM_POLL_MAX_INTERVAL)
    logger.warning("SIEM async query timed out for query_id=%s", query_id)
    return None


def run_query(query: str, start: str, end: Optional[str] = None, page: Optional[int] = None,
              size: Optional[int] = None) -> Tuple[Any, Dict[str, Any]]:
    """Execute a Collector query (meta syntax or SQL). Returns (body, meta)."""
    sess = _get_session()
    params: Dict[str, Any] = {"query": query, "start": start}
    if end is not None:
        params["end"] = end
    if page is not None:
        params["page"] = page
    if size is not None:
        params["size"] = size

    logger.info("SIEM query start=%s end=%s size=%s q=%s", start, end, size, " ".join(query.split()))
    r = sess.get(f"{SIEM_API_URL}/query", params=params, timeout=DEFAULT_TIMEOUT)
    meta: Dict[str, Any] = {"status": r.status_code, "url": r.url}

    if r.status_code == 202:
        try:
            body = r.json()
        except Exception:
            body = {}
        query_id = body.get("query_id") if isinstance(body, dict) else None
        final = _poll_async_query(sess, query_id) if query_id else None
        if final is None:
            return {"error_http": True, "http_status": 202, "body": body}, meta
        r = final
        meta["status"] = 200

    if r.status_code != 200:
        try:
            body = r.json()
        except Exception:
            body = {"raw": r.text}
        logger.warning("SIEM query HTTP %s body=%s", r.status_code, body)
        return {"error_http": True, "http_status": r.status_code, "body": body}, meta

    try:
        body = r.json()
    except Exception:
        return {"raw": r.text}, meta
    if isinstance(body, dict) and "error" in body:
        logger.warning("SIEM query returned error payload=%s", body.get("error"))
    return body, meta


# ---------------------------------------------------------------------------
# Index calls
# ---------------------------------------------------------------------------

def get_index_fields(index: str, start: Optional[str] = None, end: Optional[str] = None) -> List[str]:
    """Return the field (column) names of ``index``, lowercased and deduplicated."""
    schema = get_index_schema(index, start=start, end=end)
    names: List[str] = []

    def _walk(value: Any) -> None:
        if isinstance(value, list):
            for item in value:
                _walk(item)
        elif isinstance(value, dict):
            for key, nested in value.items():
                if str(key).lower() in {"name", "field", "column"} and isinstance(nested, str):
                    names.append(nested.strip().lower())
                else:
                    _walk(nested)

    _walk(schema)
    # Fall back to plain {field: type} mappings
    if not names and isinstance(schema, dict):
        names = [str(k).strip().lower() for k in schema.keys()]
    return list(dict.fromkeys(n for n in names if n))


def query_index(index: str, where: Optional[str] = None, fields: Optional[List[str]] = None,
                limit: int = 100, start: Optional[str] = None, end: Optional[str] = None,
                hours: int = 24) -> List[Dict[str, Any]]:
    """Query ``index`` and return its rows.

    ``where`` is a raw SQL condition (e.g. ``"pid = '42'"``); ``fields`` selects
    columns (default all). Without ``start`` the window is the last ``hours`` hours.
    """
    if not index:
        raise ValueError("index is required")
    start, end = _resolve_window(start, end, hours)
    columns = ", ".join(fields) if fields else "*"
    sql = f"SELECT {columns} FROM {index}"
    if where:
        sql += f" WHERE {where}"
    sql += f" LIMIT {int(limit)}"
    data, meta = run_query(sql, start=start, end=end, page=0, size=int(limit))
    if meta.get("status") != 200:
        return []
    return _extract_rows(data)


def query_index_by_field(index: str, field: str, value: Any, limit: int = 100,
                         start: Optional[str] = None, end: Optional[str] = None,
                         hours: int = 24) -> List[Dict[str, Any]]:
    """Return rows of ``index`` where ``field`` equals ``value``."""
    return query_index(index, where=f"{field} = {_quote(value)}", limit=limit,
                       start=start, end=end, hours=hours)


def query_index_by_values(index: str, field: str, values: List[Any], limit: int = 100,
                          start: Optional[str] = None, end: Optional[str] = None,
                          hours: int = 24) -> Dict[str, List[Dict[str, Any]]]:
    """Return rows of ``index`` where ``field`` is any of ``values``, grouped by value."""
    in_list = _sql_in_list(values)
    if not in_list:
        return {}
    rows = query_index(index, where=f"{field} IN ({in_list})", limit=limit,
                       start=start, end=end, hours=hours)
    grouped: Dict[str, List[Dict[str, Any]]] = {str(v).strip(): [] for v in values if str(v).strip()}
    for row in rows:
        key = str(row.get(field, "")).strip()
        if key in grouped:
            grouped[key].append(row)
    return grouped


def search_index(index: str, field: str, text: str, limit: int = 100,
                 start: Optional[str] = None, end: Optional[str] = None,
                 hours: int = 24) -> List[Dict[str, Any]]:
    """Return rows of ``index`` where ``field`` contains ``text`` (substring match)."""
    pattern = "%" + str(text).replace("'", "''") + "%"
    return query_index(index, where=f"{field} LIKE '{pattern}'", limit=limit,
                       start=start, end=end, hours=hours)


def count_index(index: str, where: Optional[str] = None, start: Optional[str] = None,
                end: Optional[str] = None, hours: int = 24) -> Optional[int]:
    """Return the number of rows in ``index`` (optionally filtered), or None on failure."""
    start, end = _resolve_window(start, end, hours)
    sql = f"SELECT COUNT(*) AS cnt FROM {index}"
    if where:
        sql += f" WHERE {where}"
    data, meta = run_query(sql, start=start, end=end)
    if meta.get("status") != 200:
        return None
    rows = _extract_rows(data)
    if not rows:
        return None
    try:
        return int(next(iter(rows[0].values())))
    except (TypeError, ValueError, StopIteration):
        return None
