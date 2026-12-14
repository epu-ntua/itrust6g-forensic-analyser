"""
STIX 2.1 objects from a case's Frigate container logs (first step of the STIX Builder).

The logs (FRIGATE_INPUTS: SIEM rows siem/frigate.json and the test sets'
extra_files/*-logs.txt, the same files SigmaGen uses) are parsed with the Frigate
parsers (utils_frigate_logs, a copy of SigmaGen's) and turned into STIX by fixed
rules only, so the same logs always give the same objects (ids, times, order):

  1. Filter   events whose client (c-ip) is a loopback address are dropped (Frigate's
              own startup / health requests); nginx_error lines without a client and
              s6 lines have no observable and are only counted.
  2. Group    nginx_access, nginx_error: (log type, client IP);
              frigate_app, go2rtc: (log type) (their lines have no client).
  3. SCOs     ipv4-addr / ipv6-addr   the client, and the proxies (remote-addr != client)
              network-traffic         one per distinct request: src_ref = client,
                                      protocols tcp+http (tcp when the request was empty),
                                      http-request-ext = method, URI, version and the
                                      User-Agent / Referer (access) or Host (error) header;
                                      at most MAX_SIGNATURES per group, most frequent
                                      first (ties by value), the rest counted
              software                Frigate (app_version) and go2rtc (kv_version)
              artifact                one per case: the login username value (db_username)
                                      with a character outside PLAIN_VALUE_RE that occurs
                                      most often (ties by value), i.e. an injected string;
                                      the other such values are counted
              Usernames are not mapped to user-account (decision 2026-12-14).
  4. SDO      one observed-data per group: first / last event time, number of lines,
              object_refs, and per-group counts in x_ properties.

Ids: SCOs have the standard STIX 2.1 ids (from their values); an observed-data's id
comes from the case name and its group. created / modified = the case's creation time.
The dst side of network-traffic is left out: the nginx log has no server address.

    build_frigate_objects(events, case_name, created)  -> {"objects", "summary"}
    run_frigate_objects(case_dir, case_data)            -> writes FRIGATE_STIX_FILE,
                                                           records "frigate_stix_output"
"""

import base64
import ipaddress
import json
import logging
import os
import re
from collections import Counter, defaultdict
from typing import Dict, List, Optional, Tuple

from utils.utils_frigate_logs import parse_frigate_log
from utils.utils_general.case_management import case_rel_path, record_case_output, resolve_inputs
from utils.utils_general.stix_common import sco_id, sdo_id, stix_time
from utils.utils_sigmagen.run_sigmagen_for_case import FRIGATE_INPUTS, FRIGATE_LOG_RE

log = logging.getLogger(__name__)

# =============================================================================
# STAGE INPUTS: read from case_info.json via resolve_inputs()
# =============================================================================
# The Frigate logs, exactly as SigmaGen takes them: run_sigmagen_for_case's
# FRIGATE_INPUTS (downloaded_data "siem" and "extra_files") filtered by FRIGATE_LOG_RE.

FRIGATE_STIX_FILE = "output/stix/frigate_objects.json"
OUTPUT_SECTION = "frigate_stix_output"

MAX_SIGNATURES = 10          # network-traffic objects per group
TOP_MESSAGES = 10            # messages counted per group (x_messages)
# A login username made only of these characters is not taken as an injected string.
PLAIN_VALUE_RE = re.compile(r"[A-Za-z0-9._@-]+")

CLIENT_LOG_TYPES = ("nginx_access", "nginx_error")
OTHER_LOG_TYPES = ("frigate_app", "go2rtc")


def _ip(value) -> Optional[ipaddress._BaseAddress]:
    try:
        return ipaddress.ip_address(str(value))
    except ValueError:
        return None


def _address(value) -> Optional[dict]:
    """The ipv4-addr / ipv6-addr SCO of an address, or None when it is not one."""
    ip = _ip(value)
    if ip is None:
        return None
    obj = {"type": f"ipv{ip.version}-addr", "spec_version": "2.1", "value": str(ip)}
    obj["id"] = sco_id(obj)
    return obj


def _header_value(value) -> Optional[str]:
    return value if isinstance(value, str) and value not in ("", "-") else None


def _traffic(event: dict, src_ref: str) -> dict:
    """The network-traffic SCO (without id) of one nginx event's request."""
    method, uri = event.get("cs-method"), event.get("c-uri")
    obj = {"type": "network-traffic", "spec_version": "2.1", "src_ref": src_ref,
           "protocols": ["tcp", "http"] if method and uri else ["tcp"]}
    if method and uri:
        ext = {"request_method": method.lower(), "request_value": uri}
        if event.get("cs-version"):
            ext["request_version"] = event["cs-version"].lower()
        headers = {}
        if event["log_type"] == "nginx_access":
            for name, field in (("User-Agent", "cs-user-agent"), ("Referer", "cs-referer")):
                if _header_value(event.get(field)):
                    headers[name] = event[field]
        elif _header_value(event.get("cs-host")):
            headers["Host"] = event["cs-host"]
        if headers:
            ext["request_header"] = headers
        obj["extensions"] = {"http-request-ext": ext}
    return obj


def _ranked(counter: Counter) -> List[Tuple[str, int]]:
    """(value, count) most frequent first, ties by value: a fixed order."""
    return sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))


def _times(events: List[dict]) -> Tuple[Optional[str], Optional[str]]:
    times = sorted(t for t in (stix_time(e.get("timestamp")) for e in events) if t)
    return (times[0], times[-1]) if times else (None, None)


def _observed(case_name: str, created: str, log_type: str, client: Optional[str],
              events: List[dict], refs: List[str], extra: dict) -> Optional[dict]:
    first, last = _times(events)
    if not refs or first is None:
        return None
    obj = {
        "type": "observed-data", "spec_version": "2.1",
        "id": sdo_id("observed-data", case_name, "frigate", log_type, client or ""),
        "created": created, "modified": created,
        "first_observed": first, "last_observed": last,
        "number_observed": len(events),
        "object_refs": refs,
        "x_log_type": log_type,
    }
    pods = sorted({e["pod_name"] for e in events if e.get("pod_name")})
    if pods:
        obj["x_frigate_pods"] = pods
    obj.update(extra)
    return obj


def _message_counts(events: List[dict]) -> dict:
    ranked = _ranked(Counter(e["message"] for e in events if e.get("message")))
    out = {"x_messages": dict(ranked[:TOP_MESSAGES])}
    if len(ranked) > TOP_MESSAGES:
        out["x_messages_omitted"] = len(ranked) - TOP_MESSAGES
    return out


def build_frigate_objects(events: List[dict], case_name: str, created: str) -> dict:
    """
    The STIX objects of a case's parsed Frigate events (see the module docstring):
    {"objects": [SCOs and observed-data, sorted by id], "summary": {...counts}}.
    ``created`` is a STIX timestamp (the case's creation time).
    """
    scos: Dict[str, dict] = {}
    observed: List[dict] = []
    summary = Counter()

    def keep(obj: dict) -> str:
        scos.setdefault(obj["id"], obj)
        return obj["id"]

    # --- 1. filter and 2. group
    groups: Dict[Tuple[str, str], List[dict]] = defaultdict(list)
    others: Dict[str, List[dict]] = defaultdict(list)
    for event in events:
        log_type = event.get("log_type")
        if log_type in CLIENT_LOG_TYPES:
            client = _ip(event.get("c-ip"))
            if client is None:
                summary["no_client"] += 1
            elif client.is_loopback:
                summary["loopback_dropped"] += 1
            else:
                groups[(log_type, str(client))].append(event)
        elif log_type in OTHER_LOG_TYPES:
            others[log_type].append(event)
        else:
            summary[f"not_mapped_{log_type}"] += 1

    # --- 3./4. nginx groups: client, proxies, requests
    for (log_type, client), group in sorted(groups.items()):
        client_obj = _address(client)
        client_id = keep(client_obj)
        proxies = sorted({str(ip) for e in group if (ip := _ip(e.get("remote-addr"))) and str(ip) != client})
        proxy_ids = [keep(_address(p)) for p in proxies]

        signatures, by_key = Counter(), {}
        for event in group:
            traffic = _traffic(event, client_id)
            key = json.dumps(traffic, sort_keys=True)
            signatures[key] += 1
            by_key[key] = traffic
        ranked = _ranked(signatures)
        traffic_ids = []
        for key, _count in ranked[:MAX_SIGNATURES]:
            traffic = dict(by_key[key])
            traffic["id"] = sco_id(traffic)
            traffic_ids.append(keep(traffic))

        extra = {}
        if len(ranked) > MAX_SIGNATURES:
            extra["x_signatures_omitted"] = len(ranked) - MAX_SIGNATURES
            extra["x_signature_lines_omitted"] = sum(c for _k, c in ranked[MAX_SIGNATURES:])
        if log_type == "nginx_access":
            statuses = Counter(str(e["sc-status"]) for e in group if e.get("sc-status") is not None)
            extra["x_http_status_counts"] = dict(_ranked(statuses))
        else:
            extra.update(_message_counts(group))
        obs = _observed(case_name, created, log_type, client, group,
                        [client_id, *proxy_ids, *traffic_ids], extra)
        if obs:
            observed.append(obs)
        summary["lines_used"] += len(group)

    # --- frigate_app: Frigate version, one injected login string
    app = others.get("frigate_app", [])
    if app:
        refs, extra = [], {}
        for version in sorted({e["app_version"] for e in app if e.get("app_version")}):
            refs.append(keep(_software("Frigate", version)))
        usernames = Counter(e["db_username"] for e in app if e.get("db_username"))
        injected = Counter({v: c for v, c in usernames.items() if not PLAIN_VALUE_RE.fullmatch(v)})
        if injected:
            ranked = _ranked(injected)
            value = ranked[0][0]
            artifact = {"type": "artifact", "spec_version": "2.1", "mime_type": "text/plain",
                        "payload_bin": base64.b64encode(value.encode("utf-8")).decode("ascii")}
            artifact["id"] = sco_id(artifact)
            refs.append(keep(artifact))
            extra["x_payload_lines"] = ranked[0][1]
            extra["x_payloads_omitted"] = len(ranked) - 1
            extra["x_payload_lines_omitted"] = sum(c for _v, c in ranked[1:])
        summary["usernames_seen"] = sum(usernames.values())
        summary["usernames_plain_not_mapped"] = sum(c for v, c in usernames.items() if v not in injected)
        with_scos = [e for e in app if e.get("app_version") or e.get("db_username") in injected]
        extra.update(_message_counts(with_scos))
        obs = _observed(case_name, created, "frigate_app", None, with_scos, refs, extra)
        if obs:
            observed.append(obs)
            summary["lines_used"] += len(with_scos)
        summary["frigate_app_without_observable"] += len(app) - (len(with_scos) if obs else 0)

    # --- go2rtc: its version
    go2rtc = others.get("go2rtc", [])
    if go2rtc:
        versioned = [e for e in go2rtc if e.get("kv_version")]
        refs = [keep(_software("go2rtc", v)) for v in sorted({e["kv_version"] for e in versioned})]
        obs = _observed(case_name, created, "go2rtc", None, versioned, refs, {})
        if obs:
            observed.append(obs)
            summary["lines_used"] += len(versioned)
        summary["go2rtc_without_observable"] += len(go2rtc) - (len(versioned) if obs else 0)

    objects = sorted([*scos.values(), *observed], key=lambda o: o["id"])
    counts = Counter(o["type"] for o in objects)
    return {"objects": objects,
            "summary": {"events": len(events), **dict(sorted(summary.items())),
                        "objects": dict(sorted(counts.items())), "groups": len(observed)}}


def _software(name: str, version: str) -> dict:
    obj = {"type": "software", "spec_version": "2.1", "name": name, "version": version}
    obj["id"] = sco_id(obj)
    return obj


def frigate_logs(case_dir: str, case_data: dict) -> List[str]:
    """The case's Frigate log files (absolute paths), as SigmaGen selects them."""
    return [str(p) for p in resolve_inputs(case_dir, case_data, FRIGATE_INPUTS)
            if FRIGATE_LOG_RE.search(os.path.basename(str(p)))]


def run_frigate_objects(case_dir: str, case_data: dict) -> dict:
    """
    Build the case's Frigate STIX objects, write them as one bundle to
    FRIGATE_STIX_FILE and record it under "frigate_stix_output". Returns a summary;
    ``files_processed`` is empty (and nothing is written) when the case has no
    Frigate log.
    """
    case_name = os.path.basename(case_dir)
    logs = frigate_logs(case_dir, case_data)
    if not logs:
        log.info("[STIX Builder][%s] No Frigate log in downloaded_data", case_name)
        return {"files_processed": [], "reason": "no Frigate log in downloaded_data"}

    events, unparsed = [], 0
    for path in logs:
        parsed = parse_frigate_log(path)
        events.extend(parsed["events"])
        unparsed += len(parsed["unparsed"])

    # The case's creation time; without one, the earliest event time (both fixed for the case).
    created = stix_time(case_data.get("created_at")) or _times(events)[0]
    built = build_frigate_objects(events, case_name, created)
    bundle = {"type": "bundle", "id": sdo_id("bundle", case_name, "frigate"),
              "objects": built["objects"]}
    out_path = os.path.join(case_dir, FRIGATE_STIX_FILE)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(bundle, f, indent=2, ensure_ascii=False)

    inputs = [case_rel_path(case_dir, p) for p in logs]
    entry = {"inputs": inputs, "lines_unparsed": unparsed, **built["summary"]}
    record_case_output(case_name, OUTPUT_SECTION, FRIGATE_STIX_FILE, entry)
    log.info("[STIX Builder][%s] Frigate objects: %s", case_name, built["summary"]["objects"])
    return {"files_processed": inputs, "output": FRIGATE_STIX_FILE, **entry}
