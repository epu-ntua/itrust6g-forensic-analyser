import os
import uuid
import logging
import asyncio
import json
from datetime import datetime, timezone
from typing import Any, Dict, Callable, List, Optional
from contextlib import asynccontextmanager
from fastapi import APIRouter, HTTPException, Body, Request, Query
from dotenv import load_dotenv

import utils.utils_dpi.attacks as dpi_attacks
from utils.utils_cysecbert.sco_indicator_classifier import SCOIndicatorClassifier
from utils.utils_cysecbert.stix_converter import classifications_to_stix_bundle
from utils.utils_elastic.data_saving import  save_dpi_link_to_case
from utils.elastic_client import es
from utils.utils_communication.data_download import resolve_local_data_folder
from utils.utils_general.case_creation import acquire_case_data, create_case
from utils.utils_general.case_management import (
    SOURCE_AITE, SOURCE_MANUAL, SOURCE_SIEM, SOURCE_USE_CASE_1_V1, case_info_path, record_case_output,
)
from utils.utils_general.case_pipeline import resolve_dpi_attacks, start_case_pipeline_thread
from pydantic import BaseModel

load_dotenv()

import os

DATA_UNPROCESSED = os.environ.get("DATA_UNPROCESSED_PATH", "/app/DataUnprocessed")
DATA_OUTPUT_TESTING = os.environ.get("DATA_OUTPUT_TESTING_PATH", "/app/DataOutputTesting")
DATA_PROCESSING = os.environ.get("DATA_PROCESSING_PATH", "/app/DataProcessing")
DATA_STATIC = os.environ.get("DATA_STATIC_PATH", "/app/DataStatic")
GRAFANA_PATH = os.environ.get("GRAFANA_PATH", "/app/grafana")

router = APIRouter(
    prefix="/func",
)

# Where /classify_sco_stix writes its bundle, relative to the case folder.
ELASTIC_SCO_OUTPUT = "output/sco/elasticsearch_sco_indicators.json"

class DPIRequest(BaseModel):
    # file_name: str
    selected_attack_type: str
    case_name: Optional[str] = None


@router.get("/trigger_case", tags=["test_list"])
def trigger_case(
    request: Request,
    origin: Optional[str] = Query(default="test"),
    source: Optional[str] = Query(default="manual"),
    dpi_attacks: Optional[List[str]] = Query(
        default=None,
        description="DPI analyzers to run: sqli, bruteforce, port_scan, slowloris, slowread, "
                    "rudy or all. Repeat the parameter or comma-separate. Default: bruteforce",
    ),
    local_data_folder: Optional[str] = Query(
        default=None,
        description="source=manual, use-case-1-v1 or aite: the folder inside DataUnprocessed/wp4_grafana_data to "
                    "copy into the case, e.g. based_test_data or use_case_1_sqli. "
                    "Default: TEST_DATA_FOLDER (based_test_data).",
    ),
):
    """Functions that triggers the forensic process from the API currently used in : manual starts"""
    # Validate before creating the dashboard / case so a typo leaves nothing behind
    try:
        attack_types = resolve_dpi_attacks(dpi_attacks)
        if local_data_folder and source not in (SOURCE_MANUAL, SOURCE_USE_CASE_1_V1, SOURCE_AITE):
            raise ValueError("local_data_folder is only used with source=manual, use-case-1-v1 or aite")
        resolve_local_data_folder(local_data_folder)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    message = f"Case triggered from source: {source}"
    logging.info(message)
    if source in (SOURCE_MANUAL, SOURCE_SIEM, SOURCE_USE_CASE_1_V1, SOURCE_AITE):
        # "manual" copies the local test data, "future-proper" downloads from the SIEM
        case = create_case(origin, source, trigger={"type": "api"})
        try:
            acquire_case_data(origin, source, case["case_timestamp"],
                              local_data_folder=local_data_folder)
        except Exception as e:
            # Recorded in pipeline_status["acquisition"]; the pipeline is not started.
            logging.exception("Data acquisition failed for %s", case["case_name"])
            raise HTTPException(status_code=502, detail=(
                f"Data acquisition failed for case {case['case_name']}, "
                f"pipeline not started: {e}"))
        # Run the analysis stages sequentially over this case in the background
        start_case_pipeline_thread(origin, case["case_timestamp"], attack_types)

        return {
            "message": message,
            "status": "success",
            "source": source,
            "case_file": case["case_file"],
            "dpi_attacks": attack_types,
            "data": case["case_data"]
        }
    elif source == "trust":
        return {"message": message, "status": "success", "source": source}
    return {"message": message, "status": "success", "source": source}


@router.post("/dpi_analysis")
def trigger_dpi_analysis(request: DPIRequest):
    """
    Triggers specific DPI analysis functions based on the attack_type parameter.
    Valid attack_types: rudy, slowloris, slowread, sqli, portscan, bruteforce, all.
    Changed temporarily to accept static file
    """
    analyzers = {
        "rudy": dpi_attacks.analyze_port_scan_pcap ,
        "slowris": dpi_attacks.analyze_port_scan_pcap ,
        "slowread": dpi_attacks.analyze_port_scan_pcap ,
        "sqli": dpi_attacks.analyze_port_scan_pcap ,
        "port_scan": dpi_attacks.analyze_port_scan_pcap ,
        "bruteforce": dpi_attacks.analyze_port_scan_pcap
        # "rudy": analyze_rudy,
        # "slowris": analyze_slowloris,
        # "slowread": analyze_slowread,
        # "sqli": analyze_sqli,
        # "port_scan": analyze_port_scan,
        # "bruteforce": analyze_brute_force
    }

    # TODO Change back
    # file_path = "/app/DataProcessing/" + request.file_name
    file_path = os.path.join(DATA_PROCESSING, "capture-bruteforce.pcap")
    if not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail=f"File not found: {file_path}")

    if request.selected_attack_type == "all":
        attack_counts: Dict[str, int] = {}
        for name, func in analyzers.items():
            res = func(file_path)
            count = 0
            if res and isinstance(res, list):
                for doc in res:
                    doc["@timestamp"] = datetime.now(timezone.utc).isoformat()
                    doc["analysis_module"] = name
                    if request.case_name:
                        doc["case_name"] = request.case_name
                    es.index(index="dpi-data", document=doc)
                    count += 1
            attack_counts[name] = count
        if request.case_name:
            save_dpi_link_to_case(request.case_name, attack_counts)
        return {"status": "success", "attack_counts": attack_counts}

    if request.selected_attack_type in analyzers:
        result = analyzers[request.selected_attack_type](file_path)
        count = 0
        if result and isinstance(result, list):
            for doc in result:
                doc["@timestamp"] = datetime.now(timezone.utc).isoformat()
                doc["analysis_module"] = request.selected_attack_type
                if request.case_name:
                    doc["case_name"] = request.case_name
                es.index(index="dpi-data", document=doc)
                count += 1
        if request.case_name:
            save_dpi_link_to_case(request.case_name, {request.selected_attack_type: count})
        return {"status": "success", "selected_attack_type": request.selected_attack_type,
                "doc_count": count}

    raise HTTPException(status_code=400, detail=f"Invalid attack type. Choose from: {list(analyzers.keys())} or 'all'")


def extract_scos_from_elastic() -> List[Dict[str, Any]]:
    """
    Query Elasticsearch for observables and return them as plain STIX SCO dicts.

    Pulls unique IPs and port/protocol pairs from the dpi-data and suricata-eve
    indices and converts them to ipv4-addr and network-traffic SCO objects.
    """
    scos: List[Dict[str, Any]] = []
    seen_ips: set = set()
    seen_traffic: set = set()

    def _ip_sco(ip: str) -> Dict[str, Any]:
        return {"type": "ipv4-addr", "spec_version": "2.1",
                "id": f"ipv4-addr--{uuid.uuid4()}", "value": ip}

    def _traffic_sco(dst_port: int, proto: str) -> Dict[str, Any]:
        return {"type": "network-traffic", "spec_version": "2.1",
                "id": f"network-traffic--{uuid.uuid4()}",
                "dst_port": dst_port, "protocols": [proto.lower()]}

    try:
        resp = es.search(index="dpi-data",
                         body={"query": {"match_all": {}}, "size": 2000})
        for hit in resp.get("hits", {}).get("hits", []):
            doc = hit["_source"]
            for field in ("src_ip", "dst_ip", "source_ip", "target_ip"):
                ip = doc.get(field)
                if ip and ip not in seen_ips:
                    seen_ips.add(ip)
                    scos.append(_ip_sco(ip))
            dst_port = doc.get("dst_port") or doc.get("dest_port")
            proto = doc.get("proto") or doc.get("protocol")
            if dst_port and proto:
                key = (int(dst_port), proto.lower())
                if key not in seen_traffic:
                    seen_traffic.add(key)
                    scos.append(_traffic_sco(int(dst_port), proto))
    except Exception:
        pass

    try:
        resp = es.search(index="suricata-eve",
                         body={"query": {"match_all": {}}, "size": 2000})
        for hit in resp.get("hits", {}).get("hits", []):
            doc = hit["_source"]
            for field in ("src_ip", "dest_ip"):
                ip = doc.get(field)
                if ip and ip not in seen_ips:
                    seen_ips.add(ip)
                    scos.append(_ip_sco(ip))
            dst_port = doc.get("dest_port")
            proto = doc.get("proto")
            if dst_port and proto:
                key = (int(dst_port), proto.lower())
                if key not in seen_traffic:
                    seen_traffic.add(key)
                    scos.append(_traffic_sco(int(dst_port), proto))
    except Exception:
        pass

    return scos


class SCOClassifyRequest(BaseModel):
    case_name: str


@router.post("/classify_sco_stix")
def classify_sco_stix(request: SCOClassifyRequest):
    """
    Run CySecBERT SCO classification on observables extracted from Elasticsearch,
    convert results to STIX 2.1 Indicator + Relationship objects, and save the
    bundle to the case's output/sco/ folder (recorded in "sco_classifier_output").
    """
    case_dir = os.path.join(DATA_PROCESSING, request.case_name)
    if not os.path.exists(case_info_path(request.case_name)):
        raise HTTPException(status_code=404, detail=f"Case not found: {request.case_name}")

    scos = extract_scos_from_elastic()
    if not scos:
        raise HTTPException(status_code=404, detail="No observables found in Elasticsearch to classify")

    classifier = SCOIndicatorClassifier()
    classifications = classifier.classify_scos_batch(scos)

    bundle = classifications_to_stix_bundle(scos, classifications, id_seed=f"{request.case_name}|elasticsearch")

    output_path = os.path.join(case_dir, ELASTIC_SCO_OUTPUT)
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(bundle, f, indent=2)

    indicators_created = sum(1 for v in classifications.values() if v is not None)
    record_case_output(request.case_name, "sco_classifier_output", ELASTIC_SCO_OUTPUT, {
        "inputs": ["elasticsearch"],
        "scos_classified": len(scos),
        "indicators_created": indicators_created,
    })
    return {
        "status": "success",
        "case_name": request.case_name,
        "scos_classified": len(scos),
        "indicators_created": indicators_created,
        "output": ELASTIC_SCO_OUTPUT,
    }


