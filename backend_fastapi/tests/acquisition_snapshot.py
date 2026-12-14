"""
Equivalence snapshot of case data acquisition: runs every source on a small fake
test set (SIEM mocked) and prints, per scenario, the files created in the case, its
downloaded_data / trigger / acquisition status, or the error. Used to check that a
refactor of acquisition keeps the behaviour identical (diff the output before/after).

Run inside the backend image (paths are set before the app modules are imported):
    python tests/acquisition_snapshot.py > snapshot.json
"""
import inspect
import json
import os
import shutil
import sys
import time
from pathlib import Path

ROOT = Path("/tmp/acq_snapshot")
shutil.rmtree(ROOT, ignore_errors=True)
os.environ["DATA_PROCESSING_PATH"] = str(ROOT / "dp")
os.environ["DATA_UNPROCESSED_PATH"] = str(ROOT / "du")
os.environ["TEST_DATA_FOLDER"] = "wp4_grafana_data/based_test_data"
(ROOT / "dp").mkdir(parents=True)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Fake test sets
for set_name, groups in {
    "based_test_data": {"pcap": ["a.pcap"], "suricata": ["eve.json", "fast.log"], "stix": ["b.json"],
                        "rules": ["r.yaml"], "correlation": ["c.csv"]},
    "use_case_1_x": {"pcap": ["x.pcap"], "suricata": ["eve.json", "x-argus.csv"], "stix": ["b.json"],
                     "extra_files": ["notes.txt"], "rules": []},
}.items():
    for group, names in groups.items():
        d = ROOT / "du" / "wp4_grafana_data" / set_name / group
        d.mkdir(parents=True, exist_ok=True)
        for n in names:
            (d / n).write_text(f"{set_name}/{group}/{n}")
(ROOT / "du" / "wp4_grafana_data" / "based_test_data" / ".package-version").write_text("1.1.0")

from utils.utils_communication import siem_calls, siem_queries  # noqa: E402
from utils.utils_general import case_creation  # noqa: E402
from utils.utils_general.case_management import (  # noqa: E402
    create_case_dir, read_case_info, write_case_info,
)

ROWS = [{"_time": "t", "pod_name": "p", "_raw": "r"}]
MESSAGE = [{"type": "ipv4-addr", "id": "ipv4-addr--1", "value": "10.0.0.5"},
           {"type": "indicator", "id": "indicator--1", "pattern": "[x:y = 1]"}]


def siem_mode(mode: str) -> None:
    """configured (rows), failing (status 500) or unconfigured (no SIEM_API_URL)."""
    siem_calls.SIEM_API_URL = "" if mode == "unconfigured" else "https://siem.test"
    status = 500 if mode == "failing" else 200
    siem_queries.run_query = lambda query, start=None, end=None, **k: ({"rows": ROWS}, {"status": status})
    siem_queries._extract_rows = lambda data: data["rows"]


def new_case(origin: str, source: str) -> tuple:
    time.sleep(1.1)  # case folders are named by the second
    case_dir = create_case_dir(origin)
    name = os.path.basename(case_dir)
    write_case_info(case_dir, case_name=name, origin=origin, source=source, created_at="x",
                    trigger={"type": "test"})
    return case_dir, name, name[len(f"Case_{origin}_"):]


def acquire(origin, source, ts, folder=None, message=None):
    params = inspect.signature(case_creation.acquire_case_data).parameters
    kwargs = {"local_data_folder": folder}
    if message is not None:
        if "message_objects" in params:          # new orchestrator
            kwargs.update(message_objects=message, run_id="run-1")
        else:                                    # old: after= callback
            from utils.utils_communication.rabbitmq_communication import _write_case_stix
            case = {"case_name": f"Case_{origin}_{ts}", "case_dir": str(ROOT / "dp" / f"Case_{origin}_{ts}")}
            kwargs["after"] = lambda: _write_case_stix(case, "run-1", message)
    case_creation.acquire_case_data(origin, source, ts, **kwargs)


def snapshot(case_dir, name, error):
    files = sorted(str(p.relative_to(case_dir)).replace("\\", "/") + f" ({p.stat().st_size})"
                   for p in Path(case_dir).rglob("*") if p.is_file() and p.name != "case_info.json")
    info = read_case_info(name)
    acq = {k: v for k, v in info["pipeline_status"]["acquisition"].items()
           if k not in ("duration_seconds", "generated_at")}
    trig = {k: v for k, v in info["trigger"].items()}
    if "stix_path" in trig:
        trig["stix_path"] = trig["stix_path"]
    return {"error": error, "files": files, "downloaded_data": info["downloaded_data"],
            "trigger": trig, "acquisition": acq,
            "overall": {k: v for k, v in info["pipeline_status"]["overall"].items() if k != "generated_at"}}


SCENARIOS = [
    ("manual / test / default set", "test", "manual", None, None, "configured"),
    ("manual / test / use_case_1_x", "test", "manual", "use_case_1_x", None, "configured"),
    ("manual / trust (not allowed)", "trust", "manual", None, None, "configured"),
    ("future-proper / test / SIEM ok", "test", "future-proper", None, None, "configured"),
    ("future-proper / test / SIEM failing", "test", "future-proper", None, None, "failing"),
    ("use-case-1-v1 / test / SIEM unconfigured", "test", "use-case-1-v1", "use_case_1_x", None, "unconfigured"),
    ("use-case-1-v1 / test / SIEM ok", "test", "use-case-1-v1", "use_case_1_x", None, "configured"),
    ("use-case-1-v1 / test / SIEM failing", "test", "use-case-1-v1", "use_case_1_x", None, "failing"),
    ("use-case-1-v1 / test / missing set", "test", "use-case-1-v1", "nope", None, "unconfigured"),
    ("doa / use-case-1-v1 / message / SIEM ok", "doa", "use-case-1-v1", "use_case_1_x", MESSAGE, "configured"),
    ("doa / use-case-1-v1 / message / SIEM unconfigured", "doa", "use-case-1-v1", "use_case_1_x", MESSAGE, "unconfigured"),
]

result = {}
for label, origin, source, folder, message, mode in SCENARIOS:
    siem_mode(mode)
    case_dir, name, ts = new_case(origin, source)
    error = None
    try:
        acquire(origin, source, ts, folder, message)
    except Exception as e:  # noqa: BLE001
        error = f"{type(e).__name__}: {e}".replace(str(ROOT), "<root>")
    result[label] = snapshot(case_dir, name, error)
print(json.dumps(result, indent=1, sort_keys=True))
