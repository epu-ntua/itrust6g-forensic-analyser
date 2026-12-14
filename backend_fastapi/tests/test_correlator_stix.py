"""The correlator's STIX (forensic_engine.generate_stix): valid STIX 2.1, deterministic,
binary DPI payload escaped. Run from backend_fastapi/: python -m pytest -q tests/test_correlator_stix.py"""
import json

import stix2

from utils.utils_correlator.forensic_engine import ForensicSTIXGenerator

CREATED = "2026-10-22T15:12:29.123456+00:00"


def _case(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    eve = tmp_path / "eve.json"
    eve.write_text("\n".join(json.dumps(e) for e in [
        {"timestamp": "2026-10-22T14:54:00.000000+0000", "src_ip": "10.244.26.131",
         "alert": {"signature": "ET SCAN Slowloris"}},
        {"timestamp": "2026-10-22T14:54:05.000000+0000", "src_ip": "10.244.26.131",
         "alert": {"signature": "ET SCAN Slowloris"}},
    ]) + "\n")
    dpi = tmp_path / "dpi"
    dpi.mkdir()
    (dpi / "dpi_events.json").write_text(json.dumps({
        "timestamp": "2026-10-22T14:54:02+00:00", "src_ip": "10.244.26.131",
        "attack_type": "DPI: Slowloris Header Exhaustion",
        "dpi_evidence": {"sample_partial_header": "*2 $5 input \x1f\x08\x00ԗ GET / HTTP/1.1"}}) + "\n")
    return eve, dpi


def _run(tmp_path):
    eve, dpi = _case(tmp_path)
    gen = ForensicSTIXGenerator(str(eve.parent), dpi_dir=str(dpi), eve_filename=eve.name)
    gen.load_data()
    gen.aggregate_evidence()
    return gen.generate_stix(id_seed="Case_test_x|eve__dpi", created=CREATED)


def test_objects_are_valid_stix_21(tmp_path):
    bundle = _run(tmp_path)
    types = [o["type"] for o in bundle["objects"]]
    assert types == ["indicator", "sighting"]
    for obj in bundle["objects"]:
        parsed = stix2.parse(obj, allow_custom=True)
        assert parsed.spec_version == "2.1"
        assert obj["created"] == obj["modified"] == "2026-10-22T15:12:29.123Z"
    indicator, sighting = bundle["objects"]
    assert indicator["pattern"] == "[ipv4-addr:value = '10.244.26.131']"
    assert indicator["valid_from"] == sighting["first_seen"] == "2026-10-22T14:54:00.000Z"
    assert sighting["last_seen"] == "2026-10-22T14:54:05.000Z"
    assert sighting["sighting_of_ref"] == indicator["id"] and sighting["count"] == 3


def test_same_input_gives_the_same_ids(tmp_path):
    first = _run(tmp_path / "a")
    second = _run(tmp_path / "b")
    assert first == second
    eve, dpi = _case(tmp_path / "c")
    gen = ForensicSTIXGenerator(str(eve.parent), dpi_dir=str(dpi), eve_filename=eve.name)
    gen.load_data()
    gen.aggregate_evidence()
    other_case = gen.generate_stix(id_seed="Case_test_y|eve__dpi", created=CREATED)
    assert {o["id"] for o in other_case["objects"]}.isdisjoint({o["id"] for o in first["objects"]})


def test_payload_bytes_are_escaped(tmp_path):
    description = _run(tmp_path)["objects"][0]["description"]
    assert "\\x1f\\x08\\x00\\u0517 GET / HTTP/1.1" in description
    assert all(ch == "\n" or 0x20 <= ord(ch) <= 0x7E for ch in description)
