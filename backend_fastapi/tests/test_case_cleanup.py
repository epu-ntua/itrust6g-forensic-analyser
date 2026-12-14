"""Tests for deleting old case folders (POST /testing/cases/cleanup).

Run from backend_fastapi/:  python -m pytest -q tests/test_case_cleanup.py
"""
import json
from datetime import datetime, timedelta, timezone

import pytest

from utils.utils_general import case_management as cm


def _case(root, name, created_at, running=False):
    case_dir = root / name
    (case_dir / "output").mkdir(parents=True)
    (case_dir / "output" / "data.bin").write_bytes(b"x" * 100)
    info = {k: (v.copy() if isinstance(v, dict) else v) for k, v in cm.CASE_INFO_TEMPLATE.items()}
    info.update(case_name=name, created_at=created_at.isoformat())
    if running:
        info["pipeline_status"] = {**info["pipeline_status"], "overall": {"state": "running"}}
    (case_dir / "case_info.json").write_text(json.dumps(info))
    return case_dir


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setattr(cm, "DATA_PROCESSING", str(tmp_path))
    now = datetime.now(timezone.utc)
    _case(tmp_path, "Case_test_20261001_100000", now - timedelta(days=21))
    _case(tmp_path, "Case_doa_20261002_100000", now - timedelta(days=20), running=True)  # dead run
    _case(tmp_path, "Case_aite_20261010_100000_aaaaaa", now - timedelta(days=12))
    _case(tmp_path, "Case_test_20261020_100000_bbbbbb", now - timedelta(days=2))
    _case(tmp_path, "Case_doa_20261022_100000_cccccc", now - timedelta(hours=1), running=True)
    (tmp_path / "Frigate_test_sqli").mkdir()
    (tmp_path / "Case_notes").mkdir()
    return tmp_path


def test_dry_run_lists_without_deleting(root):
    result = cm.delete_old_cases(keep=2)
    assert result["dry_run"] and result["total"] == 5
    assert result["kept"] == ["Case_doa_20261022_100000_cccccc", "Case_test_20261020_100000_bbbbbb"]
    assert [d["case_name"] for d in result["deleted"]] == [
        "Case_aite_20261010_100000_aaaaaa", "Case_doa_20261002_100000", "Case_test_20261001_100000"]
    assert result["freed_bytes"] > 300
    assert (root / "Case_test_20261001_100000").is_dir()


def test_deletes_all_but_the_newest_across_origins(root):
    result = cm.delete_old_cases(keep=2, dry_run=False)
    left = sorted(p.name for p in root.iterdir())
    assert left == ["Case_doa_20261022_100000_cccccc", "Case_notes", "Case_test_20261020_100000_bbbbbb",
                    "Frigate_test_sqli"]
    assert len(result["deleted"]) == 3 and not result["failed"]


def test_recent_running_case_is_skipped(root):
    result = cm.delete_old_cases(keep=0, dry_run=False)
    assert [s["case_name"] for s in result["skipped"]] == ["Case_doa_20261022_100000_cccccc"]
    assert (root / "Case_doa_20261022_100000_cccccc").is_dir()
    assert not (root / "Case_doa_20261002_100000").exists()  # running, but 20 days old


def test_negative_keep_is_refused(root):
    with pytest.raises(ValueError):
        cm.delete_old_cases(keep=-1)


def test_origin_limits_cleanup_to_that_origin(root):
    result = cm.delete_old_cases(keep=1, origin="test", dry_run=False)
    assert result["origin"] == "test" and result["total"] == 2
    assert result["kept"] == ["Case_test_20261020_100000_bbbbbb"]
    assert [d["case_name"] for d in result["deleted"]] == ["Case_test_20261001_100000"]
    left = sorted(p.name for p in root.iterdir())
    assert left == ["Case_aite_20261010_100000_aaaaaa", "Case_doa_20261002_100000",
                    "Case_doa_20261022_100000_cccccc", "Case_notes", "Case_test_20261020_100000_bbbbbb",
                    "Frigate_test_sqli"]


def test_origin_keep_counts_within_origin(root):
    result = cm.delete_old_cases(keep=0, origin="doa", dry_run=False)
    assert result["total"] == 2
    assert [d["case_name"] for d in result["deleted"]] == ["Case_doa_20261002_100000"]
    assert [s["case_name"] for s in result["skipped"]] == ["Case_doa_20261022_100000_cccccc"]
    assert (root / "Case_aite_20261010_100000_aaaaaa").is_dir()


def test_unknown_origin_is_refused(root):
    with pytest.raises(ValueError):
        cm.delete_old_cases(origin="foo")
